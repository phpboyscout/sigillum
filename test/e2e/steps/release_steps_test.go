package steps_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing/fstest"
	"time"

	"github.com/cucumber/godog"

	"gitlab.com/phpboyscout/go/signing-tuf/client"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"

	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

const stagingFolder = "staging"

func registerReleaseSteps(ctx *godog.ScenarioContext, w *world) {
	ctx.Given(`^a TUF repository that lists "([^"]*)"$`, w.haveRepository)
	ctx.Given(`^a TUF repository with a notary that lists "([^"]*)"$`, w.haveRepositoryWithNotary)
	ctx.Given(`^"([^"]*)" "([^"]*)" is published for "([^"]*)"$`, w.haveReleased)
	ctx.When(`^"([^"]*)" approves the staged release of "([^"]*)"$`, w.approveRelease)
	ctx.When(`^I publish "([^"]*)"$`, w.publishRelease)
	ctx.When(`^I publish "([^"]*)" and am cut off before clients can see it$`, w.publishInterrupted)
	ctx.When(`^I await "([^"]*)"$`, w.awaitRelease)
	ctx.When(`^the notary publishes the staged release of "([^"]*)"$`, w.notaryPublishes)
	ctx.When(`^the notary refuses the staged release of "([^"]*)" because "([^"]*)"$`, w.notaryRefuses)
	ctx.When(`^I ask for the status of "([^"]*)"$`, w.releaseStatus)
	ctx.When(`^I refresh the repository$`, w.refreshRepository)
	ctx.Then(`^the command exits with code (\d+)$`, w.commandExitsWith)
	ctx.Then(`^an installed "([^"]*)" on "([^"]*)" can update to "([^"]*)"$`, w.installedCanUpdate)
	ctx.Given(`^a build for "([^"]*)"$`, w.haveBuild)
	ctx.Given(`^the project's \.sigillum\.yaml says where the buckets are$`, w.projectSaysWhere)
	ctx.When(`^I move those settings to my own config$`, w.iSayWhere)
	ctx.When(`^I stage "([^"]*)" "([^"]*)"$`, w.stageRelease)
	ctx.When(`^I stage "([^"]*)" "([^"]*)" to the repository "([^"]*)"$`, w.stageReleaseTo)
	ctx.When(`^I stage "([^"]*)" "([^"]*)" and say nothing about where$`, w.stageReleaseSomewhere)
	ctx.When(`^"([^"]*)" signs the staged release of "([^"]*)"$`, w.signRelease)
	ctx.Then(`^the staged release of "([^"]*)" is signed by "([^"]*)"$`, w.stagedReleaseSignedBy)
	ctx.Then(`^the staged release of "([^"]*)" lists "([^"]*)"$`, w.stagedReleaseLists)
	ctx.Then(`^nothing of "([^"]*)" is published$`, w.nothingPublished)
}

func (w *world) haveRepository(ctx context.Context, product string) error {
	return w.makeRepository(ctx, product)
}

func (w *world) haveRepositoryWithNotary(ctx context.Context, product string) error {
	return w.makeRepository(ctx, product, releasetest.WithNotary())
}

func (w *world) makeRepository(ctx context.Context, product string, options ...releasetest.Option) error {
	if product != releasetest.Product {
		return fmt.Errorf("the repository only lists %s", releasetest.Product)
	}

	if err := os.Mkdir(w.path(stagingFolder), 0o700); err != nil {
		return err
	}

	var err error

	w.repository, err = releasetest.Publish(ctx, w.dir, time.Now(), options...)

	return err
}

func (w *world) haveBuild(platforms string) error {
	return releasetest.Build(w.path("dist"), strings.Split(platforms, ", ")...)
}

func (w *world) where() string {
	return fmt.Sprintf("release:\n  buckets:\n    repository: %s\n    staging: %s\n  root: %s\n",
		w.path(publishedFolder), w.path(stagingFolder), w.path("root.json"))
}

func (w *world) projectSaysWhere() error {
	return appendTo(w.path(".sigillum.yaml"), w.where())
}

func (w *world) iSayWhere() error {
	return appendTo(filepath.Join(w.forge.home, ".sigillum", "config.yaml"), w.where())
}

func appendTo(path, content string) error {
	before, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	return os.WriteFile(path, append(before, content...), 0o600)
}

func (w *world) stageRelease(product, version string) error {
	return w.stageReleaseTo(product, version, publishedFolder)
}

func (w *world) stageReleaseTo(product, version, repository string) error {
	return w.run("release", "stage", product, version, "--commit", strings.Repeat("ab", 20),
		"--repository", repository, "--staging", stagingFolder, "--root", "root.json")
}

func (w *world) stageReleaseSomewhere(product, version string) error {
	return w.run("release", "stage", product, version, "--commit", strings.Repeat("ab", 20))
}

func (w *world) signRelease(name, product string) error {
	key, err := w.repository.KeyFile(name)
	if err != nil {
		return err
	}

	return w.run("release", "sign", product, "--backend", "local", "--key-id", key,
		"--repository", publishedFolder, "--staging", stagingFolder, "--root", "root.json")
}

// inStaging calls do with the one change in staging.
func (w *world) inStaging(ctx context.Context, product string, do func(*staging.Store, staging.Change) error) error {
	bucket, err := folder.Open(w.path(stagingFolder))
	if err != nil {
		return err
	}

	defer func() { _ = bucket.Close() }()

	store := staging.New(bucket)

	changes, err := store.Changes(ctx, product)
	if err != nil {
		return err
	}

	if len(changes) != 1 {
		return fmt.Errorf("staging holds %d changes", len(changes))
	}

	return do(store, changes[0])
}

// staged is the one change in staging, with the signatures that count.
func (w *world) staged(ctx context.Context, product string) (*staging.Role, error) {
	var role *staging.Role

	err := w.inStaging(ctx, product, func(store *staging.Store, change staging.Change) error {
		var err error

		role, err = store.Signed(ctx, w.repository.Targets, change)

		return err
	})

	return role, err
}

func (w *world) approveRelease(ctx context.Context, name, product string) error {
	return w.inStaging(ctx, product, func(store *staging.Store, change staging.Change) error {
		signature, err := w.repository.Sign(change.Role, name)
		if err != nil {
			return err
		}

		return store.PutSignature(ctx, w.repository.Targets, change, signature)
	})
}

func (w *world) withOnlineKey(args ...string) error {
	key, err := w.repository.KeyFile("online")
	if err != nil {
		return err
	}

	return w.run(append(args, "--backend", "local", "--online-key-id", key,
		"--repository", publishedFolder, "--root", "root.json")...)
}

// publishRelease doesn't wait, because whoever signs has signed by now.
func (w *world) publishRelease(product string) error {
	return w.withOnlineKey("release", "publish", product, "--staging", stagingFolder, "--timeout", "1ms")
}

// publishInterrupted puts back the timestamp, which is the last file to be uploaded.
func (w *world) publishInterrupted(product string) error {
	timestamp := w.path(filepath.Join(publishedFolder, "timestamp.json"))

	before, err := os.ReadFile(timestamp)
	if err != nil {
		return err
	}

	if err := w.publishRelease(product); err != nil {
		return err
	}

	if err := w.commandSucceeds(); err != nil {
		return err
	}

	return os.WriteFile(timestamp, before, 0o600)
}

// awaitRelease doesn't wait, because the notary has decided by now.
func (w *world) awaitRelease(ctx context.Context, product string) error {
	return w.inStaging(ctx, product, func(_ *staging.Store, change staging.Change) error {
		return w.run("release", "await", product, "--role", change.Hash, "--timeout", "1ms",
			"--repository", publishedFolder, "--staging", stagingFolder, "--root", "root.json")
	})
}

func (w *world) releaseStatus(product string) error {
	return w.run("release", "status", product,
		"--repository", publishedFolder, "--staging", stagingFolder, "--root", "root.json")
}

func (w *world) notaryPublishes(ctx context.Context, product string) error {
	return w.inStaging(ctx, product, func(store *staging.Store, change staging.Change) error {
		archives := fstest.MapFS{}

		for name, file := range change.Role.Signed.Targets {
			if !strings.HasSuffix(name, ".tar.gz") {
				continue // it says which release is the newest
			}

			var content bytes.Buffer
			if err := store.OpenFile(ctx, file.Hashes["sha256"].String(), file.Length, &content); err != nil {
				return err
			}

			archives[name] = &fstest.MapFile{Data: content.Bytes()}
		}

		return w.repository.Release(ctx, change.Role, archives, time.Now(), "ci", "alice", "notary")
	})
}

func (w *world) notaryRefuses(ctx context.Context, product, reason string) error {
	return w.inStaging(ctx, product, func(_ *staging.Store, change staging.Change) error {
		return w.repository.Stop(countersign.Outcome{
			Product: product, Version: "1.0.0", Role: change.Hash, Result: countersign.Refused,
			Reason: reason, Created: time.Now().UTC(),
		}, change.Hash, "notary")
	})
}

func (w *world) refreshRepository() error { return w.withOnlineKey("release", "refresh") }

func (w *world) haveReleased(ctx context.Context, product, version, platforms string) error {
	for _, step := range []func() error{
		func() error { return w.haveBuild(platforms) },
		func() error { return w.stageRelease(product, version) },
		func() error { return w.signRelease("ci", product) },
		func() error { return w.approveRelease(ctx, "alice", product) },
		func() error { return w.publishRelease(product) },
		w.commandSucceeds,
	} {
		if err := step(); err != nil {
			return err
		}
	}

	return nil
}

func (w *world) commandExitsWith(code int) error {
	var exit *exec.ExitError
	if !errors.As(w.exitErr, &exit) || exit.ExitCode() != code {
		return fmt.Errorf("the command ended with %w, not code %d\nstderr: %s", w.exitErr, code, w.stderr)
	}

	return nil
}

// installedCanUpdate asks the client library that installed tools use, over HTTP.
func (w *world) installedCanUpdate(ctx context.Context, product, platform, version string) error {
	server := httptest.NewServer(http.FileServer(http.Dir(w.path(publishedFolder))))
	defer server.Close()

	root, err := os.ReadFile(w.path("root.json"))
	if err != nil {
		return err
	}

	store, err := os.MkdirTemp(w.dir, "installed-")
	if err != nil {
		return err
	}

	tool, err := client.New(client.Config{
		Root: root, URL: server.URL, Store: client.NewFileStore(store),
		Minimum: client.Minimum{AcceptNoNotary: true},
	})
	if err != nil {
		return err
	}

	system, arch, _ := strings.Cut(platform, "/")

	newest, err := tool.Newest(ctx, client.Platform{Product: product, Channel: "stable", OS: system, Arch: arch})
	if err != nil {
		return err
	}

	if newest.Release.Version != version {
		return fmt.Errorf("the newest for %s is %q", platform, newest.Release.Version)
	}

	return nil
}

func (w *world) stagedReleaseLists(ctx context.Context, product, file string) error {
	role, err := w.staged(ctx, product)
	if err != nil {
		return err
	}

	if role.Signed.Targets[file] == nil {
		return fmt.Errorf("the staged release doesn't list %s", file)
	}

	return nil
}

func (w *world) stagedReleaseSignedBy(ctx context.Context, product, name string) error {
	role, err := w.staged(ctx, product)
	if err != nil {
		return err
	}

	var signers []string
	for _, signature := range role.Signatures {
		signers = append(signers, signature.KeyID)
	}

	if got, want := strings.Join(signers, ", "), w.repository.IDs[name]; got != want {
		return fmt.Errorf("signed by %q, not %q", got, want)
	}

	return nil
}

func (w *world) nothingPublished(product string) error {
	found, err := filepath.Glob(w.path(filepath.Join(publishedFolder, "*."+product+".json")))
	if err != nil {
		return err
	}

	if len(found) > 0 {
		return fmt.Errorf("published: %v", found)
	}

	return nil
}

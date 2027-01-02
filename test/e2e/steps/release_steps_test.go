package steps_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cucumber/godog"

	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"

	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

const stagingFolder = "staging"

func registerReleaseSteps(ctx *godog.ScenarioContext, w *world) {
	ctx.Given(`^a TUF repository that lists "([^"]*)"$`, w.haveRepository)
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
	if product != releasetest.Product {
		return fmt.Errorf("the repository only lists %s", releasetest.Product)
	}

	if err := os.Mkdir(w.path(stagingFolder), 0o700); err != nil {
		return err
	}

	var err error

	w.repository, err = releasetest.Publish(ctx, w.dir, time.Now())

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

// staged is the one change in staging, with the signatures that count.
func (w *world) staged(ctx context.Context, product string) (*staging.Role, error) {
	bucket, err := folder.Open(w.path(stagingFolder))
	if err != nil {
		return nil, err
	}

	defer func() { _ = bucket.Close() }()

	store := staging.New(bucket)

	changes, err := store.Changes(ctx, product)
	if err != nil {
		return nil, err
	}

	if len(changes) != 1 {
		return nil, fmt.Errorf("staging holds %d changes", len(changes))
	}

	return store.Signed(ctx, w.repository.Targets, changes[0])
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

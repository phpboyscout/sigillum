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

	_, err := releasetest.Publish(ctx, w.dir, time.Now())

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

func (w *world) stagedReleaseLists(ctx context.Context, product, file string) error {
	bucket, err := folder.Open(w.path(stagingFolder))
	if err != nil {
		return err
	}

	defer func() { _ = bucket.Close() }()

	changes, err := staging.New(bucket).Changes(ctx, product)
	if err != nil {
		return err
	}

	if len(changes) != 1 || changes[0].Role.Signed.Targets[file] == nil {
		return fmt.Errorf("staging holds %d changes, and the first doesn't list %s", len(changes), file)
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

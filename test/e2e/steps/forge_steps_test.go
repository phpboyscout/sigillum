package steps_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cucumber/godog"
)

const throwawayToken = "not-a-real-token"

// forgeWorld is the forges one scenario serves, and the environment that
// gives the binary a home of its own.
type forgeWorld struct {
	mine, projects *fakeForge
	home           string
	env            []string
}

func (f *forgeWorld) close() {
	for _, forge := range []*fakeForge{f.mine, f.projects} {
		if forge != nil {
			forge.server.Close()
		}
	}

	if f.home != "" {
		_ = os.RemoveAll(f.home)
	}
}

func registerForgeSteps(ctx *godog.ScenarioContext, w *world) {
	ctx.Given(`^my own config points sigillum at my forge$`, w.myConfigPointsAtMyForge)
	ctx.Given(`^I have cloned a project whose \.sigillum\.yaml points sigillum at another forge$`, w.clonedProjectPointsElsewhere)
	ctx.Given(`^I have trusted the project file$`, w.trustProjectFile)
	ctx.When(`^I run the self-update in the project$`, w.runSelfUpdate)
	ctx.Then(`^my forge was asked, with my token$`, func() error { return w.forge.mine.askedWithToken() })
	ctx.Then(`^the project's forge was asked, with my token$`, func() error { return w.forge.projects.askedWithToken() })
	ctx.Then(`^the project's forge was never contacted$`, func() error { return w.forge.projects.neverContacted() })
}

// fakeForge records the requests it gets and answers each with a 404.
type fakeForge struct {
	server *httptest.Server

	mu       sync.Mutex
	requests []string
	tokens   []string
}

func newFakeForge() *fakeForge {
	f := &fakeForge{}
	f.server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		f.tokens = append(f.tokens, r.Header.Get("Private-Token")+r.Header.Get("Authorization"))

		http.NotFound(rw, r)
	}))

	return f
}

func (f *fakeForge) config() []byte {
	return fmt.Appendf(nil, "gitlab:\n  url:\n    api: %s/api/v4\n", f.server.URL)
}

func (f *fakeForge) askedWithToken() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.requests) == 0 {
		return errors.New("the forge was never contacted")
	}

	for i, token := range f.tokens {
		if !strings.Contains(token, throwawayToken) {
			return fmt.Errorf("%s arrived without the token", f.requests[i])
		}
	}

	return nil
}

func (f *fakeForge) neverContacted() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.requests) != 0 {
		return fmt.Errorf("the forge was contacted: %s", strings.Join(f.requests, ", "))
	}

	return nil
}

func (w *world) myConfigPointsAtMyForge() error {
	home, err := os.MkdirTemp("", "sigillum-e2e-home-")
	if err != nil {
		return err
	}

	w.forge.home = home
	w.forge.mine = newFakeForge()
	w.forge.env = []string{"HOME=" + home, "XDG_CONFIG_HOME=", "GITLAB_TOKEN=" + throwawayToken}

	if err := os.Mkdir(filepath.Join(home, ".sigillum"), 0o700); err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(home, ".sigillum", "config.yaml"), w.forge.mine.config(), 0o600)
}

// clonedProjectPointsElsewhere keeps the project beside this package:
// sigillum never reads a project file from a temporary directory, so there
// the scenario would pass whatever the trust rules did.
func (w *world) clonedProjectPointsElsewhere() error {
	dir, err := os.MkdirTemp(".", "e2e-project-")
	if err != nil {
		return err
	}

	if w.dir, err = filepath.Abs(dir); err != nil {
		return err
	}

	if err := os.Mkdir(filepath.Join(w.dir, ".git"), 0o700); err != nil {
		return err
	}

	w.forge.projects = newFakeForge()

	return os.WriteFile(filepath.Join(w.dir, ".sigillum.yaml"), w.forge.projects.config(), 0o600)
}

func (w *world) trustProjectFile() error {
	if err := w.run("config", "trust", "--ci"); err != nil {
		return err
	}

	return w.commandSucceeds()
}

// runSelfUpdate leaves the exit status alone: both forges answer 404.
func (w *world) runSelfUpdate() error {
	return w.run("update", "--ci")
}

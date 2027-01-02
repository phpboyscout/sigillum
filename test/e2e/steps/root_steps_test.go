package steps_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cucumber/godog"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

const publishedFolder = "published"

func registerRootSteps(ctx *godog.ScenarioContext, w *world) {
	ctx.Given(`^the offline keys "([^"]*)"$`, w.haveOfflineKeys)
	ctx.Given(`^public keys for "([^"]*)"$`, w.havePublicKeys)
	ctx.Given(`^a plan for "([^"]*)" approved by "([^"]*)"$`, w.havePlan)
	ctx.Given(`^a plan for "([^"]*)" approved by "([^"]*)" in place of "([^"]*)"$`, w.havePlanReplacing)
	ctx.Given(`^"([^"]*)" approved by "([^"]*)" is published$`, w.havePublished)
	ctx.When(`^I prepare a new repository in "([^"]*)"$`, w.prepareNewRepository)
	ctx.When(`^I prepare the change in "([^"]*)"$`, w.prepareChange)
	ctx.When(`^the holders? of "([^"]*)" signs? "([^"]*)"$`, w.holdersSign)
	ctx.When(`^the holder of "([^"]*)" gets the passphrase wrong for "([^"]*)"$`, w.holderGetsItWrong)
	ctx.When(`^I check the folder "([^"]*)"$`, w.checkFolder)
	ctx.When(`^I make the offline key "([^"]*)" without a terminal$`, w.makeKeyInAPipeline)
	ctx.Then(`^stdout mentions "([^"]*)"$`, w.stdoutMentions)
	ctx.Then(`^a TUF client trusts the last step of "([^"]*)"$`, w.clientTrustsLastStep)
}

func (w *world) askingForPassphrases(turns []turn, args ...string) error {
	bin, err := sigillumBinary()
	if err != nil {
		return err
	}

	cmd := exec.Command(bin, args...)
	cmd.Dir = w.dir
	err = w.converseOnTerminal(cmd, turns)
	w.stderr = w.stdout

	return err
}

func (w *world) haveOfflineKeys(names string) error {
	for name := range strings.SplitSeq(names, ", ") {
		secret := name + " secret\n"
		if err := w.askingForPassphrases([]turn{
			{question: "New passphrase: ", answer: secret, hidden: true},
			{question: "The same again: ", answer: secret, hidden: true},
		}, "root", "key", name+".pem"); err != nil {
			return err
		}

		if w.exitErr != nil {
			return fmt.Errorf("making %s: %w\n%s", name, w.exitErr, w.stdout)
		}

		if strings.Contains(w.stdout, strings.TrimSpace(secret)) {
			return fmt.Errorf("the terminal showed the passphrase:\n%s", w.stdout)
		}
	}

	return nil
}

func (w *world) makeKeyInAPipeline(name string) error {
	return w.run("root", "key", name+".pem")
}

func (w *world) stdoutMentions(want string) error {
	if !strings.Contains(w.stdout, want) {
		return fmt.Errorf("stdout does not mention %q:\n%s", want, w.stdout)
	}

	return nil
}

func (w *world) havePublicKeys(names string) error {
	for name := range strings.SplitSeq(names, ", ") {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}

		der, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return err
		}

		if err := os.WriteFile(w.path(name+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
			return err
		}
	}

	return nil
}

func (w *world) havePlan(product, approver string) error {
	return w.writePlan(product, "{key: "+approver+".pub}")
}

func (w *world) havePlanReplacing(product, approver, old string) error {
	return w.writePlan(product, "{key: "+approver+".pub, replaces: ["+old+".pub]}")
}

func (w *world) writePlan(product, approver string) error {
	plan := `version: 1
root: {keys: [root-1.pub, root-2.pub, root-3.pub]}
targets: {keys: [top-1.pub, top-2.pub]}
online: online.pub
products:
  - name: ` + product + `
    ci_key: ci.pub
    notary_key: notary.pub
    approvers: [` + approver + `]
`

	return os.WriteFile(w.path("plan.yaml"), []byte(plan), 0o600)
}

func (w *world) prepareNewRepository(folder string) error {
	return w.run("root", "prepare", "--plan", "plan.yaml", "--first", "--out", folder)
}

func (w *world) prepareChange(folder string) error {
	return w.run("root", "prepare", "--plan", "plan.yaml", "--current", publishedFolder, "--out", folder)
}

func (w *world) checkFolder(folder string) error {
	return w.run("root", "check", folder)
}

func (w *world) holdersSign(names, folder string) error {
	for name := range strings.SplitSeq(names, ", ") {
		if err := w.signFolder(name, name+" secret", folder); err != nil {
			return err
		}
	}

	return nil
}

func (w *world) holderGetsItWrong(name, folder string) error {
	return w.signFolder(name, "not the secret", folder)
}

func (w *world) signFolder(name, secret, folder string) error {
	return w.askingForPassphrases([]turn{{question: "Passphrase for " + name + ".pem: ", answer: secret + "\n", hidden: true}},
		"root", "sign", folder, "--key", name+".pem")
}

func (w *world) havePublished(product, approver string) error {
	const folder = "first-ceremony"

	if err := w.havePlan(product, approver); err != nil {
		return err
	}

	if err := w.prepareNewRepository(folder); err != nil {
		return err
	}

	if err := w.holdersSign("top-1, top-2, root-1, root-2", folder); err != nil {
		return err
	}

	if err := w.checkFolder(folder); err != nil {
		return err
	}

	if w.exitErr != nil {
		return fmt.Errorf("the first ceremony: %w\n%s", w.exitErr, w.stderr)
	}

	return os.Rename(w.path(filepath.Join(folder, "step-1")), w.path(publishedFolder))
}

// clientTrustsLastStep starts from the first root, as an installed tool does.
func (w *world) clientTrustsLastStep(folder string) error {
	roots, targets, err := w.metadataFiles(folder)
	if err != nil {
		return err
	}

	first, err := os.ReadFile(roots[0])
	if err != nil {
		return err
	}

	trusted, err := trustedmetadata.New(first)
	if err != nil {
		return fmt.Errorf("the first root: %w", err)
	}

	for _, path := range roots[1:] {
		next, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		if _, err := trusted.UpdateRoot(next); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}

	last, err := metadata.Targets().FromFile(targets[len(targets)-1])
	if err != nil {
		return err
	}

	return trusted.Root.VerifyDelegate(metadata.TARGETS, last)
}

func (w *world) metadataFiles(folder string) (roots, targets []string, err error) {
	for _, pattern := range []string{publishedFolder, filepath.Join(folder, "step-*")} {
		for suffix, files := range map[string]*[]string{"*.root.json": &roots, "*.targets.json": &targets} {
			found, err := filepath.Glob(w.path(filepath.Join(pattern, suffix)))
			if err != nil {
				return nil, nil, err
			}

			*files = append(*files, found...)
		}
	}

	if len(roots) == 0 || len(targets) == 0 {
		return nil, nil, fmt.Errorf("%s holds %d roots and %d targets", folder, len(roots), len(targets))
	}

	return roots, targets, nil
}

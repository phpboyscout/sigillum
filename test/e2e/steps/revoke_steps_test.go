package steps_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/creack/pty"
	"github.com/cucumber/godog"

	"gitlab.com/phpboyscout/go/signing-trust/revocation"
)

const (
	interrupt     = "\x03"
	terminalLimit = 30 * time.Second
	hiddenLimit   = 10 * time.Second
)

func registerRevokeSteps(ctx *godog.ScenarioContext, w *world) {
	ctx.When(`^I issue the first revocation list and answer "([^"]*)"$`, w.issueFirstListAnswering)
	ctx.When(`^I issue the first revocation list and interrupt it$`, w.interruptTheFirstList)
	ctx.When(`^I issue the first revocation list without a terminal$`, w.issueFirstListInAPipeline)
	ctx.When(`^I issue the first revocation list with the key from a pipe$`, w.issueFirstListFromAPipe)
	ctx.When(`^I issue the first revocation list with an empty pipe for a key$`, w.issueFirstListFromAnEmptyPipe)
	ctx.Given(`^I have issued the first revocation list$`, w.haveIssuedTheFirstList)
	ctx.Given(`^a bad plugin build "([^"]*)" and "([^"]*)"$`, w.badPluginBuilds)
	ctx.When(`^I revoke both builds after that list and answer "([^"]*)"$`, w.revokeBothBuilds)
	ctx.Then(`^the terminal showed both digests in full$`, w.terminalShowedBothDigests)
	ctx.Then(`^a tool that reads the list at "([^"]*)" is at epoch (\d+) and refuses nothing$`, w.toolRefusesNothing)
	ctx.Then(`^a tool that reads the list at "([^"]*)" is at epoch (\d+) and refuses both builds$`, w.toolRefusesBothBuilds)
}

func revokeArgs(keyID, dir string, args ...string) []string {
	return append([]string{"revoke", "--tool", "demo", "--backend", "local", "--key-id", keyID, "--output-dir", dir}, args...)
}

// turn is one question a program asks, and what is typed when it does.
type turn struct {
	question, answer string
	// hidden means that the terminal must not show the answer.
	hidden bool
}

// runOnTerminal types answer when revoke asks for the tool's name.
func (w *world) runOnTerminal(answer string, pipe []byte, args ...string) error {
	bin, err := sigillumBinary()
	if err != nil {
		return err
	}

	var stderr bytes.Buffer

	cmd := exec.Command(bin, args...)
	cmd.Dir = w.dir
	cmd.Stderr = &stderr

	// The program reads pipe from /dev/fd/3.
	if pipe != nil {
		r, pw, err := os.Pipe()
		if err != nil {
			return err
		}

		defer func() { _ = r.Close() }()

		if _, err := pw.Write(pipe); err != nil {
			return err
		}

		if err := pw.Close(); err != nil {
			return err
		}

		cmd.ExtraFiles = []*os.File{r}
	}

	err = w.converseOnTerminal(cmd, []turn{{question: "anything else to stop: ", answer: answer}})
	w.stderr = stderr.String()

	return err
}

// converseOnTerminal runs cmd on a pseudo-terminal and takes the turns in order. A
// program that never asks is left to finish by itself. Standard error goes to the
// terminal too, unless cmd sends it elsewhere.
func (w *world) converseOnTerminal(cmd *exec.Cmd, turns []turn) error {
	terminal, err := pty.Start(cmd)
	if err != nil {
		return err
	}

	defer func() { _ = terminal.Close() }()

	timer := time.AfterFunc(terminalLimit, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()

	w.stdout, err = converse(terminal, turns)
	w.exitErr = cmd.Wait()

	return err
}

// waitUntilHidden waits for the program to stop the terminal showing what is typed.
// It does that just after its prompt, and a person is never fast enough to notice.
func waitUntilHidden(terminal *os.File) error {
	for deadline := time.Now().Add(hiddenLimit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		stty := exec.Command("stty", "-a")
		stty.Stdin = terminal

		settings, err := stty.Output()
		if err != nil {
			return fmt.Errorf("reading the terminal's settings: %w", err)
		}

		if slices.Contains(strings.Fields(string(settings)), "-echo") {
			return nil
		}
	}

	return errors.New("the program asked for a secret, and the terminal would show it")
}

func converse(terminal *os.File, turns []turn) (string, error) {
	var seen strings.Builder

	buf := make([]byte, 4096)
	read := 0

	for {
		n, err := terminal.Read(buf)
		seen.Write(buf[:n])

		for len(turns) > 0 {
			_, after, asked := strings.Cut(seen.String()[read:], turns[0].question)
			if !asked {
				break
			}

			read = seen.Len() - len(after)

			if turns[0].hidden {
				if err := waitUntilHidden(terminal); err != nil {
					return seen.String(), err
				}
			}

			if _, err := io.WriteString(terminal, turns[0].answer); err != nil {
				return seen.String(), err
			}

			turns = turns[1:]
		}

		// Linux reports EIO, not EOF, once the program has closed the terminal.
		if err != nil {
			return seen.String(), nil //nolint:nilerr // see above
		}
	}
}

func (w *world) issueFirstListAnswering(answer string) error {
	return w.runOnTerminal(answer+"\n", nil, revokeArgs("demo.pem", "first", "--first")...)
}

func (w *world) interruptTheFirstList() error {
	return w.runOnTerminal(interrupt, nil, revokeArgs("demo.pem", "first", "--first")...)
}

func (w *world) issueFirstListInAPipeline() error {
	return w.run(revokeArgs("demo.pem", "first", "--first")...)
}

func (w *world) issueFirstListFromAPipe() error {
	key, err := os.ReadFile(w.path("demo.pem"))
	if err != nil {
		return err
	}

	if err := os.Remove(w.path("demo.pem")); err != nil {
		return err
	}

	if err := w.runOnTerminal("demo\n", key, revokeArgs("/dev/fd/3", "first", "--first")...); err != nil {
		return err
	}

	return os.WriteFile(w.path("demo.pem"), key, 0o600)
}

func (w *world) issueFirstListFromAnEmptyPipe() error {
	return w.runOnTerminal("demo\n", []byte{}, revokeArgs("/dev/fd/3", "first", "--first")...)
}

func (w *world) haveIssuedTheFirstList() error {
	if err := w.issueFirstListAnswering("demo"); err != nil {
		return err
	}

	return w.commandSucceeds()
}

// badPluginBuilds copies the sigillum binary, so each is a real executable, and
// makes their digests differ.
func (w *world) badPluginBuilds(first, second string) error {
	bin, err := sigillumBinary()
	if err != nil {
		return err
	}

	exe, err := os.ReadFile(bin)
	if err != nil {
		return err
	}

	w.badBuilds = nil

	for _, name := range []string{first, second} {
		if err := os.MkdirAll(filepath.Dir(w.path(name)), 0o750); err != nil {
			return err
		}

		exe = append(exe, name...)
		if err := os.WriteFile(w.path(name), exe, 0o600); err != nil {
			return err
		}

		w.badBuilds = append(w.badBuilds, name)
	}

	return nil
}

func (w *world) revokeBothBuilds(answer string) error {
	args := revokeArgs("demo.pem", "second", "--previous", "first/"+revocation.ListFile)
	for _, name := range w.badBuilds {
		args = append(args, "--build-file", name)
	}

	return w.runOnTerminal(answer+"\n", nil, args...)
}

func (w *world) badDigests() ([]string, error) {
	digests := make([]string, 0, len(w.badBuilds))

	for _, name := range w.badBuilds {
		data, err := os.ReadFile(w.path(name))
		if err != nil {
			return nil, err
		}

		sum := sha256.Sum256(data)
		digests = append(digests, "sha256:"+hex.EncodeToString(sum[:]))
	}

	return digests, nil
}

func (w *world) terminalShowedBothDigests() error {
	digests, err := w.badDigests()
	if err != nil {
		return err
	}

	for _, d := range digests {
		if !strings.Contains(w.stdout, d) {
			return fmt.Errorf("the terminal did not show %s:\n%s", d, w.stdout)
		}
	}

	return nil
}

// recordFrom merges the list in dir into an empty record, as an installed tool
// does, checking it against the key `keys minisign` derives.
func (w *world) recordFrom(dir string) (revocation.Record, error) {
	if err := w.run("keys", "minisign", "--backend", "local", "--key-id", "demo.pem"); err != nil {
		return revocation.Record{}, err
	}

	if err := w.commandSucceeds(); err != nil {
		return revocation.Record{}, err
	}

	authority, err := revocation.NewAuthority(strings.TrimSpace(w.stdout))
	if err != nil {
		return revocation.Record{}, err
	}

	list, err := os.ReadFile(w.path(dir + "/" + revocation.ListFile))
	if err != nil {
		return revocation.Record{}, err
	}

	signature, err := os.ReadFile(w.path(dir + "/" + revocation.SignatureFile))
	if err != nil {
		return revocation.Record{}, err
	}

	l, err := authority.Verify("demo", list, signature)
	if err != nil {
		return revocation.Record{}, err
	}

	rec, _, err := revocation.Record{}.Merge(l)

	return rec, err
}

func (w *world) toolRefusesNothing(dir string, epoch uint64) error {
	rec, err := w.recordFrom(dir)
	if err != nil {
		return err
	}

	if rec.Epoch() != epoch || len(rec.Keys())+len(rec.Builds())+len(rec.HostVersions()) != 0 {
		return fmt.Errorf("the record is at epoch %d with %v, want an empty one at epoch %d", rec.Epoch(), rec.Builds(), epoch)
	}

	return nil
}

func (w *world) toolRefusesBothBuilds(dir string, epoch uint64) error {
	rec, err := w.recordFrom(dir)
	if err != nil {
		return err
	}

	digests, err := w.badDigests()
	if err != nil {
		return err
	}

	if rec.Epoch() != epoch || len(digests) != 2 {
		return fmt.Errorf("the record is at epoch %d with %d builds to check, want epoch %d and 2", rec.Epoch(), len(digests), epoch)
	}

	for _, d := range digests {
		if _, revoked, err := rec.BuildRevoked(d); err != nil || !revoked {
			return errors.Join(fmt.Errorf("%s is not revoked", d), err)
		}
	}

	return nil
}

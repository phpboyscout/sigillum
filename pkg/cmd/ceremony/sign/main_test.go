package sign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
	"gitlab.com/phpboyscout/sigillum/internal/passphrase"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony/check"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony/prepare"
)

const plan = `version: 1
root: {keys: [root-1.pub, root-2.pub]}
targets: {keys: [top-1.pub, top-2.pub]}
online: online.pub
products:
  - {name: widget, ci_key: ci.pub, notary_key: notary.pub, approvers: [{key: alice.pub}]}
`

func table(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plan.yaml"), []byte(plan), 0o600))

	for _, name := range []string{"root-1", "root-2", "top-1", "top-2", "online", "ci", "notary", "alice", "stranger"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		private, err := local.EncryptPKCS8(key, []byte(name))
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		require.NoError(t, err)

		public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".pem"), private, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".pub"), public, 0o600))
	}

	return dir
}

func run(cmd *cobra.Command, args ...string) (string, error) {
	var out bytes.Buffer

	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(&out)

	err := cmd.Execute()

	return out.String(), err
}

func prepareFirst(t *testing.T, dir string) string {
	t.Helper()

	folder := filepath.Join(dir, "signing")
	out, err := run(prepare.NewCmdPrepare(&props.Props{}).Command, "--plan", filepath.Join(dir, "plan.yaml"), "--first", "--out", folder)
	require.NoError(t, err)
	assert.Contains(t, out, "  Root 1, until ")
	assert.Contains(t, out, "(alice.pub)")
	assert.Contains(t, out, "Warning: Every root key is needed")

	return folder
}

// with signs as name, and reports whether anyone was asked for a passphrase.
func with(dir, name, secret, folder string) (string, bool, error) {
	asked := false

	out, err := run(newCmd(func(string) ([]byte, error) {
		asked = true

		return []byte(secret), nil
	}).Command, folder, "--key", filepath.Join(dir, name+".pem"))

	return out, asked, err
}

func TestACeremony(t *testing.T) {
	t.Parallel()

	dir := table(t)
	folder := prepareFirst(t, dir)

	out, _, err := with(dir, "root-1", "root-1", folder)
	require.ErrorContains(t, err, "once the top-level keys have signed")
	assert.Contains(t, out, "Not signed yet")

	out, err = run(check.NewCmdCheck(&props.Props{}).Command, folder)
	require.ErrorIs(t, err, check.ErrUnfinished)
	assert.NotContains(t, out, "Finished.")

	for _, name := range []string{"top-1", "top-2", "root-1"} {
		out, _, err = with(dir, name, name, folder)
		require.NoError(t, err)
		assert.Contains(t, out, "Signed ")
		assert.Contains(t, out, "+ widget: notary required", "the changes come before the passphrase")
	}

	out, _, err = with(dir, "root-1", "root-1", folder)
	require.NoError(t, err)
	assert.Contains(t, out, "Signed before by this key: root in step-1")

	out, err = run(check.NewCmdCheck(&props.Props{}).Command, folder)
	require.True(t, errors.Is(err, check.ErrUnfinished))
	assert.Contains(t, out, "step-1 targets: 2 of the 2 signatures")
	assert.Contains(t, out, "step-1 root: 1 of the 2 signatures")
	assert.Contains(t, out, "  not signed: ")

	_, _, err = with(dir, "root-2", "root-2", folder)
	require.NoError(t, err)

	out, err = run(check.NewCmdCheck(&props.Props{}).Command, folder)
	require.NoError(t, err)
	assert.Contains(t, out, "Finished.")

	// The same plan, with a new approver who says that they replace somebody unknown.
	changed := strings.Replace(plan, "{key: alice.pub}", "{key: alice.pub}, {key: stranger.pub, replaces: [root-1.pub]}", 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plan.yaml"), []byte(changed), 0o600))

	out, err = run(prepare.NewCmdPrepare(&props.Props{}).Command, "--plan", filepath.Join(dir, "plan.yaml"),
		"--current", filepath.Join(folder, "step-1"), "--out", filepath.Join(dir, "next"))
	require.NoError(t, err)
	assert.Contains(t, out, "Check the plan: widget: nothing published lists")
	assert.NotContains(t, out, "  Root ", "it doesn't change")
}

func TestEveryFileHasToBeFinished(t *testing.T) {
	t.Parallel()

	dir := table(t)
	folder := prepareFirst(t, dir)

	for _, name := range []string{"top-1", "top-2", "root-1", "root-2"} {
		_, _, err := with(dir, name, name, folder)
		require.NoError(t, err)
	}

	path := filepath.Join(folder, "step-1", "1.targets.json")
	targets, err := metadata.Targets().FromFile(path)
	require.NoError(t, err)
	targets.Signatures = targets.Signatures[:1]
	require.NoError(t, targets.ToFile(path, false))

	_, err = run(check.NewCmdCheck(&props.Props{}).Command, folder)
	require.ErrorIs(t, err, check.ErrUnfinished, "a finished root doesn't make up for its targets")
}

func TestNothingIsSigned(t *testing.T) {
	t.Parallel()

	dir := table(t)
	folder := prepareFirst(t, dir)
	file := filepath.Join(folder, "step-1", "1.targets.json")
	before, err := os.ReadFile(file)
	require.NoError(t, err)

	_, _, err = with(dir, "top-1", "wrong", folder)
	require.ErrorContains(t, err, "--key")

	_, _, err = with(dir, "stranger", "stranger", folder)
	require.ErrorIs(t, err, ceremony.ErrNotListed)

	_, err = run(newCmd(passphrase.Terminal).Command, folder, "--key", filepath.Join(dir, "none.pem"))
	require.Error(t, err)

	after, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, before, after)

	// Nobody types a passphrase for a folder that was tampered with.
	require.NoError(t, os.WriteFile(file, bytes.Replace(after, []byte(`"terminating":true`), []byte(`"terminating":false`), 1), 0o600)) //nolint:gosec // the test made this path

	_, asked, err := with(dir, "top-1", "top-1", folder)
	require.Error(t, err)
	assert.False(t, asked)
}

func TestPrepareKeepsToOneFolder(t *testing.T) {
	t.Parallel()

	dir := table(t)
	folder := prepareFirst(t, dir)
	planPath := filepath.Join(dir, "plan.yaml")

	for name, args := range map[string][]string{
		"neither current nor first": {"--plan", planPath, "--out", filepath.Join(dir, "other")},
		"both":                      {"--plan", planPath, "--out", filepath.Join(dir, "other"), "--first", "--current", folder},
		"a folder in use":           {"--plan", planPath, "--out", folder, "--first"},
		"nothing published":         {"--plan", planPath, "--out", filepath.Join(dir, "other"), "--current", dir},
		"no such plan":              {"--plan", "none.yaml", "--out", filepath.Join(dir, "other"), "--first"},
	} {
		_, err := run(prepare.NewCmdPrepare(&props.Props{}).Command, args...)
		require.Error(t, err, name)
		assert.NoDirExists(t, filepath.Join(dir, "other"), name)
	}
}

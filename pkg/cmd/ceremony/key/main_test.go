package key

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
	"gitlab.com/phpboyscout/sigillum/internal/passphrase"
)

func typing(answers ...string) passphrase.Asker {
	return func(string) ([]byte, error) {
		if len(answers) == 0 {
			return nil, passphrase.ErrNoTerminal
		}

		answer := answers[0]
		answers = answers[1:]

		return []byte(answer), nil
	}
}

func makeKey(ask passphrase.Asker, path string) (string, error) {
	var out bytes.Buffer

	cmd := newCmd(ask)
	cmd.SetArgs([]string{path})
	cmd.SetOut(&out)
	cmd.SetErr(&out)

	err := cmd.Execute()

	return out.String(), err
}

func TestTheKeyIsEncryptedAndItsHalvesMatch(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "root-1.pem")
	out, err := makeKey(typing("correct horse", "correct horse"), path)
	require.NoError(t, err)

	private, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(private), "BEGIN ENCRYPTED PRIVATE KEY")

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	signer, err := local.NewSigner(t.Context(), path, local.WithPassphrase(func(context.Context, string) ([]byte, error) {
		return []byte("correct horse"), nil
	}))
	require.NoError(t, err)

	public, err := os.ReadFile(filepath.Join(filepath.Dir(path), "root-1.pub"))
	require.NoError(t, err)
	listed, err := ceremony.ParsePublicKey(public)
	require.NoError(t, err)
	half, err := listed.ToPublicKey()
	require.NoError(t, err)
	assert.True(t, signer.Public().(*ecdsa.PublicKey).Equal(half))

	id, err := listed.ID()
	require.NoError(t, err)
	assert.Contains(t, out, "Key "+id)
}

func TestNoKeyIsMade(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		ask  passphrase.Asker
		file string
		says string
	}{
		"an empty passphrase":        {typing("", ""), "k.pem", "the passphrase is empty"},
		"two different passphrases":  {typing("one", "two"), "k.pem", "differ"},
		"no terminal":                {typing(), "k.pem", "terminal"},
		"a terminal that goes away":  {typing("one"), "k.pem", "terminal"},
		"the public half's own name": {typing("one", "one"), "k.pub", "another extension"},
	} {
		dir := t.TempDir()
		_, err := makeKey(c.ask, filepath.Join(dir, c.file))
		require.ErrorContains(t, err, c.says, name)

		left, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, left, name)
	}
}

func TestNeitherHalfIsOverwritten(t *testing.T) {
	t.Parallel()

	for _, existing := range []string{"k.pem", "k.pub"} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, existing), []byte("mine"), 0o600))

		_, err := makeKey(typing("one", "one"), filepath.Join(dir, "k.pem"))
		require.Error(t, err)

		left, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, left, 1)

		content, err := os.ReadFile(filepath.Join(dir, existing))
		require.NoError(t, err)
		assert.Equal(t, "mine", string(content))
	}
}

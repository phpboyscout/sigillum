package revoke

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/signing-trust/revocation"

	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func useKey(t *testing.T, signer crypto.Signer) string {
	t.Helper()

	signtest.Register(t, &signtest.Backend{BackendName: "fake", Signer: signer})

	key, err := signcmd.MinisignPublicKey(signer)
	require.NoError(t, err)

	return key.Encode()
}

func run(t *testing.T, stdin io.Reader, terminal bool, args ...string) (string, error) {
	t.Helper()

	return runContext(t.Context(), stdin, terminal, args...)
}

func runContext(ctx context.Context, stdin io.Reader, terminal bool, args ...string) (string, error) {
	cmd := newCmd(signtest.Props(), func(io.Reader, io.Writer) bool { return terminal }).Command //nolint:contextcheck // ExecuteContext passes it
	cmd.SetArgs(append([]string{"--backend", "fake", "--key-id", "ignored", "--tool", "demo"}, args...))

	var out bytes.Buffer
	cmd.SetIn(stdin)
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true

	err := cmd.ExecuteContext(ctx)

	return out.String(), err
}

func say(answer string) io.Reader { return strings.NewReader(answer) }

func readList(t *testing.T, authority, dir string) *revocation.List {
	t.Helper()

	list, err := os.ReadFile(filepath.Join(dir, revocation.ListFile))
	require.NoError(t, err)
	signature, err := os.ReadFile(filepath.Join(dir, revocation.SignatureFile))
	require.NoError(t, err)

	a, err := revocation.NewAuthority(authority)
	require.NoError(t, err)

	l, err := a.Verify("demo", list, signature)
	require.NoError(t, err)

	return l
}

// issueFirst signs a first list revoking digestA, and returns its path.
func issueFirst(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	_, err := run(t, say("demo\n"), true, "--first", "--build", digestA, "--output-dir", dir)
	require.NoError(t, err)

	return filepath.Join(dir, revocation.ListFile)
}

func pluginKey(t *testing.T, name string) (path, fingerprint string) {
	t.Helper()

	e, err := openpgp.NewEntity(name, "", "plugins@example.test", nil)
	require.NoError(t, err)

	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	require.NoError(t, e.Serialize(w))
	require.NoError(t, w.Close())

	path = signtest.WriteFile(t, t.TempDir(), "plugins.asc", buf.String())
	fingerprint, err = signcmd.ReadFingerprint(buf.Bytes())
	require.NoError(t, err)

	return path, fingerprint
}

func TestRunRevoke_TheEmptyFirstList(t *testing.T) {
	authority := useKey(t, signtest.Ed25519Key())
	dir := filepath.Join(t.TempDir(), "out")

	out, err := run(t, say("demo\n"), true, "--first", "--output-dir", dir)
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(out, "FIRST LIST for demo: use this only if demo has never published one\n"), out)
	assert.Contains(t, out, "Signing with authority "+authority+"\n")
	assert.Contains(t, out, "New in this list: nothing\n")
	assert.NotContains(t, out, "can't be undone", "an empty list revokes nothing")

	l := readList(t, authority, dir)
	assert.EqualValues(t, 1, l.Epoch)
	assert.Empty(t, l.Keys)
	assert.Empty(t, l.Builds)
	assert.Empty(t, l.HostVersions)

	for _, name := range []string{revocation.ListFile, revocation.SignatureFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "%s is published", name)
	}
}

func TestRunRevoke_ShowsAndSignsEverythingAskedFor(t *testing.T) {
	authority := useKey(t, signtest.Ed25519Key())
	previous := issueFirst(t)
	dir := t.TempDir()
	keyPath, fingerprint := pluginKey(t, "Demo\u202eplugins")

	exe, err := os.Executable()
	require.NoError(t, err)

	out, err := run(t, say("demo\n"), true, "--previous", previous, "--output-dir", dir, "--since", "2026-11-01T10:00:00+01:00",
		"--key-file", keyPath, "--build-file", exe, "--build", digestB, "--build", digestA, "--host-version", "v1.4.0")
	require.NoError(t, err)

	l := readList(t, authority, dir)
	assert.EqualValues(t, 2, l.Epoch)
	require.Len(t, l.Builds, 3)

	rec, changed, err := revocation.Record{}.Merge(l)
	require.NoError(t, err)
	assert.True(t, changed)

	since, revoked, err := rec.KeyRevoked(fingerprint)
	require.NoError(t, err)
	assert.True(t, revoked)
	assert.Equal(t, "2026-11-01T09:00:00Z", since.Format("2006-01-02T15:04:05Z07:00"))

	_, revoked, err = rec.HostVersionRevoked("1.4.0")
	require.NoError(t, err)
	assert.True(t, revoked)

	for _, b := range l.Builds {
		_, revoked, err = rec.BuildRevoked(b.Digest)
		require.NoError(t, err)
		assert.True(t, revoked)

		if b.Digest != digestA {
			assert.Contains(t, out, "                "+b.Digest+"\n", "every new digest is shown in full")
		}
	}

	for _, want := range []string{
		"Revocation list for demo, epoch 2\nPrevious list: epoch 1, issued " + l.IssuedAt.Format("2006-01-02") + "\n",
		"Dated 2026-11-01T09:00:00Z for users\n",
		"New in this list: 1 key, 2 builds, 1 host version\n",
		`"Demo\u202eplugins <plugins@example.test>"`,
		fingerprint,
		exe,
		"build         not checked against a file\n",
		"host version  1.4.0\n",
		"Warning: the previous list already revokes " + digestA,
		"Carried over: 0 keys, 1 build, 0 host versions\n",
		"A revoke can't be undone.",
		"Type demo to sign, or anything else to stop: ",
	} {
		assert.Contains(t, out, want)
	}
}

func TestRunRevoke_SignsNothingUnlessTheToolIsNamed(t *testing.T) {
	useKey(t, signtest.Ed25519Key())

	for name, answer := range map[string]string{
		"yes": "yes\n", "another case": "Demo\n", "only return": "\n", "end of input": "", "no return": "demo",
	} {
		dir := filepath.Join(t.TempDir(), "out")

		_, err := run(t, say(answer), true, "--first", "--output-dir", dir)
		require.ErrorContains(t, err, "nothing was signed", name)
		assert.NoDirExists(t, dir, name)
	}
}

func TestRunRevoke_StopsWhenInterrupted(t *testing.T) {
	useKey(t, signtest.Ed25519Key())

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	never, w := io.Pipe()
	defer func() { _ = w.Close() }()

	dir := filepath.Join(t.TempDir(), "out")
	_, err := runContext(ctx, never, true, "--first", "--output-dir", dir)
	require.ErrorIs(t, err, context.Canceled)
	assert.NoDirExists(t, dir)
}

func TestRunRevoke_RefusesWithoutATerminalBeforeReadingTheKey(t *testing.T) {
	backend := &signtest.Backend{BackendName: "fake", Signer: signtest.Ed25519Key()}
	signtest.Register(t, backend)

	_, err := run(t, say("demo\n"), false, "--first", "--output-dir", t.TempDir())
	require.ErrorContains(t, err, "must run in a terminal")
	assert.Empty(t, backend.KeyIDs)
}

func TestRunRevoke_OnlyARealTerminalCounts(t *testing.T) {
	t.Parallel()

	r, w, err := os.Pipe()
	require.NoError(t, err)

	defer func() { _, _ = r.Close(), w.Close() }()

	master, tty, err := pty.Open()
	require.NoError(t, err)

	defer func() { _, _ = tty.Close(), master.Close() }()

	assert.True(t, onTerminal(tty, tty), "a terminal")
	assert.False(t, onTerminal(tty, w), "the question goes to a pipe")
	assert.False(t, onTerminal(r, tty), "the answer comes from a pipe")
	assert.False(t, onTerminal(r, w), "a pipe")
	assert.False(t, onTerminal(say("demo\n"), io.Discard), "not a file")
}

func TestRunRevoke_FollowsAChangedAuthorityKey(t *testing.T) {
	old := useKey(t, signtest.Ed25519Key())
	previous := issueFirst(t)

	_, next, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	authority := useKey(t, next)
	dir := t.TempDir()

	_, err = run(t, say("demo\n"), true, "--previous", previous, "--output-dir", dir)
	require.ErrorIs(t, err, revocation.ErrSignatureInvalid)
	require.ErrorContains(t, err, "--previous-authority")

	out, err := run(t, say("demo\n"), true, "--previous", previous, "--previous-authority", old, "--output-dir", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "Previous authority "+old+"\nSigning with authority "+authority+"\n")

	l := readList(t, authority, dir)
	assert.EqualValues(t, 2, l.Epoch)
	assert.Len(t, l.Builds, 1)
}

func TestRunRevoke_NamingTheSameAuthorityTwiceIsNotAChange(t *testing.T) {
	authority := useKey(t, signtest.Ed25519Key())

	_, err := run(t, say("demo\n"), true, "--previous", issueFirst(t), "--previous-authority", authority, "--output-dir", t.TempDir())
	require.ErrorContains(t, err, "nothing to revoke")
}

func TestRunRevoke_FollowsARenamedTool(t *testing.T) {
	authority := useKey(t, signtest.Ed25519Key())
	first, dir := t.TempDir(), t.TempDir()

	_, err := run(t, say("old\n"), true, "--tool", "old", "--first", "--build", digestA, "--output-dir", first)
	require.NoError(t, err)

	previous := filepath.Join(first, revocation.ListFile)

	_, err = run(t, say("demo\n"), true, "--previous", previous, "--output-dir", dir)
	require.ErrorIs(t, err, revocation.ErrWrongTool)
	require.ErrorContains(t, err, "--previous-tool")

	out, err := run(t, say("demo\n"), true, "--previous", previous, "--previous-tool", "old", "--output-dir", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "for the old name old\n")

	l := readList(t, authority, dir)
	assert.EqualValues(t, 1, l.Epoch)
	assert.Len(t, l.Builds, 1)
}

func TestRunRevoke_ReplacesFilesOnlyWithForce(t *testing.T) {
	authority := useKey(t, signtest.Ed25519Key())
	previous := issueFirst(t)
	dir := filepath.Dir(previous)

	out, err := run(t, say("demo\n"), true, "--previous", previous, "--build", digestB, "--output-dir", dir)
	require.ErrorIs(t, err, signcmd.ErrKeyFileExists)
	assert.Empty(t, out, "it refuses before it asks")
	assert.EqualValues(t, 1, readList(t, authority, dir).Epoch)

	out, err = run(t, say("demo\n"), true, "--previous", previous, "--build", digestB, "--output-dir", dir, "--force")
	require.NoError(t, err)
	assert.Contains(t, out, "New in this list: 1 build\n")
	assert.EqualValues(t, 2, readList(t, authority, dir).Epoch)
}

func TestRunRevoke_AFailedSignatureWriteKeepsTheEarlierPair(t *testing.T) {
	authority := useKey(t, signtest.Ed25519Key())
	first := issueFirst(t)
	dir := t.TempDir()

	list, err := os.ReadFile(first)
	require.NoError(t, err)
	signtest.WriteFile(t, dir, revocation.ListFile, string(list))
	// Nothing can replace a directory that holds a file.
	require.NoError(t, os.MkdirAll(filepath.Join(dir, revocation.SignatureFile, "held"), 0o700))

	_, err = run(t, say("demo\n"), true, "--previous", first, "--build", digestB, "--output-dir", dir, "--force")
	require.ErrorContains(t, err, "was restored to the earlier list")

	got, err := os.ReadFile(filepath.Join(dir, revocation.ListFile))
	require.NoError(t, err)
	assert.Equal(t, string(list), string(got))
	assert.EqualValues(t, 1, readList(t, authority, filepath.Dir(first)).Epoch)
}

// wrongSigner claims one key and signs with another.
type wrongSigner struct{ ed25519.PrivateKey }

func (wrongSigner) Public() crypto.PublicKey {
	pub, _, _ := ed25519.GenerateKey(nil)

	return pub
}

func TestRunRevoke_WritesNothingWhenItsOwnSignatureDoesNotVerify(t *testing.T) {
	signtest.Register(t, &signtest.Backend{BackendName: "fake", Signer: wrongSigner{signtest.Ed25519Key()}})

	dir := filepath.Join(t.TempDir(), "out")
	_, err := run(t, say("demo\n"), true, "--first", "--output-dir", dir)
	require.Error(t, err)
	assert.NoDirExists(t, dir)
}

func TestRunRevoke_Refusals(t *testing.T) {
	useKey(t, signtest.Ed25519Key())

	previous := issueFirst(t)
	unsigned := signtest.WriteFile(t, t.TempDir(), revocation.ListFile, "{}")

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"neither --previous nor --first":   {nil, "at least one of the flags in the group [previous first] is required"},
		"both --previous and --first":      {[]string{"--first", "--previous", previous}, "none of the others can be"},
		"--first with an old authority":    {[]string{"--first", "--previous-authority", "RW"}, "none of the others can be"},
		"--first with an old name":         {[]string{"--first", "--previous-tool", "old"}, "none of the others can be"},
		"a previous list with no .minisig": {[]string{"--previous", unsigned}, "needs its signature beside it"},
		"a missing previous list":          {[]string{"--previous", unsigned + "x"}, "--previous"},
		"nothing to revoke":                {[]string{"--previous", previous}, "nothing to revoke"},
		"a since in no format":             {[]string{"--first", "--since", "yesterday"}, "not an RFC 3339 time"},
		"a tool with a space":              {[]string{"--first", "--tool", "demo "}, "is not a tool's name"},
		"an empty tool":                    {[]string{"--first", "--tool", ""}, "is not a tool's name"},
		"a missing key file":               {[]string{"--first", "--key-file", unsigned + "x"}, "--key-file"},
		"a build file that isn't one":      {[]string{"--first", "--build-file", unsigned}, "is not a Linux, macOS or Windows executable"},
		"a bad old authority":              {[]string{"--previous", previous, "--previous-authority", "RW"}, "--previous-authority"},
	} {
		dir := filepath.Join(t.TempDir(), "out")

		out, err := run(t, say("demo\n"), true, append(tc.args, "--output-dir", dir)...)
		require.ErrorContains(t, err, tc.want, name)
		assert.NotContains(t, out, "to sign, or anything else", name)
		assert.NoDirExists(t, dir, name)
	}
}

func TestRunRevoke_RefusesAKeyThatIsNotEd25519(t *testing.T) {
	signtest.Register(t, &signtest.Backend{BackendName: "fake", Signer: signtest.RSAKey(t)})

	_, err := run(t, say("demo\n"), true, "--first", "--output-dir", t.TempDir())
	require.ErrorContains(t, err, "must be an Ed25519 key")
	require.ErrorContains(t, err, "*rsa.PublicKey")
}

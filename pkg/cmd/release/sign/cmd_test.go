package sign_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	_ "gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/sign"
)

type bench struct {
	*releasetest.Repository

	dir string
}

func newBench(t *testing.T, options ...releasetest.Option) *bench {
	t.Helper()

	r, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now(), options...)
	require.NoError(t, err)

	b := &bench{Repository: r, dir: filepath.Join(filepath.Dir(r.Root), "staging")}
	require.NoError(t, os.Mkdir(b.dir, 0o700))

	return b
}

func (b *bench) run(t *testing.T, key string, args ...string) (string, error) {
	t.Helper()

	file, err := b.KeyFile(key)
	require.NoError(t, err)

	var out bytes.Buffer

	cmd := sign.NewCmdSign(signtest.Props()).Command //nolint:contextcheck // ExecuteContext passes it
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{
		"widget", "--backend", "local", "--key-id", file,
		"--repository", b.Dir, "--staging", b.dir, "--root", b.Root,
	}, args...))

	err = cmd.ExecuteContext(t.Context())

	return out.String(), err
}

func (b *bench) store(t *testing.T) *staging.Store {
	t.Helper()

	bucket, err := folder.Open(b.dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bucket.Close() })

	return staging.New(bucket)
}

func (b *bench) stage(t *testing.T, number int64, release string, made time.Time) staging.Change {
	t.Helper()

	role, err := repo.NewProduct(b.Layout, number, []repo.File{{
		Name: "widget_" + release + "_linux_amd64.tar.gz", Length: 1, SHA256: make([]byte, 32),
		Release: tuf.Release{
			Product: "widget", Version: release, Channel: "stable", OS: "linux", Arch: "amd64",
			Commit: "abababababababababababababababababababab",
		},
	}}, nil, made)
	require.NoError(t, err)

	change, err := b.store(t).PutChange(t.Context(), "widget", role, nil)
	require.NoError(t, err)

	return change
}

func (b *bench) signers(t *testing.T, change staging.Change) []string {
	t.Helper()

	role, err := b.store(t).Signed(t.Context(), b.Targets, change)
	require.NoError(t, err)

	var ids []string
	for _, signature := range role.Signatures {
		ids = append(ids, signature.KeyID)
	}

	return ids
}

func TestSign(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "1.0.0", time.Now())

	out, err := b.run(t, "ci")
	require.NoError(t, err)
	assert.Equal(t, "Signed widget\n  Role  "+change.Hash+"\n  Key   "+b.IDs["ci"]+"\n", out)
	assert.Equal(t, []string{b.IDs["ci"]}, b.signers(t, change))

	out, err = b.run(t, "ci")
	require.NoError(t, err)
	assert.Contains(t, out, "Already signed widget")
}

func TestAnApproverMaySignFirst(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "1.0.0", time.Now())
	require.NoError(t, b.store(t).PutSignature(t.Context(), b.Targets, change, b.signature(t, change, "alice")))

	out, err := b.run(t, "ci")
	require.NoError(t, err)
	assert.Contains(t, out, "Signed widget")
	assert.ElementsMatch(t, []string{b.IDs["ci"], b.IDs["alice"]}, b.signers(t, change))
}

func (b *bench) signature(t *testing.T, change staging.Change, name string) metadata.Signature {
	t.Helper()

	signature, err := b.Sign(change.Role, name)
	require.NoError(t, err)

	return signature
}

func TestOnlyThePipelinesKey(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithNotary())
	change := b.stage(t, 1, "1.0.0", time.Now())

	for _, name := range []string{"alice", "notary", "online", "top"} {
		_, err := b.run(t, name)
		require.ErrorIs(t, err, sign.ErrKey, name)
		require.ErrorContains(t, err, "the repository doesn't list")
	}

	assert.Empty(t, b.signers(t, change))
}

func TestARetiringKey(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithRetiring("old-ci"))
	change := b.stage(t, 1, "1.0.0", time.Now())

	_, err := b.run(t, "old-ci")
	require.ErrorIs(t, err, sign.ErrKey)
	require.ErrorContains(t, err, "being replaced")
	assert.Empty(t, b.signers(t, change))

	_, err = b.run(t, "ci")
	require.NoError(t, err)
}

func TestWhichChange(t *testing.T) {
	t.Parallel()

	b := newBench(t)

	_, err := b.run(t, "ci")
	require.ErrorIs(t, err, releasecmd.ErrChange)
	require.ErrorContains(t, err, "nothing of widget")

	// Neither of these could be next.
	expired := b.stage(t, 1, "1.0.0", time.Now().AddDate(-1, 0, 0))
	later := b.stage(t, 2, "1.0.0", time.Now())

	_, err = b.run(t, "ci")
	require.ErrorContains(t, err, "nothing of widget")

	for _, change := range []staging.Change{expired, later} {
		_, err = b.run(t, "ci", "--role", change.Hash)
		require.ErrorIs(t, err, releasecmd.ErrChange)
		assert.Empty(t, b.signers(t, change))
	}

	mine, theirs := b.stage(t, 1, "1.0.0", time.Now()), b.stage(t, 1, "6.6.6", time.Now())

	_, err = b.run(t, "ci")
	require.ErrorIs(t, err, releasecmd.ErrChange)
	require.ErrorContains(t, err, mine.Hash)
	require.ErrorContains(t, err, theirs.Hash)
	assert.Empty(t, b.signers(t, mine))

	_, err = b.run(t, "ci", "--role", mine.Hash)
	require.NoError(t, err)
	assert.Len(t, b.signers(t, mine), 1)
	assert.Empty(t, b.signers(t, theirs))

	_, err = b.run(t, "ci", "--role", "nonsense")
	require.ErrorContains(t, err, "--role")
}

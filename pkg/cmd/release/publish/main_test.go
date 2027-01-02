package publish_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errorhandling"
	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	tufpublish "gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	_ "gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/online"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/publish"
)

const archive = "widget_1.0.0_linux_amd64.tar.gz"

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

// run looks at staging every few milliseconds, and gives up after half a second.
func (b *bench) run(t *testing.T, key string, change func(*publish.PublishOptions)) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := b.ready(t, &out, key, change)()

	return out.String(), err
}

// ready returns the command, to be run from any goroutine.
func (b *bench) ready(t *testing.T, out io.Writer, key string, change func(*publish.PublishOptions)) func() error {
	t.Helper()

	file, err := b.KeyFile(key)
	require.NoError(t, err)

	opts := &publish.PublishOptions{
		Product: "widget", Backend: "local", KeyID: file, Timeout: 500 * time.Millisecond, Poll: 5 * time.Millisecond,
	}
	if change != nil {
		change(opts)
	}

	p := signtest.Props()
	cmd := publish.NewCmdPublish(p).Command
	cmd.SetOut(out)
	cmd.SetContext(t.Context())
	require.NoError(t, cmd.ParseFlags([]string{"--repository", b.Dir, "--staging", b.dir, "--root", b.Root}))

	return func() error { return publish.RunPublish(cmd, p, opts) }
}

func (b *bench) store(t *testing.T) *staging.Store {
	t.Helper()

	bucket, err := folder.Open(b.dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bucket.Close() })

	return staging.New(bucket)
}

// stage puts one archive and the role that lists it in staging, signed by the named keys.
func (b *bench) stage(t *testing.T, number int64, content string, made time.Time, signers ...string) staging.Change {
	t.Helper()

	sum := sha256.Sum256([]byte(content))

	role, err := repo.NewProduct(b.Layout, number, []repo.File{{
		Name: archive, Length: int64(len(content)), SHA256: sum[:],
		Release: tuf.Release{
			Product: "widget", Version: "1.0.0", Channel: "stable", OS: "linux", Arch: "amd64",
			Commit: strings.Repeat("ab", 20),
		},
	}}, nil, made)
	require.NoError(t, err)

	store := b.store(t)

	_, err = store.PutFile(t.Context(), hex.EncodeToString(sum[:]), int64(len(content)), strings.NewReader(content))
	require.NoError(t, err)

	change, err := store.PutChange(t.Context(), "widget", role, nil)
	require.NoError(t, err)

	for _, name := range signers {
		b.sign(t, change, name)
	}

	return change
}

func (b *bench) sign(t *testing.T, change staging.Change, name string) {
	t.Helper()

	signature, err := b.Sign(change.Role, name)
	require.NoError(t, err)
	require.NoError(t, b.store(t).PutSignature(t.Context(), b.Targets, change, signature))
}

// published is the role that clients see.
func (b *bench) published(t *testing.T) *staging.Role {
	t.Helper()

	bucket, err := folder.Open(b.Dir)
	require.NoError(t, err)

	defer func() { _ = bucket.Close() }()

	root, err := os.ReadFile(b.Root)
	require.NoError(t, err)

	publisher, err := tufpublish.New(tufpublish.Config{Bucket: bucket, Provider: folder.Provider, Root: root})
	require.NoError(t, err)

	now, err := publisher.Read(t.Context())
	require.NoError(t, err)

	if now.Products["widget"] == nil {
		return nil
	}

	role, err := repo.Read[metadata.TargetsType]("widget", now.Products["widget"])
	require.NoError(t, err)

	return role
}

func (b *bench) name(t *testing.T) string {
	t.Helper()

	role := b.published(t)
	require.NotNil(t, role, "nothing is published")

	name, err := staging.Name(role)
	require.NoError(t, err)

	return name
}

func TestPublish(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "one", time.Now(), "ci", "alice")

	out, err := b.run(t, "online", nil)
	require.NoError(t, err)
	assert.Equal(t, "Published widget\n  Role  "+change.Hash+"\n", out)
	assert.Equal(t, change.Hash, b.name(t))

	sum := sha256.Sum256([]byte("one"))
	content, err := os.ReadFile(filepath.Join(b.Dir, "targets", hex.EncodeToString(sum[:])+"."+archive))
	require.NoError(t, err)
	assert.Equal(t, "one", string(content))
}

func TestRunAgain(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "one", time.Now(), "ci", "alice")

	_, err := b.run(t, "online", nil)
	require.NoError(t, err)

	again := func(role string) (string, error) {
		return b.run(t, "online", func(o *publish.PublishOptions) { o.Role = role })
	}

	out, err := again(change.Hash)
	require.NoError(t, err)
	assert.Contains(t, out, "Already published widget\n  Role  "+change.Hash)

	_, err = again(strings.Repeat("0", 64))
	require.ErrorIs(t, err, staging.ErrMissing)

	newer := b.stage(t, 2, "two", time.Now(), "ci", "alice")
	_, err = again(newer.Hash)
	require.NoError(t, err)

	_, err = again(change.Hash)
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	require.ErrorContains(t, err, "a newer release is already published")
}

// A job that ran out of time is run again after another pipeline's release went out.
func TestAnotherPipelinesReleaseIsNeverReportedAsThisOne(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	mine := b.stage(t, 1, "one", time.Now(), "ci")
	theirs := b.stage(t, 1, "two", time.Now(), "ci", "alice")

	_, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Role = theirs.Hash })
	require.NoError(t, err)

	out, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Role = mine.Hash })
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	assert.Equal(t, 12, errorhandling.ExitCode(err))
	assert.Empty(t, out)

	out, err = b.run(t, "online", nil)
	require.ErrorIs(t, err, releasecmd.ErrChange)
	assert.Equal(t, 1, errorhandling.ExitCode(err))
	assert.Contains(t, errors.FlattenHints(err), theirs.Hash)
	assert.Empty(t, out)
}

func TestWaitsForTheApprover(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "one", time.Now(), "ci")

	// Signing in another process would be closer, but the store is all they share.
	signature, err := b.Sign(change.Role, "alice")
	require.NoError(t, err)

	running := signtest.NewRunning()
	running.Start(b.ready(t, running, "online", func(o *publish.PublishOptions) { o.Timeout = time.Minute }))
	require.NoError(t, b.store(t).PutSignature(t.Context(), b.Targets, change, signature))

	out, err := running.Wait()
	require.NoError(t, err)
	assert.Contains(t, out, "Waiting for signatures on widget")
	assert.Contains(t, out, "Published widget")
}

func TestOutOfTime(t *testing.T) {
	t.Parallel()

	for _, signer := range []string{"ci", "alice"} {
		b := newBench(t)
		b.stage(t, 1, "one", time.Now(), signer)

		_, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Timeout = 50 * time.Millisecond })
		require.ErrorIs(t, err, releasecmd.ErrWaiting, "only %s signed", signer)
		assert.Equal(t, 11, errorhandling.ExitCode(err))
		assert.Nil(t, b.published(t))
	}
}

func TestLosesTheRace(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	mine := b.stage(t, 1, "one", time.Now(), "ci")

	running := signtest.NewRunning()
	running.Start(b.ready(t, running, "online", func(o *publish.PublishOptions) { o.Timeout = time.Minute }))

	theirs := b.stage(t, 1, "two", time.Now(), "ci", "alice")
	require.NotEqual(t, mine.Hash, theirs.Hash)

	_, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Role = theirs.Hash })
	require.NoError(t, err)

	_, err = running.Wait()
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	assert.Equal(t, 12, errorhandling.ExitCode(err))
	assert.Equal(t, theirs.Hash, b.name(t))
}

func TestExpiresWhileWaiting(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.stage(t, 1, "one", time.Now().Add(2*time.Second-90*24*time.Hour), "ci")

	_, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Timeout = time.Minute })
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	require.ErrorContains(t, err, "it has expired")
	assert.Equal(t, 12, errorhandling.ExitCode(err))
}

func TestWhoMayPublish(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.stage(t, 1, "one", time.Now(), "ci", "alice")

	for _, name := range []string{"ci", "alice", "top"} {
		_, err := b.run(t, name, nil)
		require.ErrorIs(t, err, online.ErrKey, name)
	}

	b = newBench(t, releasetest.WithNotary())
	b.stage(t, 1, "one", time.Now(), "ci")

	_, err := b.run(t, "online", nil)
	require.ErrorIs(t, err, online.ErrNotary, "it says so at once, and doesn't wait for signatures first")
	assert.Nil(t, b.published(t))
}

func TestChangedArchive(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.stage(t, 1, "one", time.Now(), "ci", "alice")

	sum := sha256.Sum256([]byte("one"))
	require.NoError(t, os.WriteFile(filepath.Join(b.dir, "files", hex.EncodeToString(sum[:])), []byte("two"), 0o600))

	_, err := b.run(t, "online", nil)
	require.ErrorContains(t, err, "isn't what its name says")
	assert.Nil(t, b.published(t))
}

// leave uploads a role as a publication that stopped before its snapshot would.
func (b *bench) leave(t *testing.T, change staging.Change) {
	t.Helper()

	role, err := b.store(t).Signed(t.Context(), b.Targets, change)
	require.NoError(t, err)

	content, err := role.ToBytes(false)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(b.Dir, "1.widget.json"), content, 0o600))
}

func TestFinishesAnInterruptedPublication(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithApprover("bob"))
	change := b.stage(t, 1, "one", time.Now(), "ci", "alice")
	b.leave(t, change)
	b.sign(t, change, "bob")

	_, err := b.run(t, "online", nil)
	require.NoError(t, err)
	assert.Equal(t, change.Hash, b.name(t))
	assert.Len(t, b.published(t).Signatures, 2, "the file that was already there is the one published")
}

func TestAnUnsignedLeftover(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "one", time.Now(), "ci")
	b.leave(t, change)
	b.sign(t, change, "alice")

	_, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Role = change.Hash })
	require.ErrorIs(t, err, releasecmd.ErrStopped)
}

func TestALeftoverSnapshot(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "one", time.Now(), "ci", "alice")
	require.NoError(t, os.WriteFile(filepath.Join(b.Dir, "2.snapshot.json"), []byte("{}"), 0o600))

	_, err := b.run(t, "online", nil)
	require.NoError(t, err)
	assert.Equal(t, change.Hash, b.name(t))
}

func TestChecksAsAClientWould(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.stage(t, 1, "one", time.Now(), "ci")
	product := nextrole.Product{Layout: b.Layout, Targets: b.Targets}

	role, err := b.store(t).Signed(t.Context(), b.Targets, change)
	require.NoError(t, err)
	require.ErrorContains(t, publish.CheckAsClient(product, role), "an installed tool would refuse it")

	b.sign(t, change, "alice")

	role, err = b.store(t).Signed(t.Context(), b.Targets, change)
	require.NoError(t, err)
	require.NoError(t, publish.CheckAsClient(product, role))
}

//nolint:paralleltest // it changes TMPDIR
func TestLeavesNothingBehind(t *testing.T) {
	temp := t.TempDir()
	b := newBench(t)
	b.stage(t, 1, "one", time.Now(), "ci", "alice")
	t.Setenv("TMPDIR", temp)

	_, err := b.run(t, "online", nil)
	require.NoError(t, err)

	left, err := os.ReadDir(temp)
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestAnotherInterruptedPublication(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.leave(t, b.stage(t, 1, "one", time.Now(), "ci", "alice"))

	blocked := b.stage(t, 1, "two", time.Now(), "ci", "alice")
	_, err := b.run(t, "online", func(o *publish.PublishOptions) { o.Role = blocked.Hash })
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	assert.Equal(t, 12, errorhandling.ExitCode(err))

	next := b.stage(t, 2, "two", time.Now(), "ci", "alice")
	_, err = b.run(t, "online", func(o *publish.PublishOptions) { o.Role = next.Hash })
	require.NoError(t, err)
	assert.Equal(t, next.Hash, b.name(t))
}

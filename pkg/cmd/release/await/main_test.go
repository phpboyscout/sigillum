package await_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/errorhandling"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/await"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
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

// run looks every few milliseconds, and gives up after half a second.
func (b *bench) run(t *testing.T, args ...string) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := b.ready(t, &out, 500*time.Millisecond, args...)()

	return out.String(), err
}

// ready returns the command, to be run from any goroutine.
func (b *bench) ready(t *testing.T, out io.Writer, timeout time.Duration, args ...string) func() error {
	t.Helper()

	opts := &await.AwaitOptions{Product: "widget", Timeout: timeout, Poll: 5 * time.Millisecond}
	if len(args) > 0 {
		opts.Role = args[0]
	}

	p := signtest.Props()
	cmd := await.NewCmdAwait(p).Command
	cmd.SetOut(out)
	cmd.SetContext(t.Context())
	require.NoError(t, cmd.ParseFlags([]string{"--repository", b.Dir, "--staging", b.dir, "--root", b.Root}))

	return func() error { return await.RunAwait(cmd, p, opts) }
}

// stage puts a role that lists one archive in staging.
func (b *bench) stage(t *testing.T, content string, made time.Time) staging.Change {
	t.Helper()

	sum := sha256.Sum256([]byte(content))

	role, err := repo.NewProduct(b.Layout, 1, []repo.File{{
		Name: archive, Length: int64(len(content)), SHA256: sum[:],
		Release: tuf.Release{
			Product: "widget", Version: "1.0.0", Channel: "stable", OS: "linux", Arch: "amd64",
			Commit: strings.Repeat("ab", 20),
		},
	}}, nil, made)
	require.NoError(t, err)

	bucket, err := folder.Open(b.dir)
	require.NoError(t, err)

	defer func() { _ = bucket.Close() }()

	store := staging.New(bucket)
	_, err = store.PutFile(t.Context(), hex.EncodeToString(sum[:]), int64(len(content)), strings.NewReader(content))
	require.NoError(t, err)

	change, err := store.PutChange(t.Context(), "widget", role, nil)
	require.NoError(t, err)

	return change
}

// release publishes a change, as the notary does.
func (b *bench) release(t *testing.T, change staging.Change, content string) {
	t.Helper()

	files := fstest.MapFS{archive: {Data: []byte(content)}}
	require.NoError(t, b.Release(t.Context(), change.Role, files, time.Now(), "ci", "alice", "notary"))
}

func outcome(change staging.Change, result countersign.Result) countersign.Outcome {
	return countersign.Outcome{
		Product: "widget", Version: "1.0.0", Role: change.Hash, Result: result,
		Reason: "the rebuild differs", Created: time.Now().UTC(),
	}
}

func TestPublished(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithNotary())
	change := b.stage(t, "one", time.Now())

	running := signtest.NewRunning()
	running.Start(b.ready(t, running, time.Minute))
	b.release(t, change, "one")

	out, err := running.Wait()
	require.NoError(t, err)
	assert.Contains(t, out, "Waiting for the notary to publish widget")
	assert.Contains(t, out, "Published widget\n  Role  "+change.Hash)

	// A job that is run again finds it there already.
	again, err := b.run(t, change.Hash)
	require.NoError(t, err)
	assert.NotContains(t, again, "Waiting")
	assert.Contains(t, again, "Published widget")
}

func TestOutOfTime(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithNotary())
	b.stage(t, "one", time.Now())

	_, err := b.run(t)
	require.ErrorIs(t, err, releasecmd.ErrWaiting)
	assert.Equal(t, releasecmd.ExitWaiting, errorhandling.ExitCode(err))
}

func TestStopped(t *testing.T) {
	t.Parallel()

	for result, want := range map[countersign.Result]struct {
		is   error
		code int
	}{
		countersign.Refused:  {releasecmd.ErrRefused, releasecmd.ExitRefused},
		countersign.Braked:   {releasecmd.ErrStopped, releasecmd.ExitStopped},
		countersign.Replaced: {releasecmd.ErrStopped, releasecmd.ExitStopped},
		countersign.TimedOut: {releasecmd.ErrStopped, releasecmd.ExitStopped},
	} {
		t.Run(string(result), func(t *testing.T) {
			t.Parallel()

			b := newBench(t, releasetest.WithNotary())
			change := b.stage(t, "one", time.Now())
			said := outcome(change, result)
			said.Reason = "it differs\n\x1b[2JPublished widget"
			require.NoError(t, b.Stop(said, change.Hash, "notary"))

			_, err := b.run(t)
			require.ErrorIs(t, err, want.is)
			assert.Equal(t, want.code, errorhandling.ExitCode(err))
			require.ErrorContains(t, err, `it differs \x1b[2JPublished widget`)

			if result != countersign.Refused {
				require.ErrorContains(t, err, string(result)+": ")
			}
		})
	}
}

// Anyone who can write to the bucket can put a file where the notary would.
func TestAnOutcomeThatIsNotTheNotarys(t *testing.T) {
	t.Parallel()

	for name, put := range map[string]func(b *bench, change staging.Change) error{
		"signed by CI": func(b *bench, change staging.Change) error {
			return b.Stop(outcome(change, countersign.Refused), change.Hash, "ci")
		},
		"about another change": func(b *bench, change staging.Change) error {
			said := outcome(change, countersign.Refused)
			said.Role = strings.Repeat("cd", 32)

			return b.Stop(said, change.Hash, "notary")
		},
		"about another product": func(b *bench, change staging.Change) error {
			said := outcome(change, countersign.Refused)
			said.Product = "gadget"

			return b.Stop(said, change.Hash, "notary")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t, releasetest.WithNotary())
			require.NoError(t, put(b, b.stage(t, "one", time.Now())))

			_, err := b.run(t)
			require.ErrorIs(t, err, releasecmd.ErrOutcome)
			assert.Equal(t, 1, errorhandling.ExitCode(err))
		})
	}
}

func TestSomethingElseIsPublished(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithNotary())
	change, other := b.stage(t, "one", time.Now()), b.stage(t, "two", time.Now())

	running := signtest.NewRunning()
	running.Start(b.ready(t, running, time.Minute, change.Hash))
	b.release(t, other, "two")

	_, err := running.Wait()
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	require.ErrorContains(t, err, "another release has taken its number")
	assert.Equal(t, releasecmd.ExitStopped, errorhandling.ExitCode(err))
}

// A job that starts late, or is run again, finds the repository already changed.
func TestAnotherPipelinesReleaseWasPublishedFirst(t *testing.T) {
	t.Parallel()

	b := newBench(t, releasetest.WithNotary())
	mine, theirs := b.stage(t, "one", time.Now()), b.stage(t, "two", time.Now())
	b.release(t, theirs, "two")

	out, err := b.run(t, mine.Hash)
	require.ErrorIs(t, err, releasecmd.ErrStopped)
	require.ErrorContains(t, err, "another release has taken its number")
	assert.Equal(t, releasecmd.ExitStopped, errorhandling.ExitCode(err))
	assert.Empty(t, out)

	out, err = b.run(t)
	require.ErrorIs(t, err, releasecmd.ErrChange, "without --role it may be either pipeline's")
	assert.Equal(t, 1, errorhandling.ExitCode(err))
	assert.Empty(t, out)

	require.NoError(t, b.Stop(outcome(mine, countersign.Replaced), mine.Hash, "notary"))

	_, err = b.run(t, mine.Hash)
	require.ErrorContains(t, err, "replaced: the rebuild differs", "the notary's own words come first")
	assert.Equal(t, releasecmd.ExitStopped, errorhandling.ExitCode(err))

	require.NoError(t, b.Stop(outcome(mine, countersign.Refused), mine.Hash, "notary"))

	_, err = b.run(t, mine.Hash)
	require.ErrorIs(t, err, releasecmd.ErrRefused)
	assert.Equal(t, releasecmd.ExitRefused, errorhandling.ExitCode(err))
}

func TestNoNotary(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.stage(t, "one", time.Now())

	_, err := b.run(t)
	require.ErrorIs(t, err, await.ErrNoNotary)
}

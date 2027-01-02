package status_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/status"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

type bench struct {
	*releasetest.Repository

	dir   string
	files fstest.MapFS
}

// newBench publishes the repository at the time made.
func newBench(t *testing.T, made time.Time, options ...releasetest.Option) *bench {
	t.Helper()

	r, err := releasetest.Publish(t.Context(), t.TempDir(), made, options...)
	require.NoError(t, err)

	b := &bench{Repository: r, dir: filepath.Join(filepath.Dir(r.Root), "staging"), files: fstest.MapFS{}}
	require.NoError(t, os.Mkdir(b.dir, 0o700))

	return b
}

func (b *bench) run(t *testing.T, args ...string) string {
	t.Helper()

	return b.runWith(t, []string{"--staging", b.dir}, args...)
}

func (b *bench) runWith(t *testing.T, flags []string, args ...string) string {
	t.Helper()

	var out bytes.Buffer

	p := signtest.Props()
	cmd := status.NewCmdStatus(p).Command
	cmd.SetOut(&out)
	cmd.SetContext(t.Context())
	require.NoError(t, cmd.ParseFlags(append(flags, "--repository", b.Dir, "--root", b.Root)))
	require.NoError(t, status.RunStatus(cmd, p, args))

	return out.String()
}

func (b *bench) store(t *testing.T) *staging.Store {
	t.Helper()

	bucket, err := folder.Open(b.dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bucket.Close() })

	return staging.New(bucket)
}

// stage puts a role in staging that lists these versions, each with its channel after a space.
func (b *bench) stage(t *testing.T, number int64, made time.Time, versions ...string) staging.Change {
	t.Helper()

	files := make([]repo.File, 0, len(versions))

	for _, v := range versions {
		version, channel, _ := strings.Cut(v, " ")
		if channel == "" {
			channel = "stable"
		}

		name, content := "widget_"+version+"_linux_amd64.tar.gz", []byte(version)
		sum := sha256.Sum256(content)
		b.files[name] = &fstest.MapFile{Data: content}

		files = append(files, repo.File{
			Name: name, Length: int64(len(content)), SHA256: sum[:],
			Release: tuf.Release{
				Product: "widget", Version: version, Channel: channel, OS: "linux", Arch: "amd64",
				Commit: strings.Repeat("ab", 20),
			},
		})

		_, err := b.store(t).PutFile(t.Context(), hex.EncodeToString(sum[:]), int64(len(content)), bytes.NewReader(content))
		require.NoError(t, err)
	}

	role, err := repo.NewProduct(b.Layout, number, files, nil, made)
	require.NoError(t, err)

	change, err := b.store(t).PutChange(t.Context(), "widget", role, nil)
	require.NoError(t, err)

	return change
}

func (b *bench) sign(t *testing.T, change staging.Change, names ...string) {
	t.Helper()

	for _, name := range names {
		signature, err := b.Sign(change.Role, name)
		require.NoError(t, err)
		require.NoError(t, b.store(t).PutSignature(t.Context(), b.Targets, change, signature))
	}
}

func (b *bench) release(t *testing.T, change staging.Change, now time.Time, signers ...string) {
	t.Helper()
	require.NoError(t, b.Release(t.Context(), change.Role, b.files, now, signers...))
}

func TestPublished(t *testing.T) {
	t.Parallel()

	// An hour short of a day, so that the test can't straddle one.
	made := time.Now().Add(-23 * time.Hour)
	b := newBench(t, made)
	assert.Contains(t, b.run(t), "widget     nothing published yet\n")

	b.release(t, b.stage(t, 1, made, "1.0.0", "1.1.0", "2.0.0-rc.1 beta"), made, "ci", "alice")

	out := b.run(t)
	assert.Contains(t, out, "widget     2.0.0-rc.1 (beta), 1.1.0 published, role expires in 89 days\n")
	assert.Contains(t, out, "timestamp  signed 23 hours ago, expires in 13 days\n")
	assert.Contains(t, out, "snapshot   expires in 29 days\n")
	assert.Contains(t, out, "targets    expires in 364 days, changed by 1 of its 1 offline keys\n")
	assert.Contains(t, out, "root       expires in 363 days, changed by 1 of its 2 offline keys\n")
	assert.NotContains(t, out, "waiting")
	assert.NotContains(t, out, "notary")

	out = b.run(t, "widget")
	assert.Contains(t, out, "versions   1.0.0, 1.1.0, 2.0.0-rc.1\n")
	assert.Contains(t, out, "notary     none")
	assert.Contains(t, out, "approvals  1 needed, 1 can approve\n")
	assert.NotContains(t, out, "no notary checked")
}

func TestExpired(t *testing.T) {
	t.Parallel()

	made := time.Now().Add(-(92*24 + 1) * time.Hour)
	b := newBench(t, made)
	b.release(t, b.stage(t, 1, made, "1.0.0"), made, "ci", "alice")

	out := b.run(t)
	assert.Contains(t, out, "1.0.0 published, role EXPIRED 2 days ago")
	assert.Contains(t, out, "signed 92 days ago, EXPIRED 78 days ago")
	assert.Contains(t, out, "snapshot   EXPIRED 62 days ago")
}

func TestWaiting(t *testing.T) {
	t.Parallel()

	b := newBench(t, time.Now(), releasetest.WithApprover("bob"))
	b.release(t, b.stage(t, 1, time.Now(), "1.0.0"), time.Now(), "ci", "alice")

	next := b.stage(t, 2, time.Now(), "1.0.0", "1.1.0")
	out := b.run(t)
	assert.Contains(t, out, "1.1.0 waiting for ci, 1 approver\n")
	assert.NotContains(t, out, next.Hash)
	assert.NotContains(t, out, "1.0.0, 1.1.0", "a version that is out already isn't waiting")

	b.sign(t, next, "ci")
	assert.Contains(t, b.run(t), "1.1.0 waiting for 1 approver\n")

	b.sign(t, next, "bob", "alice")
	out = b.run(t, "widget")
	assert.Contains(t, out, "1.1.0 has every signature, and isn't published yet\n")
	assert.Contains(t, out, "role "+next.Hash)

	// It lists nothing new.
	b.stage(t, 2, time.Now().Add(time.Minute), "1.0.0")
	assert.Contains(t, b.run(t), "a change to what is published waiting for ci, 1 approver\n")
}

func TestOnlyWhatCouldBePublished(t *testing.T) {
	t.Parallel()

	b := newBench(t, time.Now())
	b.stage(t, 1, time.Now().Add(-91*24*time.Hour), "0.9.0")
	b.stage(t, 7, time.Now(), "0.9.1")

	out := b.run(t)
	assert.NotContains(t, out, "0.9.0")
	assert.NotContains(t, out, "0.9.1")
}

func TestNoStaging(t *testing.T) {
	t.Parallel()

	b := newBench(t, time.Now())
	b.stage(t, 1, time.Now(), "1.0.0")

	out := b.runWith(t, nil)
	assert.Contains(t, out, "nothing published yet")
	assert.Contains(t, out, "Staging isn't set")
	assert.NotContains(t, out, "1.0.0")
}

func TestWhatTheNotarySaid(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		result countersign.Result
		signer string
		want   string
	}{
		"refused": {countersign.Refused, "notary", `1.0.0 REFUSED by the notary: it differs \x1b[2J` + "\n"},
		"braked":  {countersign.Braked, "notary", `1.0.0 STOPPED, braked: it differs \x1b[2J` + "\n"},
		"forged":  {countersign.Refused, "ci", "1.0.0 UNKNOWN: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t, time.Now(), releasetest.WithNotary())
			change := b.stage(t, 1, time.Now(), "1.0.0")
			assert.Contains(t, b.run(t), "1.0.0 waiting for ci, notary, 1 approver\n")

			require.NoError(t, b.Stop(countersign.Outcome{
				Product: "widget", Role: change.Hash, Result: c.result, Reason: "it differs\n\x1b[2J", Created: time.Now().UTC(),
			}, change.Hash, c.signer))

			out := b.run(t, "widget")
			assert.Contains(t, out, c.want)
			assert.NotContains(t, out, "waiting for")
			assert.Contains(t, out, "notary     required, with strict review\n")
		})
	}
}

func TestANotaryThatIsJoining(t *testing.T) {
	t.Parallel()

	joining := func(r *releasetest.Repository) error {
		r.Layout.Policy.Notary = tuf.NotaryJoining

		return nil
	}

	b := newBench(t, time.Now(), releasetest.WithNotary(), joining)
	assert.NotContains(t, b.run(t), "hasn't signed", "there is nothing to sign yet")

	b.release(t, b.stage(t, 1, time.Now(), "1.0.0"), time.Now(), "ci", "alice")

	out := b.run(t, "widget")
	assert.Contains(t, out, "its new notary hasn't signed a release yet\n")
	assert.Contains(t, out, "no notary checked 1.0.0\n")
	assert.Contains(t, out, "notary     being added\n")

	b.release(t, b.stage(t, 2, time.Now(), "1.1.0"), time.Now(), "ci", "alice", "notary")
	assert.NotContains(t, b.run(t, "widget"), "no notary checked")
}

func TestAKeyThatIsBeingReplaced(t *testing.T) {
	t.Parallel()

	b := newBench(t, time.Now(), releasetest.WithRetiring("old"))
	b.release(t, b.stage(t, 1, time.Now(), "1.0.0"), time.Now(), "ci", "alice")
	assert.NotContains(t, b.run(t), "being replaced")

	change := b.stage(t, 2, time.Now(), "1.1.0")
	b.sign(t, change, "alice", "old")
	assert.Contains(t, b.run(t), "1.1.0 waiting for ci\n", "the old key no longer counts")
	b.release(t, change, time.Now(), "ci", "old", "alice")
	assert.Contains(t, b.run(t), "signed with a key that is being replaced")
}

func TestAProductNobodyLists(t *testing.T) {
	t.Parallel()

	b := newBench(t, time.Now())
	p := signtest.Props()
	cmd := status.NewCmdStatus(p).Command
	cmd.SetContext(t.Context())
	require.NoError(t, cmd.ParseFlags([]string{"--repository", b.Dir, "--root", b.Root}))
	require.ErrorIs(t, status.RunStatus(cmd, p, []string{"gadget"}), nextrole.ErrProduct)

	require.NoError(t, cmd.ParseFlags([]string{"--repository", b.dir}))
	require.ErrorIs(t, status.RunStatus(cmd, p, nil), releasecmd.ErrNothingPublished)
}

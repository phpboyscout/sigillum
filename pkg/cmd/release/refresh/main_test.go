package refresh_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	_ "gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/online"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/refresh"
)

const day = 24 * time.Hour

func run(t *testing.T, r *releasetest.Repository, key string) (string, error) {
	t.Helper()

	file, err := r.KeyFile(key)
	require.NoError(t, err)

	var out bytes.Buffer

	cmd := refresh.NewCmdRefresh(signtest.Props()).Command //nolint:contextcheck // ExecuteContext passes it
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--backend", "local", "--online-key-id", file, "--repository", r.Dir, "--root", r.Root})

	err = cmd.ExecuteContext(t.Context())

	return out.String(), err
}

// publisher opens the repository as it was at a moment in the past, or now.
func publisher(t *testing.T, r *releasetest.Repository, now time.Time) (*publish.Publisher, *metadata.Metadata[metadata.RootType]) {
	t.Helper()

	content, err := os.ReadFile(r.Root)
	require.NoError(t, err)

	root, err := repo.Read[metadata.RootType]("root", content)
	require.NoError(t, err)

	bucket, err := folder.Open(r.Dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bucket.Close() })

	p, err := publish.New(publish.Config{
		Bucket: bucket, Provider: folder.Provider, Root: content, Now: func() time.Time { return now },
	})
	require.NoError(t, err)

	return p, root
}

// versions are the published timestamp's, which snapshot it names, and when the first expires.
func versions(t *testing.T, r *releasetest.Repository) (int64, int64, time.Time) {
	t.Helper()

	p, _ := publisher(t, r, time.Now())
	now, err := p.Read(t.Context())
	require.NoError(t, err)

	timestamp, err := repo.Read[metadata.TimestampType]("timestamp", now.Timestamp)
	require.NoError(t, err)

	return timestamp.Signed.Version, timestamp.Signed.Meta["snapshot.json"].Version, timestamp.Signed.Expires
}

func TestRefresh(t *testing.T) {
	t.Parallel()

	r, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now().Add(-14*day))
	require.NoError(t, err)

	out, err := run(t, r, "online")
	require.NoError(t, err)
	assert.Contains(t, out, "Refreshed the timestamp, which lasts until "+time.Now().UTC().Add(14*day).Format(time.DateOnly))
	assert.NotContains(t, out, "snapshot")

	timestamp, snapshot, expires := versions(t, r)
	assert.Equal(t, int64(2), timestamp)
	assert.Equal(t, int64(1), snapshot)
	assert.WithinDuration(t, time.Now().Add(14*day), expires, time.Minute)
}

func TestRefreshRenewsTheSnapshot(t *testing.T) {
	t.Parallel()

	r, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now().Add(-16*day))
	require.NoError(t, err)

	out, err := run(t, r, "online")
	require.NoError(t, err)
	assert.Contains(t, out, "Signed the snapshot again")

	timestamp, snapshot, _ := versions(t, r)
	assert.Equal(t, int64(2), timestamp)
	assert.Equal(t, int64(2), snapshot)

	out, err = run(t, r, "online")
	require.NoError(t, err)
	assert.NotContains(t, out, "snapshot", "it isn't due again")
}

func TestRefreshWithAnExpiredProduct(t *testing.T) {
	t.Parallel()

	// widget's role was made 91 days ago, and the snapshot that lists it 16 days ago.
	r, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now().Add(-91*day))
	require.NoError(t, err)

	release(t, r, time.Now().Add(-91*day))

	p, root := publisher(t, r, time.Now().Add(-16*day))
	signer, err := online.New(root, r.Keys["online"])
	require.NoError(t, err)
	require.NoError(t, p.Publish(t.Context(), func(ctx context.Context, now publish.Published) (publish.Release, error) {
		next, stale, err := signer.Refresh(ctx, now, time.Now().Add(-16*day))
		require.NoError(t, stale)

		return next, err
	}))

	before, _, _ := versions(t, r)

	out, err := run(t, r, "online")
	require.ErrorIs(t, err, refresh.ErrSnapshot)
	require.ErrorContains(t, err, "widget", "it says which product to renew")
	assert.Contains(t, out, "Refreshed the timestamp")

	after, _, _ := versions(t, r)
	assert.Equal(t, before+1, after, "the other products still need it")
}

// release publishes widget 1.0.0 as if at a moment in the past.
func release(t *testing.T, r *releasetest.Repository, now time.Time) {
	t.Helper()

	sum := sha256.Sum256([]byte("one"))
	role, err := repo.NewProduct(r.Layout, 1, []repo.File{{
		Name: "widget_1.0.0_linux_amd64.tar.gz", Length: 3, SHA256: sum[:],
		Release: tuf.Release{
			Product: "widget", Version: "1.0.0", Channel: "stable", OS: "linux", Arch: "amd64", Commit: strings.Repeat("ab", 20),
		},
	}}, nil, now)
	require.NoError(t, err)

	for _, name := range []string{"ci", "alice"} {
		signature, err := r.Sign(role, name)
		require.NoError(t, err)

		role.Signatures = append(role.Signatures, signature)
	}

	content, err := role.ToBytes(false)
	require.NoError(t, err)

	p, root := publisher(t, r, now)
	signer, err := online.New(root, r.Keys["online"])
	require.NoError(t, err)
	require.NoError(t, p.Publish(t.Context(), func(ctx context.Context, published publish.Published) (publish.Release, error) {
		next, err := signer.Release(ctx, published, "widget", content, now)
		next.Files = fstest.MapFS{"widget_1.0.0_linux_amd64.tar.gz": {Data: []byte("one")}}

		return next, err
	}))
}

func TestWhoMayRefresh(t *testing.T) {
	t.Parallel()

	r, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now())
	require.NoError(t, err)

	_, err = run(t, r, "ci")
	require.ErrorIs(t, err, online.ErrKey)

	r, err = releasetest.Publish(t.Context(), t.TempDir(), time.Now(), releasetest.WithNotary())
	require.NoError(t, err)

	_, err = run(t, r, "online")
	require.ErrorIs(t, err, online.ErrNotary)

	timestamp, _, _ := versions(t, r)
	assert.Equal(t, int64(1), timestamp)
}

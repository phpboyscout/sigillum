package stage_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/stage"
)

var commit = strings.Repeat("ab", 20)

type bench struct {
	*releasetest.Repository

	dist, staging string
}

func newBench(t *testing.T) *bench {
	t.Helper()

	dir := t.TempDir()
	r, err := releasetest.Publish(t.Context(), dir, time.Now())
	require.NoError(t, err)

	b := &bench{Repository: r, dist: filepath.Join(dir, "dist"), staging: filepath.Join(dir, "staging")}
	require.NoError(t, os.Mkdir(b.staging, 0o700))
	require.NoError(t, releasetest.Build(b.dist, "Linux_x86_64", "Darwin_arm64"))

	return b
}

// run stages a release. A flag in args replaces the usual one.
func (b *bench) run(ctx context.Context, product, version string, args ...string) (string, error) {
	var out bytes.Buffer

	cmd := stage.NewCmdStage(signtest.Props()).Command //nolint:contextcheck // ExecuteContext passes it
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{
		product, version, "--dir", b.dist, "--commit", commit,
		"--repository", b.Dir, "--staging", b.staging, "--root", b.Root,
	}, args...))

	err := cmd.ExecuteContext(ctx)

	return out.String(), err
}

func (b *bench) store(t *testing.T) *staging.Store {
	t.Helper()

	bucket, err := folder.Open(b.staging)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bucket.Close() })

	return staging.New(bucket)
}

func (b *bench) changes(t *testing.T) []staging.Change {
	t.Helper()

	changes, err := b.store(t).Changes(t.Context(), "widget")
	require.NoError(t, err)

	return changes
}

func files(t *testing.T, dir string) []string {
	t.Helper()

	var out []string

	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, path)
		}

		return err
	}))

	return out
}

func TestStage(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	published := files(t, b.Dir)

	out, err := b.run(t.Context(), "widget", "v1.0.0")
	require.NoError(t, err)

	changes := b.changes(t)
	require.Len(t, changes, 1)
	assert.Equal(t, int64(1), changes[0].Role.Signed.Version)
	assert.Empty(t, changes[0].Role.Signatures)
	assert.Contains(t, changes[0].Role.Signed.Targets, "widget_1.0.0_linux_amd64.tar.gz")
	assert.Contains(t, changes[0].Role.Signed.Targets, "widget_1.0.0_darwin_arm64.tar.gz")
	assert.Equal(t, published, files(t, b.Dir), "nothing is published")

	assert.Equal(t, `Staged widget 1.0.0, commit `+commit+`
  Role      `+changes[0].Hash+`
  Archives  2, of which 2 uploaded now
    linux/amd64      widget_Linux_x86_64.tar.gz, listed as widget_1.0.0_linux_amd64.tar.gz
    darwin/arm64     widget_Darwin_arm64.tar.gz, listed as widget_1.0.0_darwin_arm64.tar.gz
Left out, because the name doesn't end in a platform: widget_1.0.0_amd64.deb
`, out)
}

func TestStagingAgain(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	_, err := b.run(t.Context(), "widget", "1.0.0")
	require.NoError(t, err)

	before := files(t, b.staging)

	// The role's expiry is in whole seconds, so a later run would make another role.
	time.Sleep(1100 * time.Millisecond)

	out, err := b.run(t.Context(), "widget", "1.0.0")
	require.NoError(t, err)
	assert.Contains(t, out, "of which 0 uploaded now")
	assert.NotContains(t, out, "Warning")
	assert.Equal(t, before, files(t, b.staging))

	out, err = b.run(t.Context(), "widget", "1.0.1")
	require.NoError(t, err)
	assert.Contains(t, out, "Warning: staging has another change that could be published in place of this one: ")
	assert.Len(t, b.changes(t), 2)
}

// Each change here is one that an unfinished or abandoned run could leave behind.
func TestOtherChangesInStaging(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		version int64
		expires time.Duration
		warned  bool
	}{
		"one that could be next": {version: 1, expires: 24 * time.Hour, warned: true},
		"one that has expired":   {version: 1, expires: -time.Hour},
		"another number":         {version: 9, expires: 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t)
			role := &staging.Role{Signed: metadata.Targets(time.Now().Add(tt.expires).UTC().Truncate(time.Second)).Signed}
			role.Signed.Version = tt.version
			left, err := b.store(t).PutChange(t.Context(), "widget", role, nil)
			require.NoError(t, err)

			out, err := b.run(t.Context(), "widget", "1.0.0")
			require.NoError(t, err)
			assert.Equal(t, tt.warned, strings.Contains(out, left.Hash), out)

			for _, change := range b.changes(t) {
				if change.Hash != left.Hash {
					assert.Greater(t, time.Until(change.Role.Signed.Expires), 48*time.Hour, "it keeps its own expiry")
				}
			}
		})
	}
}

func TestTheSettings(t *testing.T) {
	b := newBench(t)

	t.Setenv("SIGILLUM_RELEASE_BUCKETS_REPOSITORY", b.Dir)
	t.Setenv("SIGILLUM_RELEASE_ROOT", b.Root)
	t.Chdir(filepath.Dir(b.staging))

	// A flag wins, and a folder may be relative.
	t.Setenv("SIGILLUM_RELEASE_BUCKETS_STAGING", filepath.Join(b.staging, "missing"))

	_, err := b.run(t.Context(), "widget", "1.0.0", "--repository=", "--root=", "--staging", "staging")
	require.NoError(t, err)
	assert.Len(t, b.changes(t), 1)
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	empty := filepath.Join(filepath.Dir(b.Dir), "empty")
	require.NoError(t, os.Mkdir(empty, 0o700))

	other, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now())
	require.NoError(t, err)

	missing := filepath.Join(filepath.Dir(b.Dir), "missing")

	for name, tt := range map[string]struct {
		product string
		args    []string
		is      error
		says    string
	}{
		"no staging named":      {args: []string{"--staging="}, is: releasecmd.ErrSetting, says: "use --staging, SIGILLUM_RELEASE_BUCKETS_STAGING, or release.buckets.staging"},
		"no repository named":   {args: []string{"--repository="}, is: releasecmd.ErrSetting, says: "--repository"},
		"no root named":         {args: []string{"--root="}, is: releasecmd.ErrSetting, says: "--root"},
		"a mistyped folder":     {args: []string{"--repository", missing}, is: fs.ErrNotExist, says: "--repository"},
		"a file for a folder":   {args: []string{"--staging", b.Root}, is: releasecmd.ErrSetting, says: "isn't a folder"},
		"an unknown service":    {args: []string{"--staging", "ftp://example"}, is: releasecmd.ErrSetting, says: "no support for ftp storage"},
		"nothing published":     {args: []string{"--repository", empty}, is: releasecmd.ErrNothingPublished},
		"another root":          {args: []string{"--root", other.Root}, says: "reading the repository"},
		"a product not listed":  {product: "gadget", is: nextrole.ErrProduct, says: "gadget"},
		"a short commit":        {args: []string{"--commit", "abc123"}, says: "commit"},
		"a missing build":       {args: []string{"--dir", missing}, says: "--dir"},
		"no checksums":          {args: []string{"--checksums", "sums.txt"}, is: fs.ErrNotExist, says: "checksums file"},
		"a channel in capitals": {args: []string{"--channel", "Beta"}, says: "channel"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			product := tt.product
			if product == "" {
				product = "widget"
			}

			_, err := b.run(t.Context(), product, "1.0.0", tt.args...)
			require.Error(t, err)

			if tt.is != nil {
				require.ErrorIs(t, err, tt.is)
			}

			assert.Regexp(t, regexp.QuoteMeta(tt.says), err.Error())
		})
	}

	t.Cleanup(func() {
		assert.Empty(t, files(t, b.staging), "a refusal uploads nothing")
		assert.NoDirExists(t, missing)
	})
}

// A publication that was cut off leaves its role file, and nothing else that clients see.
func TestStagingAfterAnInterruptedPublication(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		signers []string
		changes int
	}{
		"signed":   {[]string{"ci", "alice"}, 1},
		"unsigned": {[]string{"ci"}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t)
			_, err := b.run(t.Context(), "widget", "1.0.0")
			require.NoError(t, err)

			left := b.changes(t)[0]
			role := &staging.Role{Signed: left.Role.Signed}

			for _, signer := range tt.signers {
				signature, err := b.Sign(left.Role, signer)
				require.NoError(t, err)

				role.Signatures = append(role.Signatures, signature)
			}

			require.NoError(t, role.ToFile(filepath.Join(b.Dir, "1.widget.json"), false))

			out, err := b.run(t.Context(), "widget", "1.0.0")
			require.NoError(t, err)
			assert.NotContains(t, out, "Warning", "the one whose number is used isn't a rival")
			assert.Len(t, b.changes(t), tt.changes)

			// Another release takes the next number.
			_, err = b.run(t.Context(), "widget", "1.0.1")
			require.NoError(t, err)

			highest := int64(0)
			for _, change := range b.changes(t) {
				highest = max(highest, change.Role.Signed.Version)
			}

			assert.Equal(t, int64(2), highest)
		})
	}
}

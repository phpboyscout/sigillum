package staging_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

var now = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

const archive = "the program"

// bench is a product with two signers, and a staging folder to attack.
type bench struct {
	dir     string
	store   *staging.Store
	layout  tuf.Layout
	targets *staging.Role
	ci, who *ecdsa.PrivateKey
}

func newBench(t *testing.T) *bench {
	t.Helper()

	dir := t.TempDir()
	bucket, err := folder.Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bucket.Close() })

	b := &bench{dir: dir, store: staging.New(bucket), ci: newKey(t), who: newKey(t)}
	b.layout = tuf.Layout{Product: "widget", Policy: tuf.Policy{
		Notary: tuf.NotaryNone, Approvals: 1,
		Required:  map[string][]string{"ci": {keyID(t, b.ci)}},
		Approvers: [][]string{{keyID(t, b.who)}},
	}}
	b.targets, err = repo.NewTargets(1, []repo.Delegation{{
		Layout: b.layout, Keys: []*metadata.Key{public(t, b.ci), public(t, b.who)},
	}}, now)
	require.NoError(t, err)

	return b
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func public(t *testing.T, key *ecdsa.PrivateKey) *metadata.Key {
	t.Helper()

	k, err := metadata.KeyFromPublicKey(key.Public())
	require.NoError(t, err)

	return k
}

func keyID(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()

	id, err := public(t, key).ID()
	require.NoError(t, err)

	return id
}

func sum(content string) string {
	s := sha256.Sum256([]byte(content))

	return hex.EncodeToString(s[:])
}

func (b *bench) role(t *testing.T, version int64) *staging.Role {
	t.Helper()

	digest := sha256.Sum256([]byte(archive))
	role, err := repo.NewProduct(b.layout, version, []repo.File{{
		Name: "widget_1.0.0_linux_amd64.tar.gz", Length: int64(len(archive)), SHA256: digest[:],
		Release: tuf.Release{Product: "widget", Version: "1.0.0", Channel: "stable", OS: "linux", Arch: "amd64", Commit: strings.Repeat("a", 40)},
	}}, nil, now)
	require.NoError(t, err)

	return role
}

func (b *bench) put(t *testing.T, version int64) staging.Change {
	t.Helper()

	change, err := b.store.PutChange(t.Context(), "widget", b.role(t, version), []byte("sums"))
	require.NoError(t, err)

	return change
}

func (b *bench) sign(t *testing.T, change staging.Change, key *ecdsa.PrivateKey) metadata.Signature {
	t.Helper()

	s, err := signer.New(key)
	require.NoError(t, err)

	role := &staging.Role{Signed: change.Role.Signed}
	signature, err := role.Sign(s)
	require.NoError(t, err)

	return *signature
}

func (b *bench) write(t *testing.T, name, content string) {
	t.Helper()

	path := filepath.Join(b.dir, filepath.FromSlash(name))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func (b *bench) read(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(b.dir, filepath.FromSlash(name)))
	require.NoError(t, err)

	return string(content)
}

func TestFiles(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	size := int64(len(archive))

	stored, err := b.store.PutFile(t.Context(), sum(archive), size, strings.NewReader(archive))
	require.NoError(t, err)
	assert.True(t, stored)

	stored, err = b.store.PutFile(t.Context(), sum(archive), size, strings.NewReader("never read"))
	require.NoError(t, err)
	assert.False(t, stored, "staging the same commit again uploads only what is missing")

	var out bytes.Buffer
	require.NoError(t, b.store.OpenFile(t.Context(), sum(archive), size, &out))
	assert.Equal(t, archive, out.String())

	require.ErrorIs(t, b.store.OpenFile(t.Context(), sum("other"), 5, &out), staging.ErrMissing)
}

func TestAFileThatIsNotWhatItsNameSays(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	size := int64(len(archive))

	for name, content := range map[string]string{
		"other content": "THE PROGRAM",
		"longer":        archive + "!",
		"shorter":       archive[:3],
	} {
		_, err := b.store.PutFile(t.Context(), sum(archive), size, strings.NewReader(content))
		require.ErrorIs(t, err, staging.ErrChanged, name)
		require.NoFileExists(t, filepath.Join(b.dir, "files", sum(archive)), "%s: nothing may be left behind", name)
	}

	for name, content := range map[string]string{"other content": "THE PROGRAM", "longer": archive + "!", "shorter": archive[:3]} {
		b.write(t, "files/"+sum(archive), content)
		require.ErrorIs(t, b.store.OpenFile(t.Context(), sum(archive), size, &bytes.Buffer{}), staging.ErrChanged, name)
	}

	b.write(t, "files/"+sum(archive), archive[:3])

	_, err := b.store.PutFile(t.Context(), sum(archive), size, strings.NewReader(archive))
	require.ErrorIs(t, err, staging.ErrTaken, "one of another length is there")

	_, err = b.store.PutFile(t.Context(), "../escape", size, strings.NewReader(archive))
	require.ErrorContains(t, err, "isn't a SHA-256")
}

func TestAChangeIsNamedByItsRoleAlone(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	role := b.role(t, 1)
	change, err := b.store.PutChange(t.Context(), "widget", role, []byte("sums"))
	require.NoError(t, err)

	role.Signatures = append(role.Signatures, b.sign(t, change, b.ci))
	again, err := b.store.PutChange(t.Context(), "widget", role, []byte("sums"))
	require.NoError(t, err)
	assert.Equal(t, change.Hash, again.Hash)
	assert.NotContains(t, b.read(t, "changes/widget/"+change.Hash+"/role.json"), keyID(t, b.ci), "the role is stored without signatures")
	assert.Len(t, role.Signatures, 1, "the caller's role is left alone")

	got, err := b.store.Checksums(t.Context(), change)
	require.NoError(t, err)
	assert.Equal(t, "sums", string(got))

	_, err = b.store.PutChange(t.Context(), "widget", role, []byte("other sums"))
	require.ErrorIs(t, err, staging.ErrTaken)
	assert.Equal(t, "sums", b.read(t, "changes/widget/"+change.Hash+"/checksums.txt"))
}

func TestOnlyFinishedChangesAreListed(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	first, second := b.put(t, 1), b.put(t, 2)

	b.write(t, "changes/widget/"+sum("uploading")+"/checksums.txt", "sums")
	b.write(t, "changes/widget/"+sum("renamed")+"/role.json", b.read(t, "changes/widget/"+first.Hash+"/role.json"))
	b.write(t, "changes/widget/"+sum("junk")+"/role.json", "{}")
	b.write(t, "changes/widget/notes/role.json", "{}")
	b.write(t, "changes/widget-pro/"+first.Hash+"/role.json", "{}")

	changes, err := b.store.Changes(t.Context(), "widget")
	require.NoError(t, err)

	hashes := make([]string, 0, len(changes))
	for _, change := range changes {
		hashes = append(hashes, change.Hash)
	}

	assert.ElementsMatch(t, []string{first.Hash, second.Hash}, hashes)

	_, err = b.store.Change(t.Context(), "widget", sum("uploading"))
	require.ErrorIs(t, err, staging.ErrMissing)
	_, err = b.store.Change(t.Context(), "widget", sum("renamed"))
	require.ErrorIs(t, err, staging.ErrChanged)
	_, err = b.store.Change(t.Context(), "widget", "../"+first.Hash)
	require.ErrorContains(t, err, "isn't the hash of a role")
	_, err = b.store.Changes(t.Context(), "../widget")
	require.Error(t, err)
}

func TestSignaturesInTheRoleFileAreIgnored(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.put(t, 1)
	signed := &staging.Role{Signed: change.Role.Signed, Signatures: []metadata.Signature{b.sign(t, change, b.ci)}}
	content, err := signed.ToBytes(false)
	require.NoError(t, err)
	b.write(t, "changes/widget/"+change.Hash+"/role.json", string(content))

	got, err := b.store.Change(t.Context(), "widget", change.Hash)
	require.NoError(t, err)
	assert.Empty(t, got.Role.Signatures)
}

func TestSignatures(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.put(t, 1)

	for _, key := range []*ecdsa.PrivateKey{b.ci, b.who, b.ci} {
		require.NoError(t, b.store.PutSignature(t.Context(), b.targets, change, b.sign(t, change, key)), "signing twice is no error")
	}

	role, err := b.store.Signed(t.Context(), b.targets, change)
	require.NoError(t, err)
	assert.Len(t, role.Signatures, 2)
	require.NoError(t, repo.CheckProductSignatures(b.targets, role, b.layout))
	assert.Empty(t, change.Role.Signatures)
}

func TestASignatureThatDoesNotCount(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change, other := b.put(t, 1), b.put(t, 2)
	stranger := newKey(t)
	borrowed := b.sign(t, change, stranger)
	borrowed.KeyID = keyID(t, b.ci)

	for name, signature := range map[string]metadata.Signature{
		"a stranger's":             b.sign(t, change, stranger),
		"a stranger's, as CI":      borrowed,
		"CI's, for another change": b.sign(t, other, b.ci),
		"a name that isn't an ID":  {KeyID: "../role.json"},
	} {
		require.ErrorIs(t, b.store.PutSignature(t.Context(), b.targets, change, signature), staging.ErrSignature, name)
	}

	ci := "changes/widget/" + change.Hash + "/signatures/" + keyID(t, b.ci)
	asJSON := func(signature metadata.Signature) string {
		content, err := signature.MarshalJSON()
		require.NoError(t, err)

		return string(content)
	}

	for name, content := range map[string]string{
		"junk":                          "junk",
		"CI's own, but too large":       asJSON(b.sign(t, change, b.ci)) + strings.Repeat(" ", 17<<10),
		"the approver's, filed as CI's": asJSON(b.sign(t, change, b.who)),
		"a stranger's, as CI":           asJSON(borrowed),
		"CI's, for another change":      asJSON(b.sign(t, other, b.ci)),
	} {
		b.write(t, ci, content)

		role, err := b.store.Signed(t.Context(), b.targets, change)
		require.NoError(t, err, name)
		assert.Empty(t, role.Signatures, name)

		// CI can't replace it, and must not be told that it has signed.
		require.ErrorIs(t, b.store.PutSignature(t.Context(), b.targets, change, b.sign(t, change, b.ci)), staging.ErrTaken, name)
	}
}

func TestAProductThatNobodyLists(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	change := b.put(t, 1)
	signature := b.sign(t, change, b.ci)

	for _, targets := range []*staging.Role{metadata.Targets(now), func() *staging.Role {
		other := *b.targets
		delegations := *other.Signed.Delegations
		delegations.Roles = nil
		other.Signed.Delegations = &delegations

		return &other
	}()} {
		require.ErrorIs(t, b.store.PutSignature(t.Context(), targets, change, signature), staging.ErrSignature)

		role, err := b.store.Signed(t.Context(), targets, change)
		require.NoError(t, err)
		assert.Empty(t, role.Signatures)
	}
}

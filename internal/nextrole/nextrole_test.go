package nextrole_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
)

var now = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

type keys map[string]*ecdsa.PrivateKey

func newKeys(t *testing.T) keys {
	t.Helper()

	k := keys{}

	for _, name := range []string{"ci", "notary", "new-notary", "alice"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		k[name] = key
	}

	return k
}

func (k keys) public(t *testing.T, name string) *metadata.Key {
	t.Helper()

	key, err := metadata.KeyFromPublicKey(k[name].Public())
	require.NoError(t, err)

	return key
}

func (k keys) id(t *testing.T, name string) string {
	t.Helper()

	id, err := k.public(t, name).ID()
	require.NoError(t, err)

	return id
}

// product finds widget under a policy, with role as its published one.
func (k keys) product(t *testing.T, role *nextrole.Role, notary tuf.Notary, older tuf.Older, notaryKey string) nextrole.Product {
	t.Helper()

	policy := tuf.Policy{
		Notary: notary, Older: older, Approvals: 1,
		Required:  map[string][]string{"ci": {k.id(t, "ci")}},
		Approvers: [][]string{{k.id(t, "alice")}},
	}
	held := []*metadata.Key{k.public(t, "ci"), k.public(t, "alice")}

	if notary != tuf.NotaryNone {
		policy.Review = tuf.ReviewStrict
		policy.Required["notary"] = []string{k.id(t, notaryKey)}
		held = append(held, k.public(t, notaryKey))
	}

	targets, err := repo.NewTargets(1, []repo.Delegation{{Layout: tuf.Layout{Product: "widget", Policy: policy}, Keys: held}}, now)
	require.NoError(t, err)

	found, err := nextrole.Find(targets, role, "widget")
	require.NoError(t, err)

	return found
}

func (k keys) without(t *testing.T, role *nextrole.Role) nextrole.Product {
	t.Helper()

	return k.product(t, role, tuf.NotaryNone, tuf.OlderDrop, "")
}

func (k keys) sign(t *testing.T, role *nextrole.Role, name string) {
	t.Helper()

	s, err := signer.New(k[name])
	require.NoError(t, err)
	_, err = role.Sign(s)
	require.NoError(t, err)
}

func files(version string, platforms ...string) []repo.File {
	var out []repo.File

	for _, platform := range platforms {
		name := "widget_" + version + "_linux_" + platform + ".tar.gz"
		digest := sha256.Sum256([]byte(name))
		out = append(out, repo.File{
			Name: name, Length: int64(len(name)), SHA256: digest[:],
			Release: tuf.Release{
				Product: "widget", Version: version, Channel: "stable", OS: "linux", Arch: platform, Commit: strings.Repeat("a", 40),
			},
		})
	}

	return out
}

func release(t *testing.T, p nextrole.Product, files []repo.File) nextrole.Next {
	t.Helper()

	next, err := p.Release(files, now)
	require.NoError(t, err)

	return next
}

func latest(t *testing.T, role *nextrole.Role, arch string) string {
	t.Helper()

	entry := role.Signed.Targets["widget_latest_stable_linux_"+arch+".json"]
	require.NotNil(t, entry)
	got, err := tuf.ParseLatest(*entry.Custom)
	require.NoError(t, err)

	return got.Version
}

func TestReleasesAddUp(t *testing.T) {
	t.Parallel()

	k := newKeys(t)
	first := files("1.0.0", "amd64", "arm64")
	first[0].Extra = map[string]json.RawMessage{"build": json.RawMessage(`{"runner":"a"}`)}

	one := release(t, k.without(t, nil), first).Role
	assert.Equal(t, int64(1), one.Signed.Version)
	assert.Len(t, one.Signed.Targets, 4)

	two := release(t, k.without(t, one), files("1.1.0", "amd64"))
	assert.Equal(t, int64(2), two.Role.Signed.Version)
	assert.Empty(t, two.Dropped)
	assert.Empty(t, two.Marked)
	assert.Equal(t, "1.1.0", latest(t, two.Role, "amd64"))
	assert.Equal(t, "1.0.0", latest(t, two.Role, "arm64"))

	for name, file := range one.Signed.Targets {
		if !strings.Contains(name, "_latest_") {
			assert.JSONEq(t, string(*file.Custom), string(*two.Role.Signed.Targets[name].Custom), name)
			assert.Equal(t, file.Hashes, two.Role.Signed.Targets[name].Hashes, name)
			assert.Equal(t, file.Length, two.Role.Signed.Targets[name].Length, name)
		}
	}

	// A fix for an older line doesn't move the newest.
	three := release(t, k.without(t, two.Role), files("1.0.1", "amd64"))
	assert.Equal(t, "1.1.0", latest(t, three.Role, "amd64"))
}

func TestTheFloorStays(t *testing.T) {
	t.Parallel()

	k := newKeys(t)
	p := k.without(t, nil)
	published, err := repo.NewProduct(p.Layout, 7, files("1.2.0", "amd64"), &tuf.Floor{MinVersion: "1.1.0"}, now)
	require.NoError(t, err)

	next := release(t, k.without(t, published), files("1.1.0", "amd64"))
	assert.Equal(t, int64(8), next.Role.Signed.Version)
	floor, err := tuf.ParseFloor(*next.Role.Signed.Targets["widget_min_version.json"].Custom)
	require.NoError(t, err)
	assert.Equal(t, "1.1.0", floor.MinVersion)

	_, err = k.without(t, published).Release(files("1.0.9", "amd64"), now)
	require.ErrorIs(t, err, nextrole.ErrVersion)
	require.ErrorContains(t, err, "older than 1.1.0")
}

func TestReleasesFromBeforeTheNotary(t *testing.T) {
	t.Parallel()

	k := newKeys(t)
	before := release(t, k.without(t, nil), files("1.0.0", "amd64", "arm64")).Role
	before = release(t, k.without(t, before), files("1.1.0", "amd64")).Role
	k.sign(t, before, "ci")
	k.sign(t, before, "alice")

	dropped := release(t, k.product(t, before, tuf.NotaryJoining, tuf.OlderDrop, "notary"), files("1.2.0", "amd64"))
	assert.Equal(t, []string{"1.0.0", "1.1.0"}, dropped.Dropped)
	assert.Empty(t, dropped.Marked)
	assert.Len(t, dropped.Role.Signed.Targets, 2)

	kept := release(t, k.product(t, before, tuf.NotaryJoining, tuf.OlderKeep, "notary"), files("1.2.0", "amd64"))
	assert.Equal(t, []string{"1.0.0", "1.1.0"}, kept.Marked)
	assert.Empty(t, kept.Dropped)
	assert.Equal(t, tuf.NotaryNone, notaryOf(t, kept.Role, "widget_1.0.0_linux_arm64.tar.gz"))
	assert.Empty(t, notaryOf(t, kept.Role, "widget_1.2.0_linux_amd64.tar.gz"))

	// Once the notary has signed, what it signed stays as it is.
	k.sign(t, kept.Role, "notary")
	after := release(t, k.product(t, kept.Role, tuf.NotaryJoining, tuf.OlderKeep, "notary"), files("1.3.0", "amd64"))
	assert.Empty(t, after.Marked)
	assert.Equal(t, tuf.NotaryNone, notaryOf(t, after.Role, "widget_1.1.0_linux_amd64.tar.gz"))
	assert.Empty(t, notaryOf(t, after.Role, "widget_1.2.0_linux_amd64.tar.gz"))

	// Nor does a notary's new key make its old releases look unchecked.
	k.sign(t, dropped.Role, "notary")
	replaced := release(t, k.product(t, dropped.Role, tuf.NotaryRequired, tuf.OlderDrop, "new-notary"), files("1.3.0", "amd64"))
	assert.Empty(t, replaced.Dropped)
	assert.Empty(t, notaryOf(t, replaced.Role, "widget_1.2.0_linux_amd64.tar.gz"))
}

func notaryOf(t *testing.T, role *nextrole.Role, name string) tuf.Notary {
	t.Helper()

	require.Contains(t, role.Signed.Targets, name)
	got, err := tuf.ParseRelease(*role.Signed.Targets[name].Custom)
	require.NoError(t, err)

	return got.Notary
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	k := newKeys(t)
	p := k.without(t, nil)

	_, err := nextrole.Find(p.Targets, nil, "gadget")
	require.ErrorIs(t, err, nextrole.ErrProduct)
	require.ErrorContains(t, err, "gadget")
	_, err = nextrole.Find(metadata.Targets(), nil, "widget")
	require.Error(t, err)

	_, err = p.Release(nil, now)
	require.ErrorIs(t, err, nextrole.ErrVersion)

	one := release(t, p, files("1.0.0", "amd64")).Role
	_, err = k.without(t, one).Release(files("1.0.0", "arm64"), now)
	require.ErrorIs(t, err, nextrole.ErrVersion)
	require.ErrorContains(t, err, "already published")

	one.Signed.Targets["widget_1.0.0_linux_amd64.tar.gz"].Custom = nil
	_, err = k.without(t, one).Release(files("1.1.0", "amd64"), now)
	require.ErrorIs(t, err, tuf.ErrInvalidRelease)
}

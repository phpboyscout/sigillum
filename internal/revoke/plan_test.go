package revoke_test

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/signing-trust/revocation"

	"gitlab.com/phpboyscout/sigillum/internal/revoke"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
)

var (
	day1 = time.Date(2026, time.November, 2, 0, 0, 0, 0, time.UTC)
	day2 = day1.AddDate(0, 0, 1)

	fpA, fpB         = strings.Repeat("A", 40), strings.Repeat("B", 40)
	digestA, digestB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)
)

func signed(t *testing.T, key ed25519.PrivateKey, p revoke.Plan, previous *revocation.List) *revocation.List {
	t.Helper()

	list, signature, err := revocation.Sign(key, p.List, previous)
	require.NoError(t, err)

	pub, err := signcmd.MinisignPublicKey(key)
	require.NoError(t, err)

	a, err := revocation.NewAuthority(pub.Encode())
	require.NoError(t, err)

	l, err := a.Verify(p.List.Tool, list, signature)
	require.NoError(t, err)

	return l
}

func firstList(t *testing.T) *revocation.List {
	t.Helper()

	p, err := revoke.NewPlan(revoke.Request{
		Tool: "demo", Now: day1, Since: day1,
		Keys: []revoke.Key{{Fingerprint: fpA}}, Builds: []revoke.Build{{Digest: digestA}}, HostVersions: []string{"v1.0.0"},
	})
	require.NoError(t, err)

	return signed(t, signtest.Ed25519Key(), p, nil)
}

func TestNewPlan_CarriesEverythingAndTakesTheNextEpoch(t *testing.T) {
	t.Parallel()

	first := firstList(t)

	p, err := revoke.NewPlan(revoke.Request{
		Tool: "demo", Previous: first, Now: day2, Since: day2,
		Keys: []revoke.Key{{Fingerprint: fpB}}, Builds: []revoke.Build{{Digest: digestB}}, HostVersions: []string{"1.1.0"},
	})
	require.NoError(t, err)

	second := signed(t, signtest.Ed25519Key(), p, first)
	assert.EqualValues(t, 2, second.Epoch)
	assert.ElementsMatch(t, []revocation.Key{{Fingerprint: fpA, Since: day1}, {Fingerprint: fpB, Since: day2}}, second.Keys)
	assert.ElementsMatch(t, []revocation.Build{{Digest: digestA, Since: day1}, {Digest: digestB, Since: day2}}, second.Builds)
	assert.ElementsMatch(t, []revocation.HostVersion{{Version: "1.0.0", Since: day1}, {Version: "1.1.0", Since: day2}}, second.HostVersions)
	assert.Len(t, first.Keys, 1, "planning must not change the previous list")
}

func TestNewPlan_KeepsTheDateOfAnEntryItAlreadyHolds(t *testing.T) {
	t.Parallel()

	p, err := revoke.NewPlan(revoke.Request{
		Tool: "demo", Previous: firstList(t), Now: day2, Since: day2,
		Keys: []revoke.Key{{Fingerprint: fpA}, {Fingerprint: fpB}}, Builds: []revoke.Build{{Digest: digestA}}, HostVersions: []string{"v1.0.0"},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{fpA, digestA, "1.0.0"}, p.Held)
	assert.Equal(t, []revoke.Key{{Fingerprint: fpB}}, p.Keys)
	assert.Equal(t, day1, p.List.Keys[0].Since)
}

func TestNewPlan_ARunThatAddsNothing(t *testing.T) {
	t.Parallel()

	first := firstList(t)

	_, err := revoke.NewPlan(revoke.Request{Tool: "demo", Previous: first, Now: day2, Since: day2})
	require.ErrorContains(t, err, "nothing to revoke")

	_, err = revoke.NewPlan(revoke.Request{
		Tool: "demo", Previous: first, Now: day2, Since: day2, Builds: []revoke.Build{{Digest: digestA}},
	})
	require.ErrorContains(t, err, "already revokes "+digestA)

	p, err := revoke.NewPlan(revoke.Request{Tool: "demo", Now: day1, Since: day1})
	require.NoError(t, err, "a first list may be empty")
	assert.EqualValues(t, 1, p.List.Epoch)

	p, err = revoke.NewPlan(revoke.Request{Tool: "demo", Previous: first, NewAuthority: true, Now: day2, Since: day2})
	require.NoError(t, err, "a new authority key repeats the old key's list")
	assert.EqualValues(t, 2, p.List.Epoch)

	p, err = revoke.NewPlan(revoke.Request{Tool: "renamed", Previous: first, Now: day2, Since: day2})
	require.NoError(t, err, "a renamed tool repeats the old name's list")
	assert.EqualValues(t, 1, p.List.Epoch)
	assert.Len(t, p.List.Keys, 1)
}

func TestNewPlan_Refusals(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		req  revoke.Request
		want string
	}{
		"one build twice":              {revoke.Request{Builds: []revoke.Build{{Digest: digestA}, {Digest: digestA}}}, "given more than once"},
		"one version in two spellings": {revoke.Request{HostVersions: []string{"1.0.0", "v1.0.0"}}, "given more than once"},
		"a digest in the wrong form":   {revoke.Request{Builds: []revoke.Build{{Digest: strings.Repeat("a", 64)}}}, "is not sha256:"},
		"a version that isn't one":     {revoke.Request{HostVersions: []string{"latest"}}, "is not a semantic version"},
	} {
		tc.req.Tool, tc.req.Now, tc.req.Since = "demo", day1, day1

		_, err := revoke.NewPlan(tc.req)
		require.ErrorContains(t, err, tc.want, name)
	}
}

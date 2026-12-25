package rotate

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/signing-openpgp/verify"
	trust "gitlab.com/phpboyscout/go/signing-trust"
)

func trustSet(t *testing.T, release []releaseKey, anchorOnly ...releaseKey) *verify.TrustSet {
	t.Helper()

	var keys [][]byte
	var fps []string

	for _, k := range release {
		keys = append(keys, k.armored)
	}

	for _, k := range anchorOnly {
		keys = append(keys, k.armored)
		fps = append(fps, k.fingerprint)
	}

	r, err := verify.BuildKeyResolver(verify.KeyResolverConfig{KeySource: "embedded", AnchorOnlyFingerprints: fps}, keys...)
	require.NoError(t, err)

	ts, err := r.Resolve(context.Background())
	require.NoError(t, err)

	return ts
}

func apply(t *testing.T, a authority, manifest, signature []byte, stored trust.RotationRecord, ts *verify.TrustSet) (trust.RotationRecord, error) {
	t.Helper()

	auth, err := trust.NewRotationAuthority(a.public)
	require.NoError(t, err)

	m, err := auth.VerifyRotationManifest(manifest, signature)
	require.NoError(t, err)

	return trust.Apply(m, stored, ts, now)
}

func TestBuild_TheFireDrillIsEpochOneAndApplies(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1 := newReleaseKey(t, "v1")

	manifest, signature := issue(t, a, scheduled())

	rec, err := apply(t, a, manifest, signature, trust.RotationRecord{}, trustSet(t, []releaseKey{v1}))
	require.NoError(t, err)
	assert.Equal(t, trust.RotationRecord{Epoch: 1}, rec)
}

func TestBuild_AnEpochAboveOneNeedsThePreviousManifest(t *testing.T) {
	t.Parallel()

	req := scheduled()
	req.Epoch = 2

	_, _, err := Build(req, newAuthority(t).public)
	require.ErrorIs(t, err, ErrNeedsPrevious)
}

func TestBuild_CarriesThePreviousManifestForward(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2, v3 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2"), newReleaseKey(t, "v3")

	first := compromise()
	first.Add = []KeyFile{{Armored: v2.armored}}
	first.Revoke = []Revocation{{Fingerprint: v1.fingerprint, Since: now.Add(-3 * time.Hour)}}
	prevManifest, prevSig := issue(t, a, first)

	second := compromise()
	second.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
	second.Add = []KeyFile{{Armored: v3.armored}}

	m, notes, err := Build(second, a.public)
	require.NoError(t, err)
	assert.Equal(t, Carried{v1.fingerprint: true, v2.fingerprint: true}, notes.Carried, "v3 is this run's")
	assert.EqualValues(t, 2, m.Epoch)
	assert.ElementsMatch(t, []string{v2.fingerprint, v3.fingerprint}, addedFingerprints(m))
	require.Len(t, m.Revoke, 1)
	assert.Equal(t, v1.fingerprint, m.Revoke[0].Fingerprint)
	assert.Equal(t, now.Add(-3*time.Hour), m.Revoke[0].Since, "a carried revoke keeps its since")
}

func TestBuild_RevokingACarriedAddRemovesIt(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v2 := newReleaseKey(t, "v2")

	first := scheduled()
	first.Add = []KeyFile{{Armored: v2.armored}}
	prevManifest, prevSig := issue(t, a, first)

	second := compromise()
	second.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
	second.Revoke = []Revocation{{Fingerprint: v2.fingerprint}}
	second.Anchors = [][]byte{newReleaseKey(t, "v1").armored}

	m, notes, err := Build(second, a.public)
	require.NoError(t, err)
	assert.Empty(t, notes.Carried, "revoking a carried add is this run's change")
	assert.Empty(t, m.Add)
	require.Len(t, m.Revoke, 1)
}

func TestBuild_TheEpochGuard(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	prevManifest, prevSig := issue(t, a, scheduled())

	for name, tc := range map[string]struct {
		epoch    uint64
		allowGap bool
		want     error
	}{
		"the next epoch by default":       {0, false, nil},
		"the next epoch named":            {2, false, nil},
		"a gap":                           {5, false, ErrEpochGap},
		"a gap, allowed":                  {5, true, nil},
		"the previous epoch":              {1, true, ErrEpochNotAfterPrevious},
		"beyond what an updater accepts":  {1026, true, ErrEpochTooFar},
		"the furthest an updater accepts": {1025, true, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := scheduled()
			req.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
			req.Epoch = tc.epoch
			req.AllowEpochGap = tc.allowGap

			_, _, err := Build(req, a.public)
			if tc.want == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestBuild_ThePreviousManifestMustVerify(t *testing.T) {
	t.Parallel()

	a, old := newAuthority(t), newAuthority(t)
	prevManifest, prevSig := issue(t, old, scheduled())

	req := scheduled()
	req.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}

	_, _, err := Build(req, a.public)
	require.ErrorIs(t, err, trust.ErrRotationSignatureInvalid, "signed by another authority")

	req.PreviousAuthority = old.public
	_, _, err = Build(req, a.public)
	require.NoError(t, err, "succession names the old authority")

	tampered := append([]byte(nil), prevManifest...)
	tampered[len(tampered)-3] ^= 1
	req.Previous = &Previous{Manifest: tampered, Signature: prevSig}
	_, _, err = Build(req, a.public)
	require.Error(t, err)
}

// A scheduled manifest after a compromise carries its revokes and stays
// scheduled (go-tool-base spec 0101 D5 and D13, amended 2026-11-27).
func TestBuild_AScheduledManifestCarriesTheEarlierRevokes(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2, v3 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2"), newReleaseKey(t, "v3")

	revoking := compromise()
	revoking.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
	revoking.Add = []KeyFile{{Armored: v2.armored}}
	prevManifest, prevSig := issue(t, a, revoking)

	for name, run := range map[string]func(r *Request){
		"adding a key":                 func(r *Request) { r.Add = []KeyFile{{Armored: v3.armored}} },
		"repeating the carried revoke": func(r *Request) { r.Revoke = []Revocation{{Fingerprint: strings.ToLower(v1.fingerprint)}} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := scheduled()
			req.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
			run(&req)

			m, notes, err := Build(req, a.public)
			require.NoError(t, err)
			assert.Equal(t, trust.RotationReasonScheduled, m.Reason)
			require.Len(t, m.Revoke, 1)
			assert.Equal(t, v1.fingerprint, m.Revoke[0].Fingerprint)
			assert.True(t, notes.Carried[v1.fingerprint])
		})
	}
}

// Revocation is permanent (go-tool-base spec 0101 D20), so re-adding a revoked
// key is refused whatever the reason (sigillum#32).
func TestBuild_ARevokedKeyCannotBeAddedAgain(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2")

	revoking := compromise()
	revoking.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
	revoking.Add = []KeyFile{{Armored: v2.armored}}
	prevManifest, prevSig := issue(t, a, revoking)

	for name, req := range map[string]Request{"scheduled": scheduled(), "compromise": compromise()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
			req.Add = []KeyFile{{Name: "v1.asc", Armored: v1.armored}}

			_, _, err := Build(req, a.public)
			require.ErrorIs(t, err, ErrAddsRevokedKey)
			require.NotErrorIs(t, err, ErrScheduledRevoke)
			assert.Contains(t, err.Error(), v1.fingerprint)
			assert.Contains(t, err.Error(), "v1.asc")
		})
	}
}

func TestBuild_AScheduledManifestCannotAddARevoke(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2")

	revoking := compromise()
	revoking.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
	revoking.Add = []KeyFile{{Armored: v2.armored}}
	prevManifest, prevSig := issue(t, a, revoking)

	req := scheduled()
	req.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
	req.Revoke = []Revocation{{Fingerprint: v2.fingerprint}}

	_, _, err := Build(req, a.public)
	require.ErrorIs(t, err, ErrScheduledRevoke)
}

func TestBuild_Refusals(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2")

	revoked := compromise()
	revoked.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
	revoked.Add = []KeyFile{{Armored: v2.armored}}
	prevManifest, prevSig := issue(t, a, revoked)

	for name, tc := range map[string]struct {
		req  func() Request
		want error
	}{
		"a revoke on a scheduled manifest": {func() Request {
			r := scheduled()
			r.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}

			return r
		}, ErrScheduledRevoke},
		"one key added and revoked": {func() Request {
			r := compromise()
			r.Add = []KeyFile{{Armored: v2.armored}}
			r.Revoke = []Revocation{{Fingerprint: v2.fingerprint}}

			return r
		}, ErrAddedAndRevoked},
		"revoking and adding nothing, without anchors": {func() Request {
			r := compromise()
			r.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}

			return r
		}, ErrNeedsAnchors},
		"carried revokes and nothing added, without anchors": {func() Request {
			r := compromise()
			r.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
			r.Revoke = []Revocation{{Fingerprint: v2.fingerprint}}

			return r
		}, ErrNeedsAnchors},
		"revoking the last release key": {func() Request {
			r := compromise()
			r.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
			r.Anchors = [][]byte{v1.armored}

			return r
		}, trust.ErrRotationRefused},
		"adding an anchor-only key": {func() Request {
			r := scheduled()
			r.Add = []KeyFile{{Armored: v2.armored}}
			r.Anchors = [][]byte{v1.armored}
			r.AnchorOnly = [][]byte{v2.armored}

			return r
		}, trust.ErrRotationRefused},
		"an add that is not one OpenPGP key": {func() Request {
			r := scheduled()
			r.Add = []KeyFile{{Armored: []byte("not a key")}}

			return r
		}, ErrBadKey},
		"a malformed fingerprint": {func() Request {
			r := compromise()
			r.Revoke = []Revocation{{Fingerprint: "ABCD"}}

			return r
		}, ErrBadFingerprint},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, _, err := Build(tc.req(), a.public)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestBuild_AnchorsProveARevokeLeavesASigner(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2")

	req := compromise()
	req.Revoke = []Revocation{{Fingerprint: v1.fingerprint, Since: now.Add(-time.Hour)}}
	req.Anchors = [][]byte{v1.armored, v2.armored}

	manifest, signature := issue(t, a, req)

	rec, err := apply(t, a, manifest, signature, trust.RotationRecord{}, trustSet(t, []releaseKey{v1, v2}))
	require.NoError(t, err)
	assert.Equal(t, []string{v1.fingerprint}, rec.Revoked)
}

func addedFingerprints(m trust.RotationManifest) []string {
	out := make([]string, 0, len(m.Add))
	for _, a := range m.Add {
		out = append(out, a.Fingerprint)
	}

	return out
}

func TestBuild_NeverPublishesPrivateKeyMaterial(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v2 := newReleaseKey(t, "v2")

	for name, file := range map[string][]byte{
		"a private key file":                     v2.private,
		"the public block, then the private one": slices.Concat(v2.armored, v2.private),
		"secret packets under a public header": bytes.Replace(v2.private,
			[]byte("PGP PRIVATE KEY BLOCK"), []byte("PGP PUBLIC KEY BLOCK"), 2),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := scheduled()
			req.Add = []KeyFile{{Armored: file}}

			_, _, err := Build(req, a.public)
			require.ErrorIs(t, err, ErrSecretKey)
		})
	}
}

func TestBuild_RefusesAFileWithTwoKeys(t *testing.T) {
	t.Parallel()

	req := scheduled()
	req.Add = []KeyFile{{Armored: slices.Concat(newReleaseKey(t, "v2").armored, newReleaseKey(t, "v3").armored)}}

	_, _, err := Build(req, newAuthority(t).public)
	require.ErrorIs(t, err, ErrBadKey)
}

func TestBuild_PublishesTheKeyItReadNotTheFile(t *testing.T) {
	t.Parallel()

	v2 := newReleaseKey(t, "v2")

	req := scheduled()
	req.Add = []KeyFile{{Armored: append([]byte("a comment before the block\n"), v2.armored...)}}

	m, _, err := Build(req, newAuthority(t).public)
	require.NoError(t, err)
	require.Len(t, m.Add, 1)
	assert.True(t, strings.HasPrefix(m.Add[0].Armored, "-----BEGIN PGP PUBLIC KEY BLOCK-----"))
	assert.NotContains(t, m.Add[0].Armored, "PRIVATE")
}

func TestBuild_ARevokeDefaultsToTheTimeOfTheRun(t *testing.T) {
	t.Parallel()

	req := compromise()
	v1 := newReleaseKey(t, "v1")
	req.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
	req.Anchors = [][]byte{v1.armored, newReleaseKey(t, "v2").armored}

	m, _, err := Build(req, newAuthority(t).public)
	require.NoError(t, err)
	require.Len(t, m.Revoke, 1)
	assert.Equal(t, now, m.Revoke[0].Since)
}

func TestBuild_RevokingACarriedRevokeAgainKeepsTheFirst(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1 := newReleaseKey(t, "v1")
	first := now.Add(-3 * time.Hour)

	prev := compromise()
	prev.Revoke = []Revocation{{Fingerprint: v1.fingerprint, Since: first}}
	prev.Anchors = [][]byte{v1.armored, newReleaseKey(t, "v2").armored}
	prevManifest, prevSig := issue(t, a, prev)

	req := compromise()
	req.Previous = &Previous{Manifest: prevManifest, Signature: prevSig}
	req.Revoke = []Revocation{{Fingerprint: v1.fingerprint}}
	req.Anchors = prev.Anchors

	m, notes, err := Build(req, a.public)
	require.NoError(t, err)
	require.Len(t, m.Revoke, 1)
	assert.Equal(t, first, m.Revoke[0].Since)
	assert.True(t, notes.Carried[v1.fingerprint])
}

func TestBuild_NotesARevokeThatMatchesNoKnownKey(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2, stranger := newReleaseKey(t, "v1"), newReleaseKey(t, "v2"), newReleaseKey(t, "stranger")

	add := scheduled()
	add.Add = []KeyFile{{Name: "v2.asc", Armored: v2.armored}}
	manifest, signature := issue(t, a, add)
	previous := &Previous{Manifest: manifest, Signature: signature}

	for name, tc := range map[string]struct {
		revoke  string
		anchors [][]byte
		want    []string
	}{
		"embedded key":                {v1.fingerprint, [][]byte{v1.armored}, nil},
		"embedded key, in lower case": {strings.ToLower(v1.fingerprint), [][]byte{v1.armored}, nil},
		"key the previous one added":  {v2.fingerprint, [][]byte{v1.armored}, nil},
		"unknown key":                 {stranger.fingerprint, [][]byte{v1.armored}, []string{stranger.fingerprint}},
		"added key, no anchors":       {v2.fingerprint, nil, nil},
		"unknown key, no anchors":     {stranger.fingerprint, nil, []string{stranger.fingerprint}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := compromise()
			req.Previous = previous
			req.Add = []KeyFile{{Name: "v3.asc", Armored: newReleaseKey(t, "v3").armored}}
			req.Revoke = []Revocation{{Fingerprint: tc.revoke}, {Fingerprint: tc.revoke}}
			req.Anchors = tc.anchors

			_, _, err := Build(req, a.public)
			if tc.want != nil && tc.anchors != nil {
				require.ErrorIs(t, err, ErrUnknownKey)
			} else {
				require.NoError(t, err)
			}

			req.AllowUnknownKey = true
			_, notes, err := Build(req, a.public)
			require.NoError(t, err)
			assert.Equal(t, tc.want, notes.Unmatched)
			assert.Equal(t, tc.anchors != nil, notes.AnchorsKnown)
		})
	}
}

func TestBuild_AnUnknownKeyNamesTheClosestKnownOne(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2 := newReleaseKey(t, "v1"), newReleaseKey(t, "v2")

	flipped := byte('0')
	if v2.fingerprint[7] == flipped {
		flipped = '1'
	}

	mistyped := v2.fingerprint[:7] + string(flipped) + v2.fingerprint[8:]

	for name, order := range map[string][][]byte{
		"last":  {v1.armored, v2.armored},
		"first": {v2.armored, v1.armored},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := compromise()
			req.Revoke = []Revocation{{Fingerprint: mistyped}}
			req.Anchors = order

			_, _, err := Build(req, a.public)
			require.ErrorIs(t, err, ErrUnknownKey)
			assert.ErrorContains(t, err,
				"--revoke "+mistyped+": the closest known key is "+v2.fingerprint+" (1 of 40 characters differ)")
		})
	}
}

func TestBuild_NotesARepeatedRevokeWhoseNewDateIsNotUsed(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1 := newReleaseKey(t, "v1")
	first, earlier := now.Add(-3*time.Hour), now.Add(-9*time.Hour)

	prev := compromise()
	prev.Revoke = []Revocation{{Fingerprint: v1.fingerprint, Since: first}}
	prev.Anchors = [][]byte{v1.armored, newReleaseKey(t, "v2").armored}
	manifest, signature := issue(t, a, prev)
	previous := &Previous{Manifest: manifest, Signature: signature}

	for name, tc := range map[string]struct {
		previous *Previous
		revoke   []time.Time
		want     []KeptDate
	}{
		"carried, earlier date": {previous, []time.Time{earlier}, []KeptDate{{Fingerprint: v1.fingerprint, Kept: first, Asked: earlier}}},
		"carried, later date":   {previous, []time.Time{now}, []KeptDate{{Fingerprint: v1.fingerprint, Kept: first, Asked: now}}},
		"carried, same instant": {previous, []time.Time{first.In(time.FixedZone("", 3600))}, nil},
		"carried, no date":      {previous, []time.Time{{}}, nil},
		"twice in one run":      {nil, []time.Time{first, earlier}, []KeptDate{{Fingerprint: v1.fingerprint, Kept: first, Asked: earlier}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := compromise()
			req.Previous = tc.previous
			req.Anchors = prev.Anchors

			for _, since := range tc.revoke {
				req.Revoke = append(req.Revoke, Revocation{Fingerprint: v1.fingerprint, Since: since})
			}

			m, notes, err := Build(req, a.public)
			require.NoError(t, err)
			assert.Equal(t, tc.want, notes.KeptDates)
			require.Len(t, m.Revoke, 1)
			assert.True(t, first.Equal(m.Revoke[0].Since))
		})
	}
}

func TestBuild_ARepeatedRevokeOfAnUnknownKeyIsStillUnknown(t *testing.T) {
	t.Parallel()

	a := newAuthority(t)
	v1, v2, stranger := newReleaseKey(t, "v1"), newReleaseKey(t, "v2"), newReleaseKey(t, "stranger")

	first := compromise()
	first.Add = []KeyFile{{Name: "v2.asc", Armored: v2.armored}}
	first.Revoke = []Revocation{{Fingerprint: stranger.fingerprint}}
	manifest, signature := issue(t, a, first)

	req := compromise()
	req.Previous = &Previous{Manifest: manifest, Signature: signature}
	req.Anchors = [][]byte{v1.armored}

	_, notes, err := Build(req, a.public)
	require.NoError(t, err, "an earlier revoke is carried without being asked about again")
	assert.Empty(t, notes.Unmatched)

	req.Revoke = []Revocation{{Fingerprint: strings.ToLower(stranger.fingerprint)}}
	_, _, err = Build(req, a.public)
	require.ErrorIs(t, err, ErrUnknownKey)
	require.ErrorContains(t, err, "and the previous manifest already revokes it")

	req.AllowUnknownKey = true
	req.Revoke = append(req.Revoke, Revocation{Fingerprint: stranger.fingerprint})
	_, notes, err = Build(req, a.public)
	require.NoError(t, err)
	assert.Equal(t, []string{stranger.fingerprint}, notes.Unmatched, "named once, however often it is asked for")
}

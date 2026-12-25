package rotate

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-openpgp/verify"
	trust "gitlab.com/phpboyscout/go/signing-trust"
)

// maxEpochStep matches the step an updater accepts above its stored epoch.
const maxEpochStep = 1024

// Refusals Build returns before anything is signed.
var (
	ErrNeedsPrevious         = errors.NewSentinel("sigillum.rotate_needs_previous", "an epoch above 1 needs the previous manifest")
	ErrEpochGap              = errors.NewSentinel("sigillum.rotate_epoch_gap", "epoch skips past the previous manifest's next epoch")
	ErrEpochNotAfterPrevious = errors.NewSentinel("sigillum.rotate_epoch_replayed", "epoch is not above the previous manifest's")
	ErrEpochTooFar           = errors.NewSentinel("sigillum.rotate_epoch_too_far", "epoch is further above the previous manifest's than an updater accepts")
	ErrScheduledRevoke       = errors.NewSentinel("sigillum.rotate_scheduled_revoke", "a manifest that revokes a key afresh must have reason compromise")
	ErrAddedAndRevoked       = errors.NewSentinel("sigillum.rotate_added_and_revoked", "a key is both added and revoked")
	ErrAddsRevokedKey        = errors.NewSentinel("sigillum.rotate_adds_revoked_key", "a revoked key cannot be added again: revocation is permanent")
	ErrUnknownKey            = errors.NewSentinel("sigillum.rotate_unknown_key", "a fingerprint to revoke matches no known key")
	ErrNeedsAnchors          = errors.NewSentinel("sigillum.rotate_needs_anchors", "a manifest that revokes and adds nothing needs the anchors to prove a release key remains")
	ErrBadKey                = errors.NewSentinel("sigillum.rotate_bad_key", "not exactly one armored OpenPGP public key")
	ErrSecretKey             = errors.NewSentinel("sigillum.rotate_secret_key", "holds private key material, which a published manifest must never carry")
	ErrBadFingerprint        = errors.NewSentinel("sigillum.rotate_bad_fingerprint", "not a 40-character hex fingerprint")
)

// Request is everything one run of keys rotate is given.
type Request struct {
	Reason   trust.RotationReason
	Now      time.Time
	NotAfter time.Time

	// Epoch is the operator's epoch, or 0 for the default: 1 for the first
	// manifest, the previous epoch plus one after it.
	Epoch         uint64
	AllowEpochGap bool

	Add    []KeyFile
	Revoke []Revocation

	// AllowUnknownKey accepts a revoke that matches no known key, such as one
	// that only older binaries or a withdrawn manifest trust.
	AllowUnknownKey bool

	Previous *Previous
	// PreviousAuthority verifies Previous instead of the signing authority,
	// for authority succession.
	PreviousAuthority string

	// Anchors and AnchorOnly are the armored keys the binaries embed. With
	// either, the manifest is checked as an updater would check it.
	Anchors    [][]byte
	AnchorOnly [][]byte
}

// KeyFile is an armored public key and the name it was read from.
type KeyFile struct {
	Name    string
	Armored []byte
}

// Revocation is one key to revoke. A zero Since means the time of the run.
type Revocation struct {
	Fingerprint string
	Since       time.Time
}

// Previous is the latest published manifest and its detached signature.
type Previous struct {
	Manifest  []byte
	Signature []byte
}

// Carried is the set of fingerprints a manifest took from the previous one
// rather than from this run.
type Carried map[string]bool

// Notes is what the operator should be told about a manifest Build accepted.
type Notes struct {
	Carried Carried

	// Unmatched are the fingerprints this run revokes that belong to no key
	// Build was shown. A mistyped one leaves the intended key trusted.
	Unmatched []string
	// AnchorsKnown reports whether Unmatched was checked against the release
	// keys the binaries embed. Without them it may name a real key.
	AnchorsKnown bool
	// KeptDates are the repeated revokes whose new date was not used.
	KeptDates []KeptDate
}

// KeptDate is a revoke that was asked for with a date other than the one the
// manifest already holds. An updater keeps the first date it stores, so the
// first one stays.
type KeptDate struct {
	Fingerprint string
	Kept, Asked time.Time
}

// Build returns the manifest to sign with the authority whose minisign public
// key is authority, and its notes, or the refusal that stops it.
func Build(req Request, authority string) (trust.RotationManifest, Notes, error) {
	m := trust.RotationManifest{
		Schema:   trust.RotationSchema,
		IssuedAt: req.Now,
		NotAfter: req.NotAfter,
		Reason:   req.Reason,
	}

	prev, err := readPrevious(req, authority)
	if err != nil {
		return m, Notes{}, err
	}

	if m.Epoch, err = epoch(req, prev); err != nil {
		return m, Notes{}, err
	}

	carried, err := carry(&m, prev)
	if err != nil {
		return m, Notes{}, err
	}

	keptDates, err := applyRun(&m, req, carried)
	if err != nil {
		return m, Notes{}, err
	}

	if m.Reason != trust.RotationReasonCompromise && revokesAKeyAfresh(m, carried) {
		return m, Notes{}, errors.Wrap(ErrScheduledRevoke, "pass --reason compromise")
	}

	agreed, err := checkAgainstAnchors(m, req)
	if err != nil {
		return m, Notes{}, err
	}

	notes, err := checkRevokesAreKnown(req, carried, knownKeys(prev, agreed))
	notes.KeptDates = keptDates

	return m, notes, err
}

// checkRevokesAreKnown refuses this run's revoke of an unknown key, or notes it
// when the operator allows it or gave no anchors to check against.
func checkRevokesAreKnown(req Request, carried Carried, known []string) (Notes, error) {
	unmatched, err := unmatchedRevokes(req.Revoke, known)
	if err != nil {
		return Notes{}, err
	}

	notes := Notes{
		Carried:      carried,
		Unmatched:    unmatched,
		AnchorsKnown: len(req.Anchors) > 0,
	}

	if notes.AnchorsKnown && len(notes.Unmatched) > 0 && !req.AllowUnknownKey {
		return Notes{}, unknownKeyError(notes.Unmatched, known, carried)
	}

	return notes, nil
}

func unknownKeyError(unmatched, known []string, carried Carried) error {
	problems := make([]string, 0, len(unmatched))

	for _, fp := range unmatched {
		closest, differ := closestKey(fp, known)
		problem := fmt.Sprintf("--revoke %s: the closest known key is %s (%d of %d characters differ)",
			fp, closest, differ, len(fp))

		if carried[fp] {
			problem += ", and the previous manifest already revokes it"
		}

		problems = append(problems, problem)
	}

	return errors.Wrapf(ErrUnknownKey,
		"%s; correct it, or pass --allow-unknown-key if you are sure of it", strings.Join(problems, "; "))
}

// closestKey returns the known fingerprint with the fewest characters
// different from fp, and how many differ. All are normalised to one length.
func closestKey(fp string, known []string) (closest string, differ int) {
	differ = len(fp) + 1

	for _, k := range known {
		n := 0

		for i := range min(len(fp), len(k)) {
			if fp[i] != k[i] {
				n++
			}
		}

		if n < differ {
			closest, differ = k, n
		}
	}

	return closest, differ
}

// knownKeys returns the fingerprints in anchors and those prev added. Either
// may be nil.
func knownKeys(prev *trust.RotationManifest, anchors *verify.TrustSet) []string {
	var known []string

	if anchors != nil {
		known = anchors.Fingerprints()
	}

	if prev != nil {
		for _, a := range prev.Add {
			known = append(known, a.Fingerprint)
		}
	}

	for i := range known {
		known[i] = strings.ToUpper(known[i])
	}

	return known
}

// unmatchedRevokes returns the keys asked for that are not in known. One the
// previous manifest already revokes counts too: it may have been mistyped then.
func unmatchedRevokes(asked []Revocation, known []string) ([]string, error) {
	var unmatched []string

	for _, r := range asked {
		fp, err := normalise(r.Fingerprint)
		if err != nil {
			return nil, err
		}

		if !slices.Contains(known, strings.ToUpper(fp)) && !slices.Contains(unmatched, fp) {
			unmatched = append(unmatched, fp)
		}
	}

	return unmatched, nil
}

func readPrevious(req Request, authority string) (*trust.RotationManifest, error) {
	if req.Previous == nil {
		return nil, nil //nolint:nilnil // no previous manifest is the first rotation
	}

	if req.PreviousAuthority != "" {
		authority = req.PreviousAuthority
	}

	a, err := trust.NewRotationAuthority(authority)
	if err != nil {
		return nil, errors.Wrap(err, "loading the authority for the previous manifest")
	}

	prev, err := a.VerifyRotationManifest(req.Previous.Manifest, req.Previous.Signature)
	if err != nil {
		return nil, errors.Wrap(err, "the previous manifest")
	}

	return prev, nil
}

func epoch(req Request, prev *trust.RotationManifest) (uint64, error) {
	if prev == nil {
		if req.Epoch > 1 {
			return 0, errors.Wrapf(ErrNeedsPrevious, "epoch %d: pass --previous with the latest published manifest", req.Epoch)
		}

		return 1, nil
	}

	next := prev.Epoch + 1

	switch {
	case req.Epoch == 0 || req.Epoch == next:
		return next, nil
	case req.Epoch <= prev.Epoch:
		return 0, errors.Wrapf(ErrEpochNotAfterPrevious, "epoch %d, previous is %d", req.Epoch, prev.Epoch)
	case req.Epoch-prev.Epoch > maxEpochStep:
		return 0, errors.Wrapf(ErrEpochTooFar, "epoch %d is more than %d above the previous %d", req.Epoch, maxEpochStep, prev.Epoch)
	case !req.AllowEpochGap:
		return 0, errors.Wrapf(ErrEpochGap,
			"epoch %d, previous is %d: a stale --previous drops later revokes; pass --allow-epoch-gap if the gap is deliberate",
			req.Epoch, prev.Epoch)
	default:
		return req.Epoch, nil
	}
}

func applyRun(m *trust.RotationManifest, req Request, carried Carried) ([]KeptDate, error) {
	added := map[string]struct{}{}

	for _, f := range req.Add {
		fp, public, err := publicKey(f.Armored)
		if err != nil {
			return nil, errors.Wrapf(err, "--add %s", f.Name)
		}

		if slices.ContainsFunc(m.Revoke, func(r trust.RotationRevoke) bool { return r.Fingerprint == fp }) {
			return nil, errors.Wrapf(ErrAddsRevokedKey, "--add %s is %s, which the previous manifest revoked; add a new key instead", f.Name, fp)
		}

		added[fp] = struct{}{}
		delete(carried, fp)

		if !slices.ContainsFunc(m.Add, func(a trust.RotationAdd) bool { return a.Fingerprint == fp }) {
			m.Add = append(m.Add, trust.RotationAdd{Fingerprint: fp, Armored: public})
		}
	}

	return applyRevokes(m, req, carried, added)
}

func applyRevokes(m *trust.RotationManifest, req Request, carried Carried, added map[string]struct{}) ([]KeptDate, error) {
	var kept []KeptDate

	for _, r := range req.Revoke {
		fp, err := normalise(r.Fingerprint)
		if err != nil {
			return nil, err
		}

		if _, ok := added[fp]; ok {
			return nil, errors.Wrapf(ErrAddedAndRevoked, "%s", fp)
		}

		m.Add = slices.DeleteFunc(m.Add, func(a trust.RotationAdd) bool { return a.Fingerprint == fp })

		if i := slices.IndexFunc(m.Revoke, func(v trust.RotationRevoke) bool { return v.Fingerprint == fp }); i >= 0 {
			if first := m.Revoke[i].Since; !r.Since.IsZero() && !r.Since.Equal(first) {
				kept = append(kept, KeptDate{Fingerprint: fp, Kept: first, Asked: r.Since})
			}

			continue
		}

		delete(carried, fp)

		since := r.Since
		if since.IsZero() {
			since = req.Now
		}

		m.Revoke = append(m.Revoke, trust.RotationRevoke{Fingerprint: fp, Since: since})
	}

	return kept, nil
}

// revokesAKeyAfresh reports a revoke the previous manifest did not carry. Only
// that one needs reason compromise: a carried revoke stays in every later
// manifest whatever its reason (go-tool-base spec 0101 D13).
func revokesAKeyAfresh(m trust.RotationManifest, carried Carried) bool {
	return slices.ContainsFunc(m.Revoke, func(r trust.RotationRevoke) bool { return !carried[r.Fingerprint] })
}

// checkAgainstAnchors returns the trust set the anchors make, or nil when there
// are none.
func checkAgainstAnchors(m trust.RotationManifest, req Request) (*verify.TrustSet, error) {
	if len(req.Anchors) == 0 && len(req.AnchorOnly) == 0 {
		if len(m.Add) == 0 && len(m.Revoke) > 0 {
			return nil, errors.Wrap(ErrNeedsAnchors, "pass --anchor with the release keys the binaries embed")
		}

		return nil, nil //nolint:nilnil // no anchors is no trust set, not a fault
	}

	anchorOnly := make([]string, 0, len(req.AnchorOnly))

	for _, armored := range req.AnchorOnly {
		fp, _, err := publicKey(armored)
		if err != nil {
			return nil, errors.Wrap(err, "--anchor-only")
		}

		anchorOnly = append(anchorOnly, fp)
	}

	r, err := verify.BuildKeyResolver(verify.KeyResolverConfig{KeySource: "embedded", AnchorOnlyFingerprints: anchorOnly},
		slices.Concat(req.Anchors, req.AnchorOnly)...)
	if err != nil {
		return nil, errors.Wrap(err, "loading the anchors")
	}

	agreed, err := r.Resolve(context.Background())
	if err != nil {
		return nil, errors.Wrap(err, "loading the anchors")
	}

	return agreed, trust.CheckRotation(m, agreed) //nolint:wrapcheck // the updater's own refusal, unchanged
}

// carry copies the previous manifest's adds and revokes into m. A carried add
// passes the same public-only check as --add, since another issuer wrote it.
func carry(m *trust.RotationManifest, prev *trust.RotationManifest) (Carried, error) {
	carried := Carried{}
	if prev == nil {
		return carried, nil
	}

	m.Add, m.Revoke = slices.Clone(prev.Add), slices.Clone(prev.Revoke)

	for i, a := range m.Add {
		_, public, err := publicKey([]byte(a.Armored))
		if err != nil {
			return nil, errors.Wrapf(err, "carried add %s from --previous", a.Fingerprint)
		}

		m.Add[i].Armored = public
		carried[a.Fingerprint] = true
	}

	for _, r := range m.Revoke {
		carried[r.Fingerprint] = true
	}

	return carried, nil
}

// publicKey returns the fingerprint of the one public key in armored, and that
// key re-serialised, so nothing else in the file can reach a published manifest.
func publicKey(armored []byte) (fingerprint, public string, err error) {
	e, err := onePublicEntity(armored)
	if err != nil {
		return "", "", err
	}

	var buf bytes.Buffer

	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err == nil {
		err = e.Serialize(w)
	}

	if err == nil {
		err = w.Close()
	}

	if err != nil {
		return "", "", errors.Wrap(err, "re-armoring the public key")
	}

	return strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)), buf.String(), nil
}

func onePublicEntity(armored []byte) (*openpgp.Entity, error) {
	if bytes.Contains(armored, []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----")) {
		return nil, ErrSecretKey
	}

	if bytes.Count(armored, []byte("-----BEGIN PGP ")) != 1 {
		return nil, errors.Wrap(ErrBadKey, "the file must hold one armored block")
	}

	block, err := armor.Decode(bytes.NewReader(armored))
	if err != nil || block.Type != openpgp.PublicKeyType {
		return nil, ErrBadKey
	}

	ring, err := openpgp.ReadKeyRing(block.Body)
	if err != nil || len(ring) != 1 {
		return nil, ErrBadKey
	}

	e := ring[0]
	if e.PrivateKey != nil || slices.ContainsFunc(e.Subkeys, func(k openpgp.Subkey) bool { return k.PrivateKey != nil }) {
		return nil, ErrSecretKey
	}

	return e, nil
}

func normalise(fp string) (string, error) {
	n := strings.ToUpper(strings.ReplaceAll(fp, " ", ""))

	if _, err := hex.DecodeString(n); err != nil || len(n) != 40 {
		return "", errors.Wrapf(ErrBadFingerprint, "%q", fp)
	}

	return n, nil
}

package countersign_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

var (
	keyID     = strings.Repeat("a1", 32)
	otherID   = strings.Repeat("b2", 32)
	role      = strings.Repeat("c3", 32)
	settings  = strings.Repeat("d4", 32)
	commitID  = strings.Repeat("0f", 20)
	oldCommit = strings.Repeat("1e", 20)
	created   = time.Date(2027, 1, 2, 10, 42, 0, 0, time.UTC)
)

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func finding() countersign.Finding {
	return countersign.Finding{
		ID: "H-1", Reviewer: "first", Severity: countersign.High, Category: "security", Security: true, Commit: commitID,
		Path: "internal/update/fetch.go", Line: 41, Quote: "return resolve(host)", Text: "the redirect is followed to any host", Verified: true,
		Arbiter: countersign.Verdict{Result: countersign.Refuted, Text: "the host list is checked in resolve.go:30"},
		Agreed:  1, Asked: 2, Hold: countersign.Held,
	}
}

func heldRelease() countersign.Digest {
	return countersign.Digest{
		Change: countersign.Release, Product: "mytool", Version: "1.4.0", Commit: commitID, Role: role, Published: 7, Created: created,
		Checks: []countersign.Check{{Name: "ci-files", Result: countersign.Passed, Summary: "CI or build files unchanged"}},
		Build:  &countersign.Build{State: countersign.NotBuilt, Archives: 6},
		Review: &countersign.Review{
			State: countersign.Reviewed, Settings: settings, Warnings: []string{},
			Reviewers: []countersign.Reviewer{{Name: "first", Family: "gpt", Answered: true}},
		},
		Findings: []countersign.Finding{finding()}, NotChecked: []string{},
	}
}

func renewal() countersign.Digest {
	return countersign.Digest{
		Change: countersign.Renewal, Product: "mytool", Role: role, Published: 7, Created: created,
		Checks: []countersign.Check{}, Findings: []countersign.Finding{}, NotChecked: []string{},
	}
}

func override() countersign.Override {
	return countersign.Override{
		Product: "mytool", Version: "1.4.0", Commit: commitID, Kind: countersign.NotShown, Finding: finding().Fingerprint(),
		Reason: "the host list is checked one call earlier",
	}
}

func disclosure() countersign.Disclosure {
	return countersign.Disclosure{Product: "mytool", Version: "1.4.0", Commit: commitID, Finding: finding().Fingerprint()}
}

func brake() countersign.Brake {
	return countersign.Brake{Product: "mytool", Version: "1.4.0", Role: role}
}

func proposal() countersign.Proposal {
	return countersign.Proposal{Setting: "recipe", Product: "mytool", Replaces: settings, Value: "go: 1.27.5\n"}
}

func outcome() countersign.Outcome {
	return countersign.Outcome{
		Product: "mytool", Version: "1.4.0", Role: role, Result: countersign.Refused, Reason: "linux/arm64 differs from the rebuild", Created: created,
	}
}

func roundTrip[T countersign.Document](t *testing.T, document T) {
	t.Helper()

	key := newKey(t)
	sealed, err := countersign.Seal(document, keyID, key)
	require.NoError(t, err)

	got, by, err := countersign.Open[T](sealed, map[string]crypto.PublicKey{otherID: newKey(t).Public(), keyID: key.Public()})
	require.NoError(t, err)
	assert.Equal(t, document, got)
	assert.Equal(t, keyID, by)
}

func TestEveryKindIsReadBack(t *testing.T) {
	t.Parallel()

	roundTrip(t, heldRelease())
	roundTrip(t, renewal())
	roundTrip(t, override())
	roundTrip(t, disclosure())
	roundTrip(t, brake())
	roundTrip(t, proposal())
	roundTrip(t, outcome())
}

// opens reports the error for each kind a sealed document is opened as.
func opens(sealed []byte, keys map[string]crypto.PublicKey) map[string]error {
	errs := map[string]error{}
	_, _, errs["digest"] = countersign.Open[countersign.Digest](sealed, keys)
	_, _, errs["override"] = countersign.Open[countersign.Override](sealed, keys)
	_, _, errs["disclosure"] = countersign.Open[countersign.Disclosure](sealed, keys)
	_, _, errs["brake"] = countersign.Open[countersign.Brake](sealed, keys)
	_, _, errs["proposal"] = countersign.Open[countersign.Proposal](sealed, keys)
	_, _, errs["outcome"] = countersign.Open[countersign.Outcome](sealed, keys)

	return errs
}

func TestOneKindCantPassAsAnother(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	keys := map[string]crypto.PublicKey{keyID: key.Public()}

	sealed := map[string][]byte{}
	seal := func(name string, out []byte, err error) {
		require.NoError(t, err)

		sealed[name] = out
	}

	out, err := countersign.Seal(heldRelease(), keyID, key)
	seal("digest", out, err)
	out, err = countersign.Seal(override(), keyID, key)
	seal("override", out, err)
	out, err = countersign.Seal(disclosure(), keyID, key)
	seal("disclosure", out, err)
	out, err = countersign.Seal(brake(), keyID, key)
	seal("brake", out, err)
	out, err = countersign.Seal(proposal(), keyID, key)
	seal("proposal", out, err)
	out, err = countersign.Seal(outcome(), keyID, key)
	seal("outcome", out, err)

	for name, content := range sealed {
		for as, err := range opens(content, keys) {
			if as == name {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, countersign.ErrWrongKind, "%s as %s", name, as)
			}
		}
	}

	// Saying that it is another kind breaks the signature.
	relabelled := []byte(strings.Replace(string(sealed["disclosure"]), "disclosure", "brake", 1))
	require.ErrorIs(t, opens(relabelled, keys)["brake"], countersign.ErrSignature)
}

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

type signature struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

func unpack(t *testing.T, sealed []byte) envelope {
	t.Helper()

	var out envelope
	require.NoError(t, json.Unmarshal(sealed, &out))

	return out
}

func pack(t testing.TB, e envelope) []byte {
	t.Helper()

	out, err := json.Marshal(e)
	require.NoError(t, err)

	return out
}

// signed seals any payload, whatever it says.
func signed(t testing.TB, key crypto.Signer, kind, payload string) []byte {
	t.Helper()

	bridge, err := signer.New(key)
	require.NoError(t, err)

	sig, err := bridge.SignMessage(strings.NewReader(pae(kind, payload)))
	require.NoError(t, err)

	return pack(t, envelope{kind, []byte(payload), []signature{{keyID, sig}}})
}

// pae is written out again here, from the DSSE specification.
func pae(kind, payload string) string {
	return "DSSEv1 " + itoa(len(kind)) + " " + kind + " " + itoa(len(payload)) + " " + payload
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

const brakeKind = "application/vnd.sigillum.brake+json"

func TestTheSignatureIsDSSE(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	sealed, err := countersign.Seal(brake(), keyID, key)
	require.NoError(t, err)

	e := unpack(t, sealed)
	assert.Equal(t, brakeKind, e.PayloadType)
	assert.JSONEq(t, `{"schema":1,"document":{"product":"mytool","version":"1.4.0","role":"`+role+`"}}`, string(e.Payload))

	digest := sha256.Sum256([]byte(pae(e.PayloadType, string(e.Payload))))
	assert.True(t, ecdsa.VerifyASN1(&key.PublicKey, digest[:], e.Signatures[0].Sig))
}

func TestOpenRefusesTheEnvelope(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	sealed, err := countersign.Seal(brake(), keyID, key)
	require.NoError(t, err)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte(pae(brakeKind, string(unpack(t, sealed).Payload))))
	byP384, err := p384.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	change := func(edit func(*envelope)) []byte {
		e := unpack(t, sealed)
		edit(&e)

		return pack(t, e)
	}
	right := map[string]crypto.PublicKey{keyID: key.Public()}

	for name, c := range map[string]struct {
		sealed []byte
		keys   map[string]crypto.PublicKey
		want   error
	}{
		"no keys":             {sealed, nil, countersign.ErrSignature},
		"another key's ID":    {sealed, map[string]crypto.PublicKey{otherID: key.Public()}, countersign.ErrSignature},
		"another key":         {sealed, map[string]crypto.PublicKey{keyID: newKey(t).Public()}, countersign.ErrSignature},
		"a nil key":           {sealed, map[string]crypto.PublicKey{keyID: (*ecdsa.PublicKey)(nil)}, countersign.ErrSignature},
		"a key on P-384":      {change(func(e *envelope) { e.Signatures[0].Sig = byP384 }), map[string]crypto.PublicKey{keyID: p384.Public()}, countersign.ErrSignature},
		"no signature":        {change(func(e *envelope) { e.Signatures = nil }), right, countersign.ErrSignature},
		"two signatures":      {change(func(e *envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) }), right, countersign.ErrSignature},
		"a changed signature": {change(func(e *envelope) { e.Signatures[0].Sig[9] ^= 1 }), right, countersign.ErrSignature},
		"a changed payload":   {change(func(e *envelope) { e.Payload = []byte(strings.Replace(string(e.Payload), "1.4.0", "1.5.0", 1)) }), right, countersign.ErrSignature},
		"no payload":          {change(func(e *envelope) { e.Payload = nil }), right, countersign.ErrSignature},
		"an unknown field":    {[]byte(strings.Replace(string(sealed), `{`, `{"extra":1,`, 1)), right, countersign.ErrInvalid},
		"a repeated field":    {[]byte(strings.Replace(string(sealed), `{`, `{"payloadType":"x",`, 1)), right, countersign.ErrInvalid},
		"something after it":  {append([]byte(string(sealed)), '{', '}'), right, countersign.ErrInvalid},
		"nothing":             {nil, right, countersign.ErrInvalid},
		"not JSON":            {[]byte("-----BEGIN"), right, countersign.ErrInvalid},
		"too much":            {append([]byte(string(sealed)), make([]byte, 200<<10)...), right, countersign.ErrTooLarge},
	} {
		got, by, err := countersign.Open[countersign.Brake](c.sealed, c.keys)
		require.ErrorIs(t, err, c.want, name)
		assert.Zero(t, got, name)
		assert.Empty(t, by, name)
	}
}

func TestOpenRefusesAPayloadItDoesntKnow(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	right := `"product":"mytool","version":"1.4.0","role":"` + role + `"}}`

	for name, c := range map[string]struct {
		payload, says string
	}{
		"another schema":            {`{"schema":2,"new":true,"document":{` + right, "schema 2"},
		"no schema":                 {`{"document":{` + right, "schema 0"},
		"an unknown field":          {`{"schema":1,"document":{"force":true,` + right, "force"},
		"an unknown outer field":    {`{"schema":1,"force":true,"document":{` + right, "force"},
		"a repeated field":          {`{"schema":1,"document":{"product":"other",` + right, "duplicate"},
		"a name in another case":    {`{"schema":1,"document":{"Product":"other",` + right, "Product"},
		"text that isn't UTF-8":     {`{"schema":1,"document":{"product":"my` + "\xff" + `tool","role":"` + role + `"}}`, "UTF-8"},
		"a missing field":           {`{"schema":1,"document":{"product":"mytool"}}`, "role"},
		"no document":               {`{"schema":1}`, "product"},
		"something after it":        {`{"schema":1,"document":{` + right + `{}`, "after"},
		"not an object":             {`[]`, "cannot be read"},
		"null":                      {`null`, "schema 0"},
		"a document over the limit": {`{"schema":1,` + strings.Repeat(" ", 64<<10) + `"document":{` + right, "limit"},
	} {
		sealed := signed(t, key, brakeKind, c.payload)

		_, by, err := countersign.Open[countersign.Brake](sealed, map[string]crypto.PublicKey{keyID: key.Public()})
		require.ErrorContains(t, err, c.says, name)

		if name == "a document over the limit" {
			require.ErrorIs(t, err, countersign.ErrTooLarge)
			continue
		}

		require.ErrorIs(t, err, countersign.ErrInvalid, name)
		assert.Equal(t, keyID, by, "the signature was right, so its key is known")
	}

	sealed := signed(t, key, brakeKind, `{"schema":1,"document":{`+right)
	_, _, err := countersign.Open[countersign.Brake](sealed, map[string]crypto.PublicKey{keyID: key.Public()})
	require.NoError(t, err)
}

func TestSealRefuses(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	_, err = countersign.Seal(brake(), "my-key", key)
	require.ErrorIs(t, err, countersign.ErrInvalid)

	_, err = countersign.Seal(brake(), keyID, p384)
	require.ErrorIs(t, err, signer.ErrUnsupportedKeyType)

	_, err = countersign.Seal(countersign.Brake{}, keyID, key)
	require.ErrorIs(t, err, countersign.ErrInvalid)

	long := override()
	long.Reason = strings.Repeat("x", 64<<10)
	_, err = countersign.Seal(long, keyID, key)
	require.ErrorIs(t, err, countersign.ErrTooLarge)

	garbled := override()
	garbled.Reason = "\xff"
	_, err = countersign.Seal(garbled, keyID, key)
	require.ErrorIs(t, err, countersign.ErrInvalid)
}

// limited checks that a document of exactly limit bytes is read back, and that one
// byte more is refused on both sides. Grow returns the document with n bytes added.
func limited[T countersign.Document](limit int, grow func(n int) T) func(*testing.T) {
	return func(t *testing.T) {
		t.Parallel()

		key := newKey(t)
		sealed, err := countersign.Seal(grow(1), keyID, key)
		require.NoError(t, err)

		e := unpack(t, sealed)
		most := limit - len(e.Payload) + 1

		roundTrip(t, grow(most))

		_, err = countersign.Seal(grow(most+1), keyID, key)
		require.ErrorIs(t, err, countersign.ErrTooLarge)

		document, err := json.Marshal(grow(most + 1))
		require.NoError(t, err)

		payload := `{"schema":1,"document":` + string(document) + `}`
		require.Len(t, payload, limit+1)

		_, _, err = countersign.Open[T](signed(t, key, e.PayloadType, payload), map[string]crypto.PublicKey{keyID: key.Public()})
		require.ErrorIs(t, err, countersign.ErrTooLarge)
	}
}

func TestEveryKindHasItsLimit(t *testing.T) {
	t.Parallel()

	const small, large = 64 << 10, 4 << 20

	filler := func(n int) string { return strings.Repeat("x", n) }

	t.Run("digest", limited(large, func(n int) countersign.Digest {
		d := heldRelease()
		d.Findings[0].Text = filler(n)

		return d
	}))
	t.Run("proposal", limited(large, func(n int) countersign.Proposal {
		p := proposal()
		p.Value = filler(n)

		return p
	}))
	t.Run("outcome", limited(small, func(n int) countersign.Outcome {
		o := outcome()
		o.Reason = filler(n)

		return o
	}))
	t.Run("override", limited(small, func(n int) countersign.Override {
		o := override()
		o.Reason = filler(n)

		return o
	}))
	t.Run("disclosure", limited(small, func(n int) countersign.Disclosure {
		d := disclosure()
		d.Product = filler(n)

		return d
	}))
	t.Run("brake", limited(small, func(n int) countersign.Brake {
		b := brake()
		b.Product = filler(n)

		return b
	}))
}

// fuzz also takes payloads that Seal wouldn't write but Open accepts.
func fuzz[T countersign.Document](f *testing.F, seed T, extra ...string) {
	f.Helper()

	key := newKey(f)
	keys := map[string]crypto.PublicKey{keyID: key.Public()}
	sealed, err := countersign.Seal(seed, keyID, key)
	require.NoError(f, err)

	var e envelope
	require.NoError(f, json.Unmarshal(sealed, &e))

	f.Add(string(e.Payload))
	f.Add(`{"schema":1}`)

	for _, payload := range extra {
		_, _, err := countersign.Open[T](signed(f, key, e.PayloadType, payload), keys)
		require.NoError(f, err)
		f.Add(payload)
	}

	f.Fuzz(func(t *testing.T, payload string) {
		got, _, err := countersign.Open[T](signed(t, key, e.PayloadType, payload), keys)
		if err != nil {
			return
		}

		// Whatever is accepted can be written and read again without a change.
		again, err := countersign.Seal(got, keyID, key)
		require.NoError(t, err)
		second, _, err := countersign.Open[T](again, keys)
		require.NoError(t, err)
		last, err := countersign.Seal(second, keyID, key)
		require.NoError(t, err)
		// The bytes, because an empty list and a missing one are written alike.
		assert.Equal(t, string(unpack(t, again).Payload), string(unpack(t, last).Payload))
	})
}

func FuzzDigest(f *testing.F) {
	fuzz(f, heldRelease(), `{"schema":1,"document":{"change":"renewal","product":"mytool","role":"`+role+
		`","published":7,"created":"2027-01-02T10:42:00Z","checks":null,"findings":null,"not_checked":null}}`)
}

func FuzzOverride(f *testing.F) {
	fuzz(f, override(), `{"schema":1,"document":{"product":"mytool","version":"1.4.0","commit":"`+commitID+
		`","kind":"not-shown","finding":"`+role+`","reviewers":[],"reason":"no"}}`)
}

func FuzzDisclosure(f *testing.F) { fuzz(f, disclosure()) }
func FuzzBrake(f *testing.F)      { fuzz(f, brake()) }
func FuzzProposal(f *testing.F)   { fuzz(f, proposal()) }
func FuzzOutcome(f *testing.F)    { fuzz(f, outcome()) }

func FuzzEnvelope(f *testing.F) {
	key := newKey(f)
	sealed, err := countersign.Seal(brake(), keyID, key)
	require.NoError(f, err)

	f.Add(sealed)
	f.Fuzz(func(t *testing.T, content []byte) {
		got, _, err := countersign.Open[countersign.Brake](content, map[string]crypto.PublicKey{keyID: key.Public()})
		if err == nil {
			assert.Equal(t, brake(), got)
		}
	})
}

// A notary, an approver's machine and a pipeline each import this package, and none
// should inherit what the others need.
func TestFootprint(t *testing.T) {
	t.Parallel()

	out, err := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", ".").Output()
	require.NoError(t, err)

	modules := strings.Fields(string(out))
	require.Contains(t, modules, "gitlab.com/phpboyscout/sigillum", "the scan saw nothing")

	for _, module := range modules {
		for _, forbidden := range []string{
			"gitlab.com/phpboyscout/go-tool-base", "gitlab.com/phpboyscout/go/chat", "gitlab.com/phpboyscout/go/signing-aws-kms",
			"github.com/aws", "cloud.google.com", "github.com/Azure", "gocloud.dev", "github.com/spf13",
			"github.com/theupdateframework", "github.com/hashicorp/go-plugin",
		} {
			assert.False(t, module == forbidden || strings.HasPrefix(module, forbidden+"/"), "it imports %s", module)
		}
	}
}

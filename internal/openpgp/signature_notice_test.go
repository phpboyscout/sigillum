package openpgp_test

import (
	"bytes"
	"io"
	"slices"
	"testing"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	openpgp "gitlab.com/phpboyscout/sigillum/internal/openpgp"
)

func TestDecryptSaysWhenASignatureWasNotChecked(t *testing.T) {
	t.Parallel()

	const plaintext = "a report"

	der, deriver := testCertificate(t)

	recipient, _, err := openpgp.ReadRecipient(bytes.NewReader(der))
	if err != nil {
		t.Fatalf("ReadRecipient: %v", err)
	}

	sender, err := pgp.NewEntity("Researcher", "", "researcher@example.invalid", nil)
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}

	signed := encryptSigned(t, der, plaintext, sender)

	altered := bytes.Clone(signed)
	altered[len(altered)-1] ^= 0xFF

	for name, tc := range map[string]struct {
		message []byte
		notices []openpgp.Signature
		fails   bool
	}{
		"signed":              {message: signed, notices: []openpgp.Signature{openpgp.SignaturePresent}},
		"not signed":          {message: encryptTo(t, der, plaintext, false)},
		"signed, but altered": {message: altered, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				got     bytes.Buffer
				notices []openpgp.Signature
			)

			err := openpgp.Decrypt(t.Context(), deriver, recipient, bytes.NewReader(tc.message), &got,
				openpgp.OnUnverifiedSignature(func(s openpgp.Signature) { notices = append(notices, s) }))
			if (err != nil) != tc.fails {
				t.Fatalf("Decrypt: %v", err)
			}

			if !tc.fails && got.String() != plaintext {
				t.Errorf("recovered %q, want %q", got.String(), plaintext)
			}

			if !slices.Equal(notices, tc.notices) {
				t.Errorf("notified of %v, want %v", notices, tc.notices)
			}
		})
	}
}

func encryptSigned(t *testing.T, der []byte, plaintext string, sender *pgp.Entity) []byte {
	t.Helper()

	entities, err := pgp.ReadKeyRing(bytes.NewReader(der))
	if err != nil {
		t.Fatalf("ReadKeyRing: %v", err)
	}

	var buf bytes.Buffer

	w, err := pgp.Encrypt(&buf, entities, sender, nil, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := io.WriteString(w, plaintext); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	return buf.Bytes()
}

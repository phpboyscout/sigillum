package decrypt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go-tool-base/pkg/logger"
	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/encryption/certificate"
	_ "gitlab.com/phpboyscout/go/encryption/local"
	"gitlab.com/phpboyscout/go/errors"

	"gitlab.com/phpboyscout/sigillum/internal/openpgp"
)

const (
	reportText      = "a report\n"
	signedWarning   = "the message is signed, and decrypt does not check signatures: don't take the sender's name as proof of who wrote it"
	withdrawnNotice = "decrypting with a withdrawn certificate: the key still opens messages sent before it was withdrawn, but nothing new should be encrypted to it"
)

type holder struct {
	dir     string
	created time.Time
	certify *rsa.PrivateKey
	der     []byte
}

func newHolder(t *testing.T) holder {
	t.Helper()

	h := holder{dir: t.TempDir(), created: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}

	var err error

	h.certify, err = rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	agreement, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(agreement)
	require.NoError(t, err)
	h.write(t, "encrypt.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

	public, err := agreement.PublicKey.ECDH()
	require.NoError(t, err)

	h.der, err = certificate.Certificate{
		UserID:  "Security <security@example.invalid>",
		Created: h.created,
		Subkey: certificate.ECDHPublicKey{
			Created:  h.created,
			CurveOID: []byte{0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07},
			Point:    public.Bytes(),
			HashID:   8,
			KEKAlgID: 7,
		},
	}.Assemble(h.certify, certificate.WithSignatureTime(h.created))
	require.NoError(t, err)

	return h
}

func (h holder) write(t *testing.T, name string, data []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(h.dir, name), data, 0o600))
}

func (h holder) entity(t *testing.T) *pgp.Entity {
	t.Helper()

	ring, err := pgp.ReadKeyRing(bytes.NewReader(h.der))
	require.NoError(t, err)

	return ring[0]
}

// withdraw returns the certificate after change has altered its subkey's binding.
func (h holder) withdraw(t *testing.T, change func(*pgp.Entity, *packet.PrivateKey) error) []byte {
	t.Helper()

	e := h.entity(t)
	require.NoError(t, change(e, packet.NewSignerPrivateKey(h.created, h.certify)))

	var out bytes.Buffer
	require.NoError(t, e.Serialize(&out))

	return out.Bytes()
}

func (h holder) encrypt(t *testing.T, sender *pgp.Entity) []byte {
	t.Helper()

	var out bytes.Buffer

	w, err := pgp.Encrypt(&out, pgp.EntityList{h.entity(t)}, sender, nil, nil)
	require.NoError(t, err)
	_, err = io.WriteString(w, reportText)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return out.Bytes()
}

func TestRunDecrypt(t *testing.T) {
	t.Parallel()

	h := newHolder(t)

	sender, err := pgp.NewEntity("Researcher", "", "researcher@example.invalid", nil)
	require.NoError(t, err)

	expired := h.withdraw(t, func(e *pgp.Entity, key *packet.PrivateKey) error {
		hour := uint32(3600)
		e.Subkeys[0].Sig.KeyLifetimeSecs = &hour

		return e.Subkeys[0].Sig.SignKey(e.Subkeys[0].PublicKey, key, nil)
	})
	revoked := h.withdraw(t, func(e *pgp.Entity, key *packet.PrivateKey) error {
		e.PrivateKey = key

		return e.RevokeSubkey(&e.Subkeys[0], packet.KeySuperseded, "", nil)
	})

	unsigned, signed := h.encrypt(t, nil), h.encrypt(t, sender)

	for name, tc := range map[string]struct {
		certificate, message []byte
		warnings             []string
	}{
		"in service, not signed": {certificate: h.der, message: unsigned},
		"signed":                 {certificate: h.der, message: signed, warnings: []string{signedWarning}},
		"only subkey expired":    {certificate: expired, message: unsigned, warnings: []string{withdrawnNotice}},
		"only subkey revoked":    {certificate: revoked, message: unsigned, warnings: []string{withdrawnNotice}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			run := holder{dir: t.TempDir()}
			run.write(t, "certificate.pgp", tc.certificate)
			run.write(t, "report.pgp", tc.message)

			log := logger.NewBuffer()
			output := filepath.Join(run.dir, "report.txt")

			require.NoError(t, RunDecrypt(t.Context(), &props.Props{Logger: log, FS: afero.NewOsFs()}, &DecryptOptions{
				Backend:     "local",
				Certificate: filepath.Join(run.dir, "certificate.pgp"),
				Key:         filepath.Join(h.dir, "encrypt.pem"),
				Output:      output,
			}, []string{filepath.Join(run.dir, "report.pgp")}))

			got, err := os.ReadFile(output)
			require.NoError(t, err)
			assert.Equal(t, reportText, string(got))

			var warnings []string

			for _, e := range log.Entries() {
				if e.Level == logger.WarnLevel {
					warnings = append(warnings, e.Message)
				}
			}

			assert.Equal(t, tc.warnings, warnings)
		})
	}
}

var errDiskFull = errors.New("no space left on device")

type noRenameFS struct{ afero.Fs }

func (noRenameFS) Rename(string, string) error { return errDiskFull }

func TestRunDecryptReportsAnOutputItCouldNotSave(t *testing.T) {
	t.Parallel()

	h := newHolder(t)
	h.write(t, "certificate.pgp", h.der)
	h.write(t, "report.pgp", h.encrypt(t, nil))

	err := RunDecrypt(t.Context(), &props.Props{Logger: logger.NewBuffer(), FS: noRenameFS{afero.NewOsFs()}}, &DecryptOptions{
		Backend:     "local",
		Certificate: filepath.Join(h.dir, "certificate.pgp"),
		Key:         filepath.Join(h.dir, "encrypt.pem"),
		Output:      filepath.Join(h.dir, "report.txt"),
	}, []string{filepath.Join(h.dir, "report.pgp")})
	require.ErrorIs(t, err, errDiskFull)
}

func TestWarnUnverifiedSaysWhenItCannotTell(t *testing.T) {
	t.Parallel()

	log := logger.NewBuffer()
	warnUnverified(log, openpgp.SignaturePossible)

	entries := log.Entries()
	require.Len(t, entries, 1)
	assert.Equal(t, "the message may be signed, because what follows the report could not all be read, "+
		"and decrypt does not check signatures: don't take the sender's name as proof of who wrote it", entries[0].Message)
}

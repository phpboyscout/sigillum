package certificate

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"gitlab.com/phpboyscout/go/encryption/certificate"
)

func TestCheckUsable(t *testing.T) {
	t.Parallel()

	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signed := created.Add(time.Hour)

	certify, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	agreement, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	der, err := certificate.Certificate{
		UserID:  "Security <security@example.invalid>",
		Created: created,
		Subkey: certificate.ECDHPublicKey{
			Created:  created,
			CurveOID: []byte{0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07},
			Point:    agreement.PublicKey().Bytes(),
			HashID:   8,
			KEKAlgID: 7,
		},
	}.Assemble(certify, certificate.WithSignatureTime(signed))
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	damaged := bytes.Clone(der)
	damaged[len(damaged)-1] ^= 0xFF

	for name, tc := range map[string]struct {
		der  []byte
		now  time.Time
		want error
	}{
		"usable":                    {der: der, now: signed},
		"signed in the future":      {der: der, now: signed.Add(-time.Minute), want: ErrUnusableCertificate},
		"a signature is wrong":      {der: damaged, now: signed, want: ErrUnusableCertificate},
		"cut short":                 {der: der[:len(der)/2], now: signed, want: ErrUnusableCertificate},
		"not a certificate, at all": {der: []byte("no"), now: signed, want: ErrUnusableCertificate},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if err := checkUsable(tc.der, tc.now); !errors.Is(err, tc.want) {
				t.Errorf("checkUsable = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAssembleRefusesAnUnusableCertificate(t *testing.T) {
	t.Parallel()

	certify, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	agreement, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	for name, tc := range map[string]struct {
		slow time.Duration
		want error
	}{
		"checked with the right time": {},
		"checked before it is valid":  {slow: time.Hour, want: ErrUnusableCertificate},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := assemble(&CertificateOptions{UserId: "Security <security@example.invalid>"}, created,
				certificate.ECDHPublicKey{
					Created:  created,
					CurveOID: []byte{0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07},
					Point:    agreement.PublicKey().Bytes(),
					HashID:   8,
					KEKAlgID: 7,
				}, certify, func() time.Time { return time.Now().Add(-tc.slow) }, nopLogger{})
			if !errors.Is(err, tc.want) {
				t.Errorf("assemble = %v, want %v", err, tc.want)
			}
		})
	}
}

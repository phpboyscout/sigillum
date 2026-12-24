package openpgp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"runtime"
	"testing"
	"time"

	gopenpgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/sigillum/internal/openpgp"
)

const mib = 1 << 20

// composed encrypts the packets inner writes to the certificate, and returns
// the session-key packet and the encrypted data apart.
func composed(t *testing.T, der []byte, inner func(io.Writer)) (pkesk, body []byte) {
	t.Helper()

	ring, err := gopenpgp.ReadKeyRing(bytes.NewReader(der))
	require.NoError(t, err)

	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)

	var head, data bytes.Buffer

	require.NoError(t, packet.SerializeEncryptedKey(&head, ring[0].Subkeys[0].PublicKey, packet.CipherAES256, key, nil))

	w, err := packet.SerializeSymmetricallyEncrypted(&data, packet.CipherAES256, false, packet.CipherSuite{}, key, nil)
	require.NoError(t, err)
	inner(w)
	require.NoError(t, w.Close())

	return head.Bytes(), data.Bytes()
}

type unclosed struct{ io.Writer }

func (unclosed) Close() error { return nil }

func compressed(t *testing.T, w io.Writer, inner func(io.Writer)) {
	t.Helper()

	c, err := packet.SerializeCompressed(unclosed{w}, packet.CompressionZIP, &packet.CompressionConfig{Level: 9})
	require.NoError(t, err)
	inner(c)
	require.NoError(t, c.Close())
}

func literal(t *testing.T, w io.Writer, contents string) {
	t.Helper()

	l, err := packet.SerializeLiteral(unclosed{w}, true, "", 0)
	require.NoError(t, err)
	_, err = io.WriteString(l, contents)
	require.NoError(t, err)
	require.NoError(t, l.Close())
}

func zeros(t *testing.T, w io.Writer, n int) {
	t.Helper()

	_, err := io.CopyN(w, zeroReader{}, int64(n))
	require.NoError(t, err)
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)

	return len(p), nil
}

func open(t *testing.T, ctx context.Context, der []byte, deriver openpgp.SecretDeriver, message []byte, out io.Writer) error {
	t.Helper()

	recipient, _, err := openpgp.ReadRecipient(bytes.NewReader(der))
	require.NoError(t, err)

	return openpgp.Decrypt(ctx, deriver, recipient, bytes.NewReader(message), out)
}

func allocated(run func()) uint64 {
	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)

	return after.TotalAlloc - before.TotalAlloc
}

// A packet other than the report is refused at a size no sender reaches, rather
// than held whole.
func TestDecryptRefusesALargePacketBeforeTheReport(t *testing.T) {
	der, deriver := testCertificate(t)

	const size = 32 * mib

	head, body := composed(t, der, func(w io.Writer) {
		compressed(t, w, func(w io.Writer) {
			_, err := w.Write([]byte{0xC0 | 13, 0xFF, size >> 24, size >> 16 & 0xFF, 0, 0})
			require.NoError(t, err)
			zeros(t, w, size)
			literal(t, w, "report")
		})
	})

	var err error

	used := allocated(func() { err = open(t, t.Context(), der, deriver, append(head, body...), io.Discard) })
	require.ErrorIs(t, err, openpgp.ErrTooLarge)
	assert.Less(t, used, uint64(16*mib))
}

func TestDecryptRefusesAFloodOfUnknownPackets(t *testing.T) {
	der, deriver := testCertificate(t)

	head, body := composed(t, der, func(w io.Writer) {
		compressed(t, w, func(w io.Writer) {
			_, err := w.Write(bytes.Repeat([]byte{0xC0 | 60, 0}, mib))
			require.NoError(t, err)
			literal(t, w, "report")
		})
	})

	require.ErrorIs(t, open(t, t.Context(), der, deriver, append(head, body...), io.Discard), openpgp.ErrTooLarge)
}

// An outer packet that is not the encrypted data is stepped over unopened.
func TestDecryptStepsOverACompressedPacketUnopened(t *testing.T) {
	der, deriver := testCertificate(t)
	head, body := composed(t, der, func(w io.Writer) { literal(t, w, "report") })

	var bomb bytes.Buffer

	compressed(t, &bomb, func(w io.Writer) { zeros(t, w, 256*mib) })

	unprotected := []byte{0xC0 | 9, 1, 0}
	message := bytes.Join([][]byte{head, unprotected, bomb.Bytes(), body}, nil)

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	var out bytes.Buffer

	require.NoError(t, open(t, ctx, der, deriver, message, &out))
	require.NoError(t, ctx.Err())
	assert.Equal(t, "report", out.String())
}

func TestDecryptStopsWhenCancelled(t *testing.T) {
	der, deriver := testCertificate(t)
	head, body := composed(t, der, func(w io.Writer) {
		compressed(t, w, func(w io.Writer) { literal(t, w, "report") })
	})

	ctx, cancel := context.WithCancel(t.Context())

	cancelled := cancelOnDerive{SecretDeriver: deriver, cancel: cancel}
	require.ErrorIs(t, open(t, ctx, der, cancelled, append(head, body...), io.Discard), context.Canceled)
}

type cancelOnDerive struct {
	openpgp.SecretDeriver

	cancel context.CancelFunc
}

func (c cancelOnDerive) DeriveSharedSecret(ctx context.Context, point []byte) ([]byte, error) {
	defer c.cancel()

	return c.SecretDeriver.DeriveSharedSecret(ctx, point)
}

func TestDecryptRefusesCompressedDataThatHoldsNothing(t *testing.T) {
	der, deriver := testCertificate(t)

	const size = 160 * mib

	head, body := composed(t, der, func(w io.Writer) {
		compressed(t, w, func(w io.Writer) {
			_, err := w.Write([]byte{0xC0 | 8, 0xFF, size >> 24, size >> 16 & 0xFF, 0, 1, 1})
			require.NoError(t, err)

			blocks := bytes.Repeat([]byte{0, 0, 0, 0xFF, 0xFF}, mib/5)
			for range size / len(blocks) {
				_, err = w.Write(blocks)
				require.NoError(t, err)
			}
		})
	})

	require.ErrorIs(t, open(t, t.Context(), der, deriver, append(head, body...), io.Discard), openpgp.ErrTooLarge)
}

// The report fails its integrity check, so every candidate is tried.
func TestDecryptTriesEachSessionKeyOnce(t *testing.T) {
	der, deriver := testCertificate(t)
	head, body := composed(t, der, func(w io.Writer) {
		compressed(t, w, func(w io.Writer) { literal(t, w, string(make([]byte, mib))) })
	})
	body[len(body)-1] ^= 1

	var err error

	once := allocated(func() { err = open(t, t.Context(), der, deriver, append(bytes.Clone(head), body...), io.Discard) })
	require.ErrorIs(t, err, openpgp.ErrIntegrity)

	repeated := append(bytes.Repeat(head, 20), body...)
	again := allocated(func() { err = open(t, t.Context(), der, deriver, repeated, io.Discard) })
	require.ErrorIs(t, err, openpgp.ErrIntegrity)
	assert.Less(t, again, 3*once)
}

func TestDecryptWritesOnceWhenTheOutputFails(t *testing.T) {
	der, deriver := testCertificate(t)
	message := encryptTo(t, der, "hello report", false)
	decoy, _ := composed(t, der, func(io.Writer) {})

	var out fullOnce

	err := open(t, t.Context(), der, deriver, bytes.Join([][]byte{leadingPacket(t, message), decoy, message}, nil), &out)
	require.ErrorIs(t, err, errFull)
	assert.Equal(t, "hello", out.String())
}

var errFull = errors.New("no space left on device")

type fullOnce struct {
	bytes.Buffer

	failed bool
}

func (f *fullOnce) Write(p []byte) (int, error) {
	if f.failed {
		return f.Buffer.Write(p)
	}

	f.failed = true
	n, _ := f.Buffer.Write(p[:5])

	return n, errFull
}

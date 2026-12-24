package openpgp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestMeterAllowsExactlyItsLimits(t *testing.T) {
	const octets = 4

	for name, limit := range map[string]func(m *meter, left int64){
		"level":    func(m *meter, left int64) { m.remaining = left },
		"overhead": func(m *meter, left int64) { m.spent.overhead = left },
	} {
		t.Run(name, func(t *testing.T) {
			read := func(left int64) error {
				m := newAllowance(t.Context()).meter(bytes.NewReader(make([]byte, octets)))
				limit(m, left)

				_, err := io.ReadAll(m)

				return err
			}

			if err := read(octets); err != nil {
				t.Errorf("a read that reaches the limit was refused: %v", err)
			}

			if err := read(octets - 1); !errors.Is(err, ErrTooLarge) {
				t.Errorf("error = %v, want ErrTooLarge one octet past the limit", err)
			}
		})
	}
}

// go-crypto ignores the read error while draining a packet it can't open, and
// reports only the packet.
func TestCopyLiteralNamesTheLimitGoCryptoDrops(t *testing.T) {
	const octets = 2 * maxOverhead

	header := binary.BigEndian.AppendUint32([]byte{0xC8, 0xFF}, octets)
	unknownCompression := append(append(header, 0x63), make([]byte, octets-1)...)

	err := copyLiteral(newAllowance(t.Context()), bytes.NewReader(unknownCompression), io.Discard)
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("error = %v, want ErrTooLarge", err)
	}
}

func TestCopyLiteralReadsPastASkippedEncryptedPacket(t *testing.T) {
	const plaintext = "the report after a nested encrypted packet"

	var body bytes.Buffer

	w, err := packet.SerializeSymmetricallyEncrypted(
		&body, packet.CipherAES256, false, packet.CipherSuite{}, make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := w.Write(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	body.Write(nestedCompressed(t, 0, plaintext))

	var out bytes.Buffer
	if err := copyLiteral(newAllowance(t.Context()), &body, &out); err != nil {
		t.Fatal(err)
	}

	if out.String() != plaintext {
		t.Errorf("plaintext = %q, want %q", out.String(), plaintext)
	}
}

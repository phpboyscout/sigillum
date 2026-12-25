package openpgp

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const walkedReport = "a report"

func packetOf(tag byte, body ...byte) []byte {
	return append([]byte{0xC0 | tag, byte(len(body))}, body...) //nolint:gosec // every body here is under 192 octets
}

func literalOf(text string) []byte {
	return packetOf(11, append([]byte{'b', 0, 0, 0, 0, 0}, text...)...)
}

func compressedOf(t *testing.T, inner []byte) []byte {
	t.Helper()

	var buf bytes.Buffer

	w, err := flate.NewWriter(&buf, flate.BestSpeed)
	require.NoError(t, err)
	_, err = w.Write(inner)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return packetOf(8, append([]byte{1}, buf.Bytes()...)...)
}

func onePass(version, hash byte) []byte {
	return packetOf(4, version, 0, hash, 1, 1, 2, 3, 4, 5, 6, 7, 8, 1)
}

func TestCopyLiteralNoticesEverySignature(t *testing.T) {
	t.Parallel()

	report := literalOf(walkedReport)

	// RSA over SHA-256, with a creation time and a one-bit signature.
	v4 := packetOf(2, 4, 0, 1, 8, 0, 6, 5, 2, 0, 0, 0, 1, 0, 0, 0xAB, 0xCD, 0, 1, 1)
	v3 := packetOf(2, 3, 5, 0, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 1, 8, 0xAB, 0xCD, 0, 1, 1)
	broken := packetOf(2, 4)
	marker := packetOf(10, 'P', 'G', 'P')
	padding := packetOf(21, 0)
	unsupportedKey := packetOf(1, 99, 0, 0)

	for name, tc := range map[string]struct {
		packets [][]byte
		want    Signature
	}{
		"not signed":                           {packets: [][]byte{report}},
		"not signed, after a marker":           {packets: [][]byte{marker, report}},
		"not signed, after an unusable key":    {packets: [][]byte{unsupportedKey, report}},
		"not signed, second report ignored":    {packets: [][]byte{report, literalOf("another")}},
		"damage after the report":              {packets: [][]byte{report, {0x01, 0x02}}, want: SignaturePossible},
		"one-pass, SHA-256":                    {packets: [][]byte{onePass(3, 8), report}, want: SignaturePresent},
		"one-pass, MD5":                        {packets: [][]byte{onePass(3, 1), report}, want: SignaturePresent},
		"one-pass, RIPEMD160":                  {packets: [][]byte{onePass(3, 3), report}, want: SignaturePresent},
		"one-pass, unknown version":            {packets: [][]byte{onePass(9, 8), report}, want: SignaturePresent},
		"v4 signature before the report":       {packets: [][]byte{v4, report}, want: SignaturePresent},
		"v3 signature before the report":       {packets: [][]byte{v3, report}, want: SignaturePresent},
		"v4 signature after the report":        {packets: [][]byte{report, v4}, want: SignaturePresent},
		"v3 signature after the report":        {packets: [][]byte{report, v3}, want: SignaturePresent},
		"signature after two reports":          {packets: [][]byte{report, literalOf("another"), v4}, want: SignaturePresent},
		"signature inside the compression":     {packets: [][]byte{compressedOf(t, append(bytes.Clone(report), v4...))}, want: SignaturePresent},
		"signature after the compression":      {packets: [][]byte{compressedOf(t, report), v4}, want: SignaturePresent},
		"compressed data after the report":     {packets: [][]byte{report, compressedOf(t, v4)}, want: SignaturePossible},
		"signature, then compressed data":      {packets: [][]byte{report, v4, compressedOf(t, v4)}, want: SignaturePresent},
		"signature past the packet limit":      {packets: append(append([][]byte{report}, repeated(padding, maxPacketsInspected)...), v4), want: SignaturePossible},
		"signature within the packet limit":    {packets: append(append([][]byte{report}, repeated(padding, maxPacketsInspected-2)...), v4), want: SignaturePresent},
		"too much data after the report":       {packets: [][]byte{report, longPadding(maxOverhead + 1), v4}, want: SignaturePossible},
		"signature, then damage":               {packets: [][]byte{report, v4, {0x01, 0x02}}, want: SignaturePresent},
		"malformed signature after the report": {packets: [][]byte{report, broken}, want: SignaturePresent},
		"many packets after a signed report":   {packets: append([][]byte{onePass(3, 8), report}, repeated(literalOf(""), 2*maxPacketsInspected)...), want: SignaturePresent},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			spent := newAllowance(t.Context())
			require.NoError(t, copyLiteral(spent, bytes.NewReader(bytes.Join(tc.packets, nil)), &out))
			assert.Equal(t, walkedReport, out.String())
			assert.Equal(t, tc.want, spent.signature)
		})
	}
}

func longPadding(size uint32) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0xC0 | 21, 0xFF}, size), make([]byte, size)...)
}

func repeated(p []byte, times int) [][]byte {
	all := make([][]byte, times)
	for i := range all {
		all[i] = p
	}

	return all
}

func TestNextCandidateForgetsTheLastOnesSignature(t *testing.T) {
	t.Parallel()

	spent := newAllowance(t.Context())
	spent.signature = SignaturePresent
	spent.nextCandidate()
	assert.Equal(t, SignatureAbsent, spent.signature)
}

func TestCopyLiteralNamesAContainerItCannotRead(t *testing.T) {
	t.Parallel()

	unknownCompression := packetOf(8, 99, 0)

	err := copyLiteral(newAllowance(t.Context()), bytes.NewReader(unknownCompression), &bytes.Buffer{})
	require.ErrorContains(t, err, "unknown compression algorithm")
}

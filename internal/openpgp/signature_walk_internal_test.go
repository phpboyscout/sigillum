package openpgp

import (
	"bytes"
	"compress/flate"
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
	unsupportedKey := packetOf(1, 99, 0, 0)

	for name, tc := range map[string]struct {
		packets [][]byte
		signed  bool
	}{
		"not signed":                           {packets: [][]byte{report}},
		"not signed, after a marker":           {packets: [][]byte{marker, report}},
		"not signed, after an unusable key":    {packets: [][]byte{unsupportedKey, report}},
		"not signed, second report ignored":    {packets: [][]byte{report, literalOf("another")}},
		"not signed, damage after it":          {packets: [][]byte{report, {0x01, 0x02}}},
		"one-pass, SHA-256":                    {packets: [][]byte{onePass(3, 8), report}, signed: true},
		"one-pass, MD5":                        {packets: [][]byte{onePass(3, 1), report}, signed: true},
		"one-pass, RIPEMD160":                  {packets: [][]byte{onePass(3, 3), report}, signed: true},
		"one-pass, unknown version":            {packets: [][]byte{onePass(9, 8), report}, signed: true},
		"v4 signature before the report":       {packets: [][]byte{v4, report}, signed: true},
		"v3 signature before the report":       {packets: [][]byte{v3, report}, signed: true},
		"v4 signature after the report":        {packets: [][]byte{report, v4}, signed: true},
		"v3 signature after the report":        {packets: [][]byte{report, v3}, signed: true},
		"signature after two reports":          {packets: [][]byte{report, literalOf("another"), v4}, signed: true},
		"signature inside the compression":     {packets: [][]byte{compressedOf(t, append(bytes.Clone(report), v4...))}, signed: true},
		"signature after the compression":      {packets: [][]byte{compressedOf(t, report), v4}, signed: true},
		"signature compressed after it":        {packets: [][]byte{report, compressedOf(t, v4)}, signed: true},
		"signature, then damage":               {packets: [][]byte{report, v4, {0x01, 0x02}}, signed: true},
		"malformed signature after the report": {packets: [][]byte{report, broken}, signed: true},
		"many packets after a signed report":   {packets: append([][]byte{onePass(3, 8), report}, repeated(literalOf(""), 2*maxPacketsInspected)...), signed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			spent := newAllowance(t.Context())
			require.NoError(t, copyLiteral(spent, bytes.NewReader(bytes.Join(tc.packets, nil)), &out))
			assert.Equal(t, walkedReport, out.String())
			assert.Equal(t, tc.signed, spent.signed)
		})
	}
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
	spent.signed = true
	spent.nextCandidate()
	assert.False(t, spent.signed)
}

func TestCopyLiteralNamesAContainerItCannotRead(t *testing.T) {
	t.Parallel()

	unknownCompression := packetOf(8, 99, 0)

	err := copyLiteral(newAllowance(t.Context()), bytes.NewReader(unknownCompression), &bytes.Buffer{})
	require.ErrorContains(t, err, "unknown compression algorithm")
}

package revoke_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/sigillum/internal/revoke"
)

func write(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	return path
}

func entity(t *testing.T, name string) *openpgp.Entity {
	t.Helper()

	e, err := openpgp.NewEntity(name, "", name+"@example.test", nil)
	require.NoError(t, err)

	return e
}

func public(t *testing.T, entities ...*openpgp.Entity) []byte {
	t.Helper()

	var buf bytes.Buffer
	for _, e := range entities {
		require.NoError(t, e.Serialize(&buf))
	}

	return buf.Bytes()
}

func armored(t *testing.T, blockType string, packets []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	w, err := armor.Encode(&buf, blockType, nil)
	require.NoError(t, err)
	_, err = w.Write(packets)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return append(buf.Bytes(), '\n')
}

func TestReadKey_GivesThePrimaryFingerprintOfAKeyWithSubkeys(t *testing.T) {
	t.Parallel()

	e := entity(t, "plugins")
	require.NotEmpty(t, e.Subkeys, "the fixture needs a subkey to tell apart from the primary")

	want := strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))

	for name, data := range map[string][]byte{
		"armored": armored(t, openpgp.PublicKeyType, public(t, e)),
		"binary":  public(t, e),
	} {
		k, err := revoke.ReadKey(write(t, "key", data))
		require.NoError(t, err, name)
		assert.Equal(t, want, k.Fingerprint, name)
		assert.Equal(t, "plugins <plugins@example.test>", k.Owner, name)
	}
}

func TestReadKey_Refusals(t *testing.T) {
	t.Parallel()

	a, b := entity(t, "a"), entity(t, "b")

	var private bytes.Buffer
	require.NoError(t, a.SerializePrivate(&private, nil))

	// A v3 public key packet, which go-crypto skips rather than refuses.
	unreadable := []byte{0xC0 | 6, 6, 3, 0, 0, 0, 0, 0}

	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"a private key":                  {private.Bytes(), "holds a private key"},
		"an armored private key":         {armored(t, openpgp.PrivateKeyType, private.Bytes()), "holds a private key"},
		"two keys":                       {public(t, a, b), "holds 2 public keys"},
		"a key beside an unreadable one": {append(public(t, a), unreadable...), "holds 2 public keys"},
		"two armored blocks": {append(armored(t, openpgp.PublicKeyType, public(t, a)),
			armored(t, openpgp.PublicKeyType, public(t, b))...), "holds 2 armored blocks"},
		"an empty file":    {nil, "holds 0 public keys"},
		"something else":   {[]byte("not a key\n"), "is not an OpenPGP public key"},
		"a truncated file": {public(t, a)[:40], "is not an OpenPGP public key"},
	} {
		_, err := revoke.ReadKey(write(t, "key", tc.data))
		require.ErrorContains(t, err, tc.want, name)
	}

	_, err := revoke.ReadKey(filepath.Join(t.TempDir(), "missing"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func encode(t *testing.T, order binary.ByteOrder, parts ...any) []byte {
	t.Helper()

	var buf bytes.Buffer
	for _, p := range parts {
		require.NoError(t, binary.Write(&buf, order, p))
	}

	return buf.Bytes()
}

func elfFile(t *testing.T, abi elf.OSABI, typ elf.Type, machine elf.Machine) []byte {
	t.Helper()

	h := elf.Header64{Type: uint16(typ), Machine: uint16(machine), Version: 1, Ehsize: 64, Shentsize: 64}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB)
	h.Ident[elf.EI_VERSION], h.Ident[elf.EI_OSABI] = 1, byte(abi)

	return encode(t, binary.LittleEndian, h)
}

// dynamicELF is a Linux file of the type that position-independent programs and
// shared libraries have in common, with the given dynamic entries.
func dynamicELF(t *testing.T, machine elf.Machine, entries ...elf.Dyn64) []byte {
	t.Helper()

	const headerSize, sectionSize, sections = 64, 64, 3

	dynamic := encode(t, binary.LittleEndian, append(entries, elf.Dyn64{Tag: int64(elf.DT_NULL)}))

	h := elf.Header64{
		Type: uint16(elf.ET_DYN), Machine: uint16(machine), Version: 1, Ehsize: headerSize,
		Shoff: headerSize, Shentsize: sectionSize, Shnum: sections, Shstrndx: 1,
	}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB)
	h.Ident[elf.EI_VERSION] = 1

	const names = headerSize + sections*sectionSize

	return encode(t, binary.LittleEndian, h, elf.Section64{},
		elf.Section64{Type: uint32(elf.SHT_STRTAB), Off: names, Size: 1},
		elf.Section64{Type: uint32(elf.SHT_DYNAMIC), Off: names + 1, Size: uint64(len(dynamic)), Link: 1},
		byte(0), dynamic)
}

func machoFile(t *testing.T, typ macho.Type, cpu macho.Cpu) []byte {
	t.Helper()

	return encode(t, binary.LittleEndian, macho.FileHeader{Magic: macho.Magic64, Cpu: cpu, Type: typ}, uint32(0))
}

func fatFile(t *testing.T, slices ...[]byte) []byte {
	t.Helper()

	const alignment = 4096

	out := encode(t, binary.BigEndian, macho.MagicFat, uint32(len(slices))) //nolint:gosec // two at most
	for i, s := range slices {
		cpu := binary.LittleEndian.Uint32(s[4:])
		out = append(out, encode(t, binary.BigEndian, macho.FatArchHeader{
			Cpu: macho.Cpu(cpu), Offset: uint32(alignment * (i + 1)), Size: uint32(len(s)), //nolint:gosec // tiny fixtures
		})...)
	}

	for i, s := range slices {
		out = append(out, make([]byte, alignment*(i+1)-len(out))...)
		out = append(out, s...)
	}

	return out
}

func peFile(t *testing.T, machine, characteristics uint16) []byte {
	t.Helper()

	var dos [128]byte

	copy(dos[:], "MZ")
	dos[0x3c] = byte(len(dos))

	return encode(t, binary.LittleEndian, dos, []byte("PE\x00\x00"),
		pe.FileHeader{Machine: machine, Characteristics: characteristics}, make([]byte, 64))
}

func TestReadBuild_NamesThePlatformAndTheDigest(t *testing.T) {
	t.Parallel()

	const exe = pe.IMAGE_FILE_EXECUTABLE_IMAGE

	pie := elf.Dyn64{Tag: int64(elf.DT_FLAGS_1), Val: uint64(elf.DF_1_NOW | elf.DF_1_PIE)}

	amd64, arm64 := machoFile(t, macho.TypeExec, macho.CpuAmd64), machoFile(t, macho.TypeExec, macho.CpuArm64)

	for want, data := range map[string][]byte{
		"linux/amd64":        elfFile(t, elf.ELFOSABI_NONE, elf.ET_EXEC, elf.EM_X86_64),
		"linux/386":          elfFile(t, elf.ELFOSABI_LINUX, elf.ET_EXEC, elf.EM_386),
		"linux/arm64":        dynamicELF(t, elf.EM_AARCH64, pie),
		"linux/unknown":      elfFile(t, elf.ELFOSABI_NONE, elf.ET_EXEC, elf.EM_S390),
		"darwin/amd64":       amd64,
		"darwin/arm64":       arm64,
		"darwin/amd64+arm64": fatFile(t, amd64, arm64),
		"windows/amd64":      peFile(t, pe.IMAGE_FILE_MACHINE_AMD64, exe),
		"windows/arm64":      peFile(t, pe.IMAGE_FILE_MACHINE_ARM64, exe),
	} {
		b, err := revoke.ReadBuild(write(t, "plugin", data))
		require.NoError(t, err, want)
		assert.Equal(t, want, b.Platform)

		sum := sha256.Sum256(data)
		assert.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), b.Digest, want)
	}
}

func TestReadBuild_ReadsARealExecutable(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	require.NoError(t, err)

	b, err := revoke.ReadBuild(exe)
	require.NoError(t, err)
	assert.Equal(t, runtime.GOOS+"/"+runtime.GOARCH, b.Platform)
}

func archives(t *testing.T, contents []byte) (tarGz, zipped []byte) {
	t.Helper()

	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "plugin", Size: int64(len(contents)), Mode: 0o755}))
	_, err := tw.Write(contents)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, err := zw.Create("plugin")
	require.NoError(t, err)
	_, err = io.Copy(w, bytes.NewReader(contents))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	return tgz.Bytes(), z.Bytes()
}

func TestReadBuild_RefusesWhatIsNotAPublishedExecutable(t *testing.T) {
	t.Parallel()

	tarGz, zipped := archives(t, elfFile(t, elf.ELFOSABI_NONE, elf.ET_EXEC, elf.EM_X86_64))

	for name, data := range map[string][]byte{
		"a tar.gz":             tarGz,
		"a zip":                zipped,
		"a script":             []byte("#!/bin/sh\nexec true\n"),
		"an empty file":        nil,
		"a FreeBSD executable": elfFile(t, elf.ELFOSABI_FREEBSD, elf.ET_EXEC, elf.EM_X86_64),
		"a Linux object file":  elfFile(t, elf.ELFOSABI_NONE, elf.ET_REL, elf.EM_X86_64),
		"a Linux library":      dynamicELF(t, elf.EM_X86_64, elf.Dyn64{Tag: int64(elf.DT_SONAME)}),
		"a Linux library, bound at load": dynamicELF(t, elf.EM_X86_64,
			elf.Dyn64{Tag: int64(elf.DT_FLAGS_1), Val: uint64(elf.DF_1_NOW)}),
		"a Linux library without sections": elfFile(t, elf.ELFOSABI_NONE, elf.ET_DYN, elf.EM_X86_64),
		"a macOS library":                  machoFile(t, macho.TypeDylib, macho.CpuArm64),
		"a universal library":              fatFile(t, machoFile(t, macho.TypeDylib, macho.CpuArm64)),
		"a Windows library":                peFile(t, pe.IMAGE_FILE_MACHINE_AMD64, pe.IMAGE_FILE_EXECUTABLE_IMAGE|pe.IMAGE_FILE_DLL),
		"a Windows object file":            peFile(t, pe.IMAGE_FILE_MACHINE_AMD64, 0),
		"a cut-off Windows build":          peFile(t, pe.IMAGE_FILE_MACHINE_AMD64, pe.IMAGE_FILE_EXECUTABLE_IMAGE)[:130],
	} {
		_, err := revoke.ReadBuild(write(t, "plugin", data))
		require.ErrorContains(t, err, "is not a Linux, macOS or Windows executable", name)
	}

	_, err := revoke.ReadBuild(t.TempDir())
	require.ErrorContains(t, err, "is not a regular file")
}

package revoke

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"gitlab.com/phpboyscout/go/errors"
)

const digestPrefix = "sha256:"

// Key is a plugin signing key, read from its public key file.
type Key struct {
	Path        string
	Fingerprint string
	Owner       string
}

// Build is a plugin executable. Path and Platform are empty for a typed digest.
type Build struct {
	Path     string
	Digest   string
	Platform string
}

const (
	tagSecretKey    = 5
	tagPublicKey    = 6
	tagSecretSubkey = 7
)

// ReadKey reads an OpenPGP public key file, armored or binary, holding exactly
// one key.
func ReadKey(path string) (Key, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return Key{}, errors.Wrapf(err, "--key-file")
	}

	packets, err := dearmor(raw)
	if err != nil {
		return Key{}, errors.Wrapf(err, "--key-file %s", path)
	}

	if err := checkOnePublicKey(packets); err != nil {
		return Key{}, errors.Wrapf(err, "--key-file %s", path)
	}

	ring, err := openpgp.ReadKeyRing(bytes.NewReader(packets))
	if err != nil {
		return Key{}, errors.Wrapf(err, "--key-file %s", path)
	}

	if len(ring) != 1 {
		return Key{}, errors.Newf("--key-file %s holds no key that can be read", path)
	}

	return Key{
		Path:        path,
		Fingerprint: strings.ToUpper(hex.EncodeToString(ring[0].PrimaryKey.Fingerprint)),
		Owner:       owner(ring[0]),
	}, nil
}

func dearmor(raw []byte) ([]byte, error) {
	const begin = "-----BEGIN PGP "

	switch n := bytes.Count(raw, []byte(begin)); {
	case n == 0:
		return raw, nil
	case n > 1:
		return nil, errors.Newf("holds %d armored blocks; give one key per file", n)
	}

	block, err := armor.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.Wrap(err, "reading the armor")
	}

	packets, err := io.ReadAll(block.Body)

	return packets, errors.Wrap(err, "reading the armor")
}

// checkOnePublicKey counts packets itself, because ReadKeyRing skips a key it
// can't read, and the operator would revoke the other one without knowing.
func checkOnePublicKey(packets []byte) error {
	r := packet.NewOpaqueReader(bytes.NewReader(packets))
	primaries := 0

	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return errors.Wrap(err, "is not an OpenPGP public key")
		}

		switch p.Tag {
		case tagSecretKey, tagSecretSubkey:
			return errors.New("holds a private key; give the public key file")
		case tagPublicKey:
			primaries++
		}
	}

	if primaries != 1 {
		return errors.Newf("holds %d public keys; give one key per file", primaries)
	}

	return nil
}

func owner(e *openpgp.Entity) string {
	if id := e.PrimaryIdentity(); id != nil {
		return id.Name
	}

	return ""
}

// ReadBuild works out the digest and platform of a published executable.
func ReadBuild(path string) (Build, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return Build{}, errors.Wrap(err, "--build-file")
	}

	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return Build{}, errors.Wrap(err, "--build-file")
	}

	if !info.Mode().IsRegular() {
		return Build{}, errors.Newf("--build-file %s is not a regular file", path)
	}

	platform, ok := platformOf(f)
	if !ok {
		return Build{}, errors.Newf("--build-file %s is not a Linux, macOS or Windows executable; "+
			"if it is an archive, give the executable inside it, "+
			"and if you are sure it is an executable, give its digest with --build", path)
	}

	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, info.Size())); err != nil {
		return Build{}, errors.Wrapf(err, "--build-file %s", path)
	}

	return Build{Path: path, Digest: digestPrefix + hex.EncodeToString(h.Sum(nil)), Platform: platform}, nil
}

// platformOf names an executable's platform as Go does, such as linux/amd64.
func platformOf(r io.ReaderAt) (string, bool) {
	for _, read := range []func(io.ReaderAt) (string, bool){linuxPlatform, darwinPlatform, windowsPlatform} {
		if platform, ok := read(r); ok {
			return platform, true
		}
	}

	return "", false
}

func linuxPlatform(r io.ReaderAt) (string, bool) {
	f, err := elf.NewFile(r)
	if err != nil {
		return "", false
	}

	// Most Linux toolchains, Go's included, leave the OS field at zero.
	linux := f.OSABI == elf.ELFOSABI_NONE || f.OSABI == elf.ELFOSABI_LINUX
	executable := f.Type == elf.ET_EXEC || f.Type == elf.ET_DYN && markedPIE(f)

	return "linux/" + archName(map[elf.Machine]string{
		elf.EM_X86_64: "amd64", elf.EM_AARCH64: "arm64", elf.EM_386: "386", elf.EM_ARM: "arm", elf.EM_RISCV: "riscv64",
	}, f.Machine), linux && executable
}

// markedPIE tells a position-independent program from a shared library, which has
// the same ELF type. A program interpreter wouldn't do: static programs have none,
// and libc.so.6 has one.
func markedPIE(f *elf.File) bool {
	flags, err := f.DynValue(elf.DT_FLAGS_1)

	return err == nil && slices.ContainsFunc(flags, func(v uint64) bool {
		return elf.DynFlag1(v)&elf.DF_1_PIE != 0 //nolint:gosec // the flags are 32 bits wide
	})
}

func darwinPlatform(r io.ReaderAt) (string, bool) {
	if f, err := macho.NewFile(r); err == nil {
		return "darwin/" + darwinArch(f.Cpu), f.Type == macho.TypeExec
	}

	fat, err := macho.NewFatFile(r)
	if err != nil {
		return "", false
	}

	archs := make([]string, 0, len(fat.Arches))
	for _, a := range fat.Arches {
		archs = append(archs, darwinArch(a.Cpu))
	}

	allExec := !slices.ContainsFunc(fat.Arches, func(a macho.FatArch) bool { return a.Type != macho.TypeExec })

	return "darwin/" + strings.Join(archs, "+"), allExec
}

func darwinArch(cpu macho.Cpu) string {
	return archName(map[macho.Cpu]string{macho.CpuAmd64: "amd64", macho.CpuArm64: "arm64"}, cpu)
}

func windowsPlatform(r io.ReaderAt) (string, bool) {
	f, err := pe.NewFile(r)
	if err != nil {
		return "", false
	}

	executable := f.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0 && f.Characteristics&pe.IMAGE_FILE_DLL == 0

	return "windows/" + archName(map[uint16]string{
		pe.IMAGE_FILE_MACHINE_AMD64: "amd64", pe.IMAGE_FILE_MACHINE_ARM64: "arm64", pe.IMAGE_FILE_MACHINE_I386: "386",
	}, f.Machine), executable
}

func archName[M comparable](names map[M]string, machine M) string {
	if name, ok := names[machine]; ok {
		return name
	}

	return "unknown"
}

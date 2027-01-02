// Package distfiles reads the folder a release build leaves behind: its checksums file,
// and the archive for each platform (sigillum spec 0010 D7).
package distfiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"strings"

	"gitlab.com/phpboyscout/go/errors"
)

const maxChecksumsSize = 1 << 20

var (
	// ErrChecksums is returned for a checksums file that can't be used.
	ErrChecksums = errors.NewSentinel("sigillum.distfiles.checksums", "the checksums file can't be used")

	// ErrChanged is returned for a file that doesn't match the checksums file.
	ErrChanged = errors.NewSentinel("sigillum.distfiles.changed", "the file doesn't match the checksums file")

	// ErrPlatforms is returned when the archives don't give one for each platform.
	ErrPlatforms = errors.NewSentinel("sigillum.distfiles.platforms", "the archives don't give one for each platform")
)

// Archive is one platform's file.
type Archive struct {
	// Name is the file's own name, in the folder and in the checksums file.
	Name string
	// Listed is the name that the product's role gives it.
	Listed   string
	OS, Arch string
	Size     int64
	SHA256   []byte
}

// Files is what a release build made.
type Files struct {
	Archives []Archive
	// Skipped are the files in the checksums file whose names don't end in a platform.
	Skipped []string
	// Checksums is the checksums file, byte for byte.
	Checksums []byte

	root *os.Root
}

// Read finds the archives that the checksums file lists, and hashes each one. Close what
// it returns.
func Read(dir, checksums, product, version string) (*Files, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Wrap(err, "opening the release folder")
	}

	files := &Files{root: root}
	if err := files.read(checksums, product, version); err != nil {
		_ = root.Close()

		return nil, err
	}

	return files, nil
}

// Close closes the folder.
func (f *Files) Close() error { return errors.Wrap(f.root.Close(), "closing the release folder") }

// Open opens an archive. It may have changed since it was hashed, so whoever reads it
// has to hash it again.
func (f *Files) Open(archive Archive) (io.ReadCloser, error) {
	file, err := f.root.Open(archive.Name)

	return file, errors.Wrap(err, "opening an archive")
}

func (f *Files) read(checksums, product, version string) error {
	var err error
	if f.Checksums, err = f.readChecksums(checksums); err != nil {
		return err
	}

	lines, err := parse(f.Checksums)
	if err != nil {
		return err
	}

	platforms := map[string]string{}

	for _, line := range lines {
		archive, ok := platformOf(line.name)
		if !ok {
			f.Skipped = append(f.Skipped, line.name)

			continue
		}

		platform := archive.OS + "/" + archive.Arch
		if other, taken := platforms[platform]; taken {
			return errors.Wrapf(ErrPlatforms, "%s and %s are both for %s", other, line.name, platform)
		}

		platforms[platform] = line.name

		if archive.Size, err = f.hash(line); err != nil {
			return err
		}

		archive.SHA256 = line.sum
		archive.Listed = strings.Join([]string{product, strings.TrimPrefix(version, "v"), archive.OS, archive.Arch}, "_") + archive.Listed
		f.Archives = append(f.Archives, archive)
	}

	if len(f.Archives) == 0 {
		return errors.Wrapf(ErrPlatforms, "%s lists no file whose name ends in a platform, such as %s_linux_amd64.tar.gz", checksums, product)
	}

	return nil
}

func (f *Files) readChecksums(name string) ([]byte, error) {
	file, err := f.root.Open(name)
	if err != nil {
		return nil, errors.Wrap(err, "opening the checksums file")
	}

	defer func() { _ = file.Close() }()

	content, err := io.ReadAll(io.LimitReader(file, maxChecksumsSize+1))
	if err != nil {
		return nil, errors.Wrap(err, "reading the checksums file")
	}

	if len(content) > maxChecksumsSize {
		return nil, errors.Wrapf(ErrChecksums, "it is over %d bytes", maxChecksumsSize)
	}

	return content, nil
}

func (f *Files) hash(line checksum) (int64, error) {
	file, err := f.root.Open(line.name)
	if err != nil {
		return 0, errors.Wrap(err, "opening an archive")
	}

	defer func() { _ = file.Close() }()

	digest := sha256.New()

	size, err := io.Copy(digest, file)
	if err != nil {
		return 0, errors.Wrapf(err, "reading %s", line.name)
	}

	if !bytes.Equal(digest.Sum(nil), line.sum) {
		return 0, errors.Wrap(ErrChanged, line.name)
	}

	return size, nil
}

type checksum struct {
	name string
	sum  []byte
}

func parse(content []byte) ([]checksum, error) {
	var lines []checksum

	seen := map[string]bool{}

	for text := range strings.Lines(string(content)) {
		line, err := parseLine(strings.TrimRight(text, "\r\n"))
		if err != nil {
			return nil, err
		}

		if seen[line.name] {
			return nil, errors.Wrapf(ErrChecksums, "%s is listed twice", line.name)
		}

		seen[line.name] = true

		lines = append(lines, line)
	}

	return lines, nil
}

// parseLine reads what sha256sum writes: a hash, a space, a space or a star, and a name.
func parseLine(text string) (checksum, error) {
	digits, name, ok := strings.Cut(text, " ")
	sum, err := hex.DecodeString(digits)

	if !ok || err != nil || len(sum) != sha256.Size || len(name) < 2 || !strings.ContainsRune(" *", rune(name[0])) {
		return checksum{}, errors.Wrapf(ErrChecksums, "%q isn't a SHA-256 and a name", text)
	}

	name = name[1:]
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return checksum{}, errors.Wrapf(ErrChecksums, "%q isn't the name of a file beside it", name)
	}

	return checksum{name, sum}, nil
}

var (
	// An ending that isn't here means a package, a signature or a list of contents.
	ending = regexp.MustCompile(`(?i)(\.tar\.(gz|xz|bz2|zst)|\.tgz|\.txz|\.zip|\.gz|\.exe)?$`)

	platform = regexp.MustCompile(`(?i)[_.-](` +
		`linux|darwin|macos|windows|freebsd|netbsd|openbsd|dragonfly|solaris|illumos|aix|android` +
		`)[_.-](` +
		`amd64|x86_64|x64|386|i386|i686|x86|arm64|aarch64|arm|armv[5-7]|armhf|` +
		`loong64|mips|mipsle|mips64|mips64le|ppc64|ppc64le|riscv64|s390x` +
		`)$`)

	goNames = map[string]string{
		"macos":  "darwin",
		"x86_64": "amd64", "x64": "amd64",
		"i386": "386", "i686": "386", "x86": "386",
		"aarch64": "arm64",
		"armv5":   "arm", "armv6": "arm", "armv7": "arm", "armhf": "arm",
	}
)

// platformOf reads the platform from the end of a file's name, and gives it Go's names.
// Listed is only the ending, until the caller adds the rest.
func platformOf(name string) (Archive, bool) {
	suffix := ending.FindString(name)

	found := platform.FindStringSubmatch(strings.TrimSuffix(name, suffix))
	if found == nil {
		return Archive{}, false
	}

	return Archive{Name: name, Listed: strings.ToLower(suffix), OS: goName(found[1]), Arch: goName(found[2])}, true
}

func goName(name string) string {
	name = strings.ToLower(name)
	if known, ok := goNames[name]; ok {
		return known
	}

	return name
}

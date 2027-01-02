package distfiles_test

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/sigillum/internal/distfiles"
)

// build writes a file under each name, and a checksums file that lists them in order.
func build(t *testing.T, names ...string) string {
	t.Helper()

	dir := t.TempDir()

	var lines strings.Builder

	for _, name := range names {
		write(t, dir, name, "content of "+name)
		lines.WriteString(line(name))
	}

	write(t, dir, "checksums.txt", lines.String())

	return dir
}

func line(name string) string {
	return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte("content of "+name)), name)
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
}

func TestRead(t *testing.T) {
	t.Parallel()

	dir := build(t, "gtb_Linux_x86_64.tar.gz", "gtb_Linux_x86_64.tar.gz.sbom.json", "gtb_Darwin_arm64.tar.gz",
		"gtb_0.60.0_amd64.deb", "gtb_0.60.0_source.tar.gz")

	files, err := distfiles.Read(dir, "checksums.txt", "go-tool-base", "v0.60.0")
	require.NoError(t, err)

	defer func() { require.NoError(t, files.Close()) }()

	require.Len(t, files.Archives, 2)
	assert.Equal(t, []string{"gtb_Linux_x86_64.tar.gz.sbom.json", "gtb_0.60.0_amd64.deb", "gtb_0.60.0_source.tar.gz"}, files.Skipped)

	onDisk, err := os.ReadFile(filepath.Join(dir, "checksums.txt"))
	require.NoError(t, err)
	assert.Equal(t, onDisk, files.Checksums)

	linux := files.Archives[0]
	sum := sha256.Sum256([]byte("content of gtb_Linux_x86_64.tar.gz"))
	assert.Equal(t, distfiles.Archive{
		Name: "gtb_Linux_x86_64.tar.gz", Listed: "go-tool-base_0.60.0_linux_amd64.tar.gz",
		OS: "linux", Arch: "amd64", Size: 34, SHA256: sum[:],
	}, linux)
	assert.Equal(t, "go-tool-base_0.60.0_darwin_arm64.tar.gz", files.Archives[1].Listed)

	reader, err := files.Open(linux)
	require.NoError(t, err)
	content, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	assert.Equal(t, "content of gtb_Linux_x86_64.tar.gz", string(content))
}

func TestPlatformNames(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]string{
		"w_1.0.0_linux_amd64.tar.gz":  "linux_amd64.tar.gz",
		"w-v1.0.0-linux-amd64.TGZ":    "linux_amd64.tgz",
		"w-macos-aarch64.zip":         "darwin_arm64.zip",
		"w_windows_x64.exe":           "windows_amd64.exe",
		"w_Windows_i386.zip":          "windows_386.zip",
		"w_linux_armv7.tar.xz":        "linux_arm.tar.xz",
		"w_linux_arm":                 "linux_arm",
		"w.linux.riscv64.tar.zst":     "linux_riscv64.tar.zst",
		"linux-tools_freebsd_386.tgz": "freebsd_386.tgz",
		"w_linux_ppc64le.gz":          "linux_ppc64le.gz",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files, err := distfiles.Read(build(t, name), "checksums.txt", "widget", "1.0.0")
			require.NoError(t, err)
			require.NoError(t, files.Close())
			require.Len(t, files.Archives, 1)
			assert.Equal(t, "widget_1.0.0_"+want, files.Archives[0].Listed)
		})
	}
}

func TestWindowsLineEndings(t *testing.T) {
	t.Parallel()

	dir := build(t, "w_linux_amd64.zip")
	write(t, dir, "checksums.txt", strings.ReplaceAll(line("w_linux_amd64.zip"), "\n", "\r\n"))

	files, err := distfiles.Read(dir, "checksums.txt", "widget", "1.0.0")
	require.NoError(t, err)
	require.NoError(t, files.Close())
	assert.Len(t, files.Archives, 1)
}

func TestReadRefuses(t *testing.T) {
	t.Parallel()

	const archive = "w_linux_amd64.tar.gz"

	good := line(archive)

	for name, c := range map[string]struct {
		checksums string
		want      error
		says      string
	}{
		"nothing":                 {"", distfiles.ErrPlatforms, "widget_linux_amd64.tar.gz"},
		"no platform":             {line("notes.txt"), distfiles.ErrPlatforms, "ends in a platform"},
		"a platform twice":        {good + line("w_linux_x86_64.zip"), distfiles.ErrPlatforms, "both for linux/amd64"},
		"a file twice":            {good + good, distfiles.ErrChecksums, "listed twice"},
		"another file's hash":     {strings.Replace(line("notes.txt"), "notes.txt", archive, 1), distfiles.ErrChanged, archive},
		"a file that isn't there": {line("w_linux_arm64.tar.gz"), os.ErrNotExist, "w_linux_arm64.tar.gz"},
		"a path":                  {line("../" + archive), distfiles.ErrChecksums, "beside it"},
		"a Windows path":          {line(`..\` + archive), distfiles.ErrChecksums, "beside it"},
		"a folder":                {line(".."), distfiles.ErrChecksums, "beside it"},
		"no name":                 {good[:64] + "  \n", distfiles.ErrChecksums, "a SHA-256 and a name"},
		"one space":               {good[:64] + " " + archive, distfiles.ErrChecksums, "a SHA-256 and a name"},
		"a short hash":            {good[2:], distfiles.ErrChecksums, "a SHA-256 and a name"},
		"not hex":                 {"zz" + good[2:], distfiles.ErrChecksums, "a SHA-256 and a name"},
		"a blank line":            {"\n" + good, distfiles.ErrChecksums, "a SHA-256 and a name"},
		"a very long line":        {good + strings.Repeat("a", 100_000), distfiles.ErrChecksums, ""},
		"too large":               {strings.Repeat("a", 1<<20+1), distfiles.ErrChecksums, "over 1048576 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := build(t, archive, "w_linux_x86_64.zip", "notes.txt")
			write(t, dir, "checksums.txt", c.checksums)

			_, err := distfiles.Read(dir, "checksums.txt", "widget", "1.0.0")
			require.ErrorIs(t, err, c.want)
			require.ErrorContains(t, err, c.says)
		})
	}

	_, err := distfiles.Read(t.TempDir(), "checksums.txt", "widget", "1.0.0")
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = distfiles.Read(filepath.Join(t.TempDir(), "none"), "checksums.txt", "widget", "1.0.0")
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestALinkOutOfTheFolderIsRefused(t *testing.T) {
	t.Parallel()

	const archive = "w_linux_amd64.tar.gz"

	dir, outside := build(t, archive), build(t, archive)
	require.NoError(t, os.Remove(filepath.Join(dir, archive)))
	require.NoError(t, os.Symlink(filepath.Join(outside, archive), filepath.Join(dir, archive)))

	_, err := distfiles.Read(dir, "checksums.txt", "widget", "1.0.0")
	require.ErrorContains(t, err, "escapes")
}

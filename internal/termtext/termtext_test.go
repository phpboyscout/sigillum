package termtext_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"gitlab.com/phpboyscout/sigillum/internal/termtext"
)

func TestEscape(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		in, want string
		escaped  bool
	}{
		"plain text":             {in: "a\tb\nc", want: "a\tb\nc"},
		"other languages":        {in: "ευπάθεια é 🔒", want: "ευπάθεια é 🔒"},
		"windows line ends":      {in: "a\r\nb", want: "a\r\nb"},
		"escape sequence":        {in: "\x1b[2Jgone", want: `\x1b[2Jgone`, escaped: true},
		"return without newline": {in: "real\rfake", want: `real\x0dfake`, escaped: true},
		"return at the end":      {in: "a\r", want: `a\x0d`, escaped: true},
		"backspace and delete":   {in: "a\b\x7f", want: `a\x08\x7f`, escaped: true},
		"control above ascii":    {in: "\u009b2J", want: `\u009b2J`, escaped: true},
		"reversed text":          {in: "\u202egpj.exe", want: `\u202egpj.exe`, escaped: true},
		"bytes that aren't text": {in: "\x9b2J", want: `\x9b2J`, escaped: true},
		"nothing":                {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, escaped := termtext.Escape([]byte(tc.in))
			if string(got) != tc.want || escaped != tc.escaped {
				t.Errorf("Escape(%q) = %q, %v; want %q, %v", tc.in, got, escaped, tc.want, tc.escaped)
			}
		})
	}
}

func TestIsTerminal_NotForAFileOrABuffer(t *testing.T) {
	t.Parallel()

	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()

	if termtext.IsTerminal(f) || termtext.IsTerminal(&bytes.Buffer{}) {
		t.Error("a file or a buffer was taken for a terminal")
	}
}

func TestLine(t *testing.T) {
	t.Parallel()

	if got, want := termtext.Line(" one\n\n\ttwo\r\n\x1b[2Jthree "), `one two \x1b[2Jthree`; got != want {
		t.Errorf("Line() = %q; want %q", got, want)
	}
}

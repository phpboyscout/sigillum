// Package termtext prepares text from elsewhere for printing to a terminal.
package termtext

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

// IsTerminal reports whether w is a terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)

	return ok && term.IsTerminal(int(f.Fd()))
}

// Escape returns text with its control characters written out, such as \x1b, and
// reports whether there were any. Tabs and line ends are left alone.
func Escape(text []byte) ([]byte, bool) {
	var out bytes.Buffer

	out.Grow(len(text))

	escaped := false

	for rest := text; len(rest) > 0; {
		r, size := utf8.DecodeRune(rest)

		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&out, `\x%02x`, rest[0])

			escaped = true
		case allowed(r, rest[size:]):
			out.Write(rest[:size])
		case r < utf8.RuneSelf:
			fmt.Fprintf(&out, `\x%02x`, r)

			escaped = true
		default:
			fmt.Fprintf(&out, `\u%04x`, r)

			escaped = true
		}

		rest = rest[size:]
	}

	return out.Bytes(), escaped
}

// Line is Escape for text that has to stay on one line, so that it can't pass for output of
// our own.
func Line(text string) string {
	line, _ := Escape([]byte(strings.Join(strings.Fields(text), " ")))

	return string(line)
}

func allowed(r rune, next []byte) bool {
	switch r {
	case '\n', '\t':
		return true
	case '\r':
		// On its own it returns to the start of the line, over what is there.
		return bytes.HasPrefix(next, []byte("\n"))
	default:
		return !unicode.IsControl(r) && !unicode.Is(unicode.Bidi_Control, r)
	}
}

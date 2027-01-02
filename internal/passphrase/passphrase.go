// Package passphrase asks a person for a passphrase at a terminal.
package passphrase

import (
	"fmt"
	"os"

	"golang.org/x/term"

	"gitlab.com/phpboyscout/go/errors"
)

// ErrNoTerminal is returned when there is nobody to ask.
var ErrNoTerminal = errors.NewSentinel("sigillum.passphrase.no_terminal",
	"the passphrase has to be typed at a terminal; no flag or variable takes it")

// Asker shows prompt and returns what was typed.
type Asker func(prompt string) ([]byte, error)

// Terminal reads a passphrase without showing it.
func Terminal(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, ErrNoTerminal
	}

	// Standard output may be going to a file.
	_, _ = fmt.Fprint(os.Stderr, prompt)
	typed, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(os.Stderr)

	return typed, errors.Wrap(err, "reading the passphrase")
}

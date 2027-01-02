// Package key is the root key command, which makes one offline key.
package key

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/passphrase"
)

// NewCmdKey returns the root key command.
func NewCmdKey(_ *props.Props) *setup.Command {
	return newCmd(passphrase.Terminal)
}

func newCmd(ask passphrase.Asker) *setup.Command {
	return setup.Wrap("key", &cobra.Command{
		Use:   "key <file>",
		Short: "Make one offline key, encrypted with a passphrase you type",
		Long:  longHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunKey(cmd, ask, args[0])
		},
	})
}

const longHelp = `Make an ECDSA P-256 key for a root or top-level targets signer. The private half
goes in the file you name, as encrypted PKCS#8. The public half goes beside it,
with .pub for its extension. That's the file a plan names.

You type the passphrase twice. It can't be given by a flag or a variable, and
nothing can recover the key without it. Neither file is ever overwritten.

Example:

  sigillum root key /media/stick-1/root-1.pem`

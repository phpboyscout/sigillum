// Package sign is the root sign command, which adds one key's signature.
package sign

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/passphrase"
)

const flagKey = "key"

// NewCmdSign returns the root sign command.
func NewCmdSign(_ *props.Props) *setup.Command {
	return newCmd(passphrase.Terminal)
}

func newCmd(ask passphrase.Asker) *setup.Command {
	var key string

	cmd := setup.Wrap("sign", &cobra.Command{
		Use:   "sign <folder>",
		Short: "Add one offline key's signature to the files that list it",
		Long:  longHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunSign(cmd, ask, args[0], key)
		},
	})

	cmd.Flags().StringVar(&key, flagKey, "", "Private key file to sign with, from 'sigillum root key' (required).")
	_ = cmd.MarkFlagRequired(flagKey)

	return cmd
}

const longHelp = `Show what every step in the folder changes, then sign each file that lists the
key. Read the changes before you type the passphrase.

The top-level keys sign first. A new root can't be signed until its top-level
targets have every signature they need, so a root key that comes too early is
told to come back. A key that signs for both does both at once.

Example:

  sigillum root sign ./signing --key /media/stick-1/root-1.pem`

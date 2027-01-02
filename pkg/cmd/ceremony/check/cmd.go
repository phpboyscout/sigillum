// Package check is the root check command, which reads the folder and changes nothing.
package check

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"
)

// NewCmdCheck returns the root check command.
func NewCmdCheck(_ *props.Props) *setup.Command {
	return setup.Wrap("check", &cobra.Command{
		Use:   "check <folder>",
		Short: "Say what each file changes, who has signed it, and who hasn't",
		Long:  longHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunCheck(cmd, args[0])
		},
	})
}

const longHelp = `Check every file in the folder, and show what changes, which keys have signed and
which haven't. Nothing is changed.

It also shows each new root's fingerprint. Read it aloud, so that everyone who
has to recognise this root later can write it down. The signatures aren't part
of it, so it's the same before and after signing.

The command fails until every file has the signatures it needs.

Example:

  sigillum root check ./signing`

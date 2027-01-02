// Package status is the release status command, which shows what is published, what is waiting
// and what is close to expiring.
package status

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
)

// NewCmdStatus returns the release status command.
func NewCmdStatus(p *props.Props) *setup.Command {
	cmd := setup.Wrap("status", &cobra.Command{
		Use:   "status [product]",
		Short: "Show what is published, waiting or close to expiring",
		Long:  longHelp,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunStatus(cmd, p, args)
		},
	})

	releasecmd.AddFlags(cmd.Command, releasecmd.Repository, releasecmd.Staging, releasecmd.Root)

	return cmd
}

const longHelp = `Show what each product has published, what is waiting in staging, and when the
repository's files expire.

It signs and changes nothing, and needs no key. Staging is optional: without it, only
what is published is shown.

Name a product to see who has to sign it, every version it lists, and the hash of each
change that is waiting.

Examples:

  sigillum release status

  sigillum release status mytool`

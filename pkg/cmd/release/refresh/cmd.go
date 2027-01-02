// Package refresh is the release refresh command, which keeps a repository with no notary
// from expiring.
package refresh

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
)

// RefreshOptions holds the release refresh command's flags.
type RefreshOptions struct {
	Backend, KeyID string
}

// NewCmdRefresh returns the release refresh command.
func NewCmdRefresh(p *props.Props) *setup.Command {
	opts := &RefreshOptions{}

	cmd := setup.Wrap("refresh", &cobra.Command{
		Use:   "refresh",
		Short: "Sign a new timestamp, where there is no notary",
		Long:  longHelp,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return RunRefresh(cmd, p, opts)
		},
	})

	signcmd.AddBackendFlagsFor(cmd.Command, releasecmd.OnlineKeyFlag, &opts.Backend, &opts.KeyID)
	releasecmd.AddFlags(cmd.Command, releasecmd.Repository, releasecmd.Root)

	return cmd
}

const longHelp = `Sign a new timestamp, so that installed tools go on trusting the repository.

Run it every day. A timestamp lasts 14 days, and tools refuse to update from a
repository whose timestamp has expired. When it's due, the snapshot is signed again too.

A repository with a notary is refused, because the notary does this.

Examples:

  sigillum release refresh --backend aws-kms --online-key-id alias/tuf-online`

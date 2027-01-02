// Package publish is the release publish command, which waits for a staged release to be
// signed and then puts it where clients update from.
package publish

import (
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
)

const (
	defaultTimeout = 45 * time.Minute
	defaultPoll    = 15 * time.Second
)

// PublishOptions holds the release publish command's argument and flags.
type PublishOptions struct {
	Product, Role  string
	Backend, KeyID string
	Timeout        time.Duration

	// Poll is how long to wait between looks at staging.
	Poll time.Duration
}

// NewCmdPublish returns the release publish command.
func NewCmdPublish(p *props.Props) *setup.Command {
	opts := &PublishOptions{Poll: defaultPoll}

	cmd := setup.Wrap("publish", &cobra.Command{
		Use:   "publish <product>",
		Short: "Publish a staged release once it is signed, where there is no notary",
		Long:  longHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Product = args[0]

			return RunPublish(cmd, p, opts)
		},
	})

	cmd.Flags().StringVar(&opts.Role, "role", "", releasecmd.RoleUsage)
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", defaultTimeout, "How long to wait for the signatures.")
	signcmd.AddBackendFlagsFor(cmd.Command, releasecmd.OnlineKeyFlag, &opts.Backend, &opts.KeyID)
	releasecmd.AddFlags(cmd.Command, releasecmd.Repository, releasecmd.Staging, releasecmd.Root)

	return cmd
}

const longHelp = `Wait until a staged release has every signature it needs, then publish it.

Before anything is uploaded, it goes through the checks that an installed tool would
make. Running it again carries on from where it stopped.

A repository with a notary is refused, because the notary publishes.

The exit code says what happened:

  0   published
  1   it failed
  11  out of time, still waiting for a signature
  12  stopped: something else was published first, or the release expired

Examples:

  # Only ever the release that this pipeline staged
  sigillum release publish mytool --role "$ROLE" --backend aws-kms --online-key-id alias/tuf-online

  # Give an approver two hours
  sigillum release publish mytool --timeout 2h --backend aws-kms --online-key-id alias/tuf-online`

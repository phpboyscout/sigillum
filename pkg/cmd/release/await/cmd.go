// Package await is the release await command, which tells a pipeline what the notary did with
// a staged release.
package await

import (
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
)

const (
	defaultTimeout = 45 * time.Minute
	defaultPoll    = 15 * time.Second
)

// AwaitOptions holds the release await command's argument and flags.
type AwaitOptions struct {
	Product, Role string
	Timeout       time.Duration

	// Poll is how long to wait between looks at the repository.
	Poll time.Duration
}

// NewCmdAwait returns the release await command.
func NewCmdAwait(p *props.Props) *setup.Command {
	opts := &AwaitOptions{Poll: defaultPoll}

	cmd := setup.Wrap("await", &cobra.Command{
		Use:   "await <product>",
		Short: "Wait for the notary to publish a staged release",
		Long:  longHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Product = args[0]

			return RunAwait(cmd, p, opts)
		},
	})

	cmd.Flags().StringVar(&opts.Role, "role", "", releasecmd.RoleUsage)
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", defaultTimeout, "How long to wait.")
	releasecmd.AddFlags(cmd.Command, releasecmd.Repository, releasecmd.Staging, releasecmd.Root)

	return cmd
}

const longHelp = `Wait until the notary publishes a staged release, or stops it.

It signs and changes nothing, so it can be run again to carry on waiting. A product
with no notary is refused, because nothing would ever publish it. Use release publish
for that.

The exit code says what happened:

  0   published
  1   it failed
  10  the notary refused it
  11  out of time, still waiting for the notary or an approver
  12  stopped: braked, replaced by a newer change, or waited too long

Examples:

  # Only ever the release that this pipeline staged
  sigillum release await mytool --role "$ROLE"

  # Give the notary two hours
  sigillum release await mytool --role "$ROLE" --timeout 2h`

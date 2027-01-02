// Package sign is the release sign command, which adds the pipeline's signature to a
// staged release.
package sign

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
)

// SignOptions holds the release sign command's argument and flags. Backend settings such as
// --kms-region bind to the backends themselves.
type SignOptions struct {
	Product, Role  string
	Backend, KeyID string
}

// NewCmdSign returns the release sign command.
func NewCmdSign(p *props.Props) *setup.Command {
	opts := &SignOptions{}

	cmd := setup.Wrap("sign", &cobra.Command{
		Use:   "sign <product>",
		Short: "Add the pipeline's signature to a staged release",
		Long:  longHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Product = args[0]

			return RunSign(cmd, p, opts)
		},
	})

	cmd.Flags().StringVar(&opts.Role, "role", "", releasecmd.RoleUsage)
	signcmd.AddBackendFlags(cmd.Command, &opts.Backend, &opts.KeyID)
	releasecmd.AddFlags(cmd.Command, releasecmd.Repository, releasecmd.Staging, releasecmd.Root)

	return cmd
}

const longHelp = `Sign the staged change that could be published next, with the pipeline's key.

The key has to be one that the repository's signed files list for this product's
pipeline. An approver's key is refused, because an approver has to see what they
sign.

If staging holds several changes that could be next, none is signed. Name the one
you mean with --role. Running it again changes nothing.

Examples:

  sigillum release sign mytool --backend aws-kms --key-id alias/mytool-release

  # Only ever the change that this pipeline staged
  sigillum release sign mytool --role "$ROLE" --backend aws-kms --key-id alias/mytool-release`

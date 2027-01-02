// Package prepare is the root prepare command, which writes the unsigned files.
package prepare

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"
)

// PrepareOptions holds the root prepare command's flags.
type PrepareOptions struct {
	Plan      string
	Current   string
	First     bool
	Out       string
	RenewRoot bool
}

const (
	flagPlan    = "plan"
	flagCurrent = "current"
	flagFirst   = "first"
	flagOut     = "out"
)

// NewCmdPrepare returns the root prepare command.
func NewCmdPrepare(_ *props.Props) *setup.Command {
	opts := &PrepareOptions{}

	cmd := setup.Wrap("prepare", &cobra.Command{
		Use:   "prepare",
		Short: "Write the next root and top-level targets from a plan, unsigned",
		Long:  longHelp,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return RunPrepare(cmd, opts)
		},
	})

	fs := cmd.Flags()
	fs.StringVar(&opts.Plan, flagPlan, "", "YAML file that says who should be able to sign (required).")
	fs.StringVar(&opts.Current, flagCurrent, "", "Folder with a copy of the published root and top-level targets.")
	fs.BoolVar(&opts.First, flagFirst, false, "Write a repository's first files. Only when nothing is published.")
	fs.StringVar(&opts.Out, flagOut, "", "New folder to write, with a folder inside for each step (required).")
	fs.BoolVar(&opts.RenewRoot, "renew-root", false,
		"Write a new root even though the plan doesn't change it. A plan that changes nothing always renews both files.")

	_ = cmd.MarkFlagRequired(flagPlan)
	_ = cmd.MarkFlagRequired(flagOut)
	cmd.MarkFlagsOneRequired(flagCurrent, flagFirst)
	cmd.MarkFlagsMutuallyExclusive(flagCurrent, flagFirst)

	return cmd
}

const longHelp = `Work out what has to be signed to get from the files that are published to the
signers in a plan. Nothing is signed yet.

The plan says who should be able to sign once the change is finished. Compare it
with what is shown before anyone signs. Paths in it are relative to the plan.

  version: 1
  root:
    keys: [root-1.pub, root-2.pub, root-3.pub]
    needed: 2                     # the default
  targets:
    keys: [targets-1.pub, targets-2.pub]
    needed: 2                     # the default
  online: online.pub              # signs the snapshot and the timestamp
  products:
    - name: mytool
      notary: required            # the default; or joining, or none
      approvals: 1                # the default
      ci_key: mytool-ci.pub
      notary_key: notary.pub      # leave it out when notary is none
      approvers:
        - key: alice.pub
          replaces: [alice-old.pub]   # a file, or the old key's ID

Say what an approver's new key replaces. Otherwise the old key and the new one
count as two people until the old one is gone.

A product that the plan leaves out is retired, and its users get no more
updates.

Examples:

  # A new repository
  sigillum root prepare --plan plan.yaml --first --out ./signing

  # A change, or the yearly renewal
  sigillum root prepare --plan plan.yaml --current ./published --out ./signing`

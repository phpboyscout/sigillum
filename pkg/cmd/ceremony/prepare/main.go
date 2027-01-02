package prepare

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go/errors"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

// RunPrepare shows what the plan changes, then writes the folder to sign.
func RunPrepare(cmd *cobra.Command, opts *PrepareOptions) error {
	plan, err := ceremony.ReadPlan(opts.Plan)
	if err != nil {
		return err //nolint:wrapcheck // names the file already
	}

	var published *ceremony.State

	if !opts.First {
		if published, err = ceremony.ReadPublished(opts.Current); err != nil {
			return errors.Wrapf(err, "--%s", flagCurrent)
		}
	}

	steps, err := plan.Prepare(published, opts.RenewRoot, time.Now())
	if err != nil {
		return err //nolint:wrapcheck // names the product or the rule already
	}

	folder := ceremony.New(opts.Out, published, steps)

	if err := show(cmd.OutOrStdout(), plan, folder); err != nil {
		return err
	}

	if err := folder.Create(); err != nil {
		return errors.Wrapf(err, "--%s", flagOut)
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(),
		"Wrote %s. The top-level keys sign first, and then the root keys if there is a new root, each with:\n  sigillum root sign %s --key <file>\n", opts.Out, opts.Out)

	return errors.Wrap(err, "writing the summary")
}

func show(out io.Writer, plan *ceremony.Plan, folder *ceremony.Folder) error {
	screen, err := folder.Describe(plan.Names())
	if err != nil {
		return err //nolint:wrapcheck // names the step already
	}

	if folder.Published != nil {
		for _, note := range plan.Unmatched(*folder.Published) {
			screen += "Check the plan: " + note + "\n"
		}
	}

	_, err = fmt.Fprintln(out, screen)

	return errors.Wrap(err, "showing the changes")
}

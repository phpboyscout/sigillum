package check

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go/errors"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

// ErrUnfinished is returned for a folder that still needs signatures.
var ErrUnfinished = errors.NewSentinel("sigillum.root.unfinished", "the folder still needs signatures")

// RunCheck reports what the folder holds and what it still needs.
func RunCheck(cmd *cobra.Command, path string) error {
	folder, err := ceremony.Open(path)
	if err != nil {
		return err //nolint:wrapcheck // names the file already
	}

	files, err := folder.Check(time.Now())
	if err != nil {
		return err //nolint:wrapcheck // names the step already
	}

	screen, err := folder.Describe(nil)
	if err != nil {
		return err //nolint:wrapcheck // names the step already
	}

	if _, err := fmt.Fprintln(cmd.OutOrStdout(), screen); err != nil {
		return errors.Wrap(err, "showing the changes")
	}

	finished := true

	for _, file := range files {
		if err := show(cmd.OutOrStdout(), file); err != nil {
			return errors.Wrap(err, "showing the signatures")
		}

		finished = finished && file.Complete()
	}

	if !finished {
		return ErrUnfinished
	}

	_, err = fmt.Fprintln(cmd.OutOrStdout(), "Finished. Every file has the signatures it needs.")

	return errors.Wrap(err, "writing the summary")
}

func show(out io.Writer, file ceremony.File) error {
	for _, need := range file.Needs {
		if _, err := fmt.Fprintf(out, "%s %s: %d of the %d signatures that root %d asks for\n",
			ceremony.StepName(file.Step), file.Role, min(len(need.Signed), need.Needed), need.Needed, need.By); err != nil {
			return err //nolint:wrapcheck // the caller wraps it
		}

		for _, group := range []struct {
			says string
			ids  []string
		}{{"signed", need.Signed}, {"not signed", need.Missing}} {
			for _, id := range group.ids {
				if _, err := fmt.Fprintf(out, "  %s: %s\n", group.says, id); err != nil {
					return err //nolint:wrapcheck // the caller wraps it
				}
			}
		}
	}

	return nil
}

package sign

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
	"gitlab.com/phpboyscout/sigillum/internal/passphrase"
)

// RunSign shows what the folder changes, asks for the key's passphrase, and signs.
func RunSign(cmd *cobra.Command, ask passphrase.Asker, path, keyPath string) error {
	folder, err := ceremony.Open(path)
	if err != nil {
		return err //nolint:wrapcheck // names the file already
	}

	// Nobody should type a passphrase for files that can't be signed.
	if _, err := folder.Check(time.Now()); err != nil {
		return err //nolint:wrapcheck // names the step already
	}

	screen, err := folder.Describe(nil)
	if err != nil {
		return err //nolint:wrapcheck // names the step already
	}

	if _, err := fmt.Fprintln(cmd.OutOrStdout(), screen); err != nil {
		return errors.Wrap(err, "showing the changes")
	}

	key, err := local.NewSigner(cmd.Context(), keyPath, local.WithPassphrase(func(_ context.Context, path string) ([]byte, error) {
		return ask("Passphrase for " + path + ": ")
	}))
	if err != nil {
		return errors.Wrapf(err, "--%s", flagKey)
	}

	result, err := folder.Sign(key, time.Now())
	if err != nil {
		return err //nolint:wrapcheck // names the step or the key already
	}

	return report(cmd, result)
}

func report(cmd *cobra.Command, result ceremony.Result) error {
	out := cmd.OutOrStdout()

	for _, group := range []struct {
		says  string
		files []ceremony.File
	}{
		{"Signed", result.Signed},
		{"Signed before by this key:", result.Already},
		{"Not signed yet, because its targets need more signatures first:", result.Waiting},
	} {
		for _, file := range group.files {
			if _, err := fmt.Fprintf(out, "%s %s in %s\n", group.says, file.Role, ceremony.StepName(file.Step)); err != nil {
				return errors.Wrap(err, "writing the summary")
			}
		}
	}

	if len(result.Waiting) > 0 {
		return errors.New("run this again with the same key once the top-level keys have signed")
	}

	return nil
}

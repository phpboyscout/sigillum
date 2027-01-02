// Package stage is the release stage command, which uploads a release for signing.
package stage

import (
	"strings"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
)

// StageOptions holds the release stage command's arguments and flags.
type StageOptions struct {
	Product, Version string

	Dir       string
	Checksums string
	Commit    string
	Channel   string
}

// NewCmdStage returns the release stage command.
func NewCmdStage(p *props.Props) *setup.Command {
	opts := &StageOptions{}

	cmd := setup.Wrap("stage", &cobra.Command{
		Use:   "stage <product> <version>",
		Short: "Upload a release's archives, and the file that lists them, for signing",
		Long:  longHelp,
		Args:  cobra.ExactArgs(2), //nolint:mnd // the product and the version
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.Product, opts.Version = args[0], strings.TrimPrefix(args[1], "v")

			return RunStage(cmd, p, opts)
		},
	})

	fs := cmd.Flags()
	fs.StringVar(&opts.Dir, "dir", "dist", "Folder with the archives and their checksums file.")
	fs.StringVar(&opts.Checksums, "checksums", "checksums.txt", "Name of the checksums file in that folder.")
	fs.StringVar(&opts.Commit, "commit", "", "Full ID of the commit the release was built from (required).")
	fs.StringVar(&opts.Channel, "channel", "stable", "Channel to release on. Each has its own newest version.")
	releasecmd.AddFlags(cmd.Command, releasecmd.Repository, releasecmd.Staging, releasecmd.Root)

	_ = cmd.MarkFlagRequired("commit")

	return cmd
}

const longHelp = `Work out the product's next role, which is the signed file that lists every
release, and upload it to staging with the archives. Nothing is signed or
published yet.

The archives are those in the checksums file whose names end in a platform, such
as mytool_linux_amd64.tar.gz or mytool_Darwin_arm64.zip. Each is checked against
that file. Other files in it are left out, and named.

Running it again for the same release uploads only what is missing.

Examples:

  sigillum release stage mytool "$VERSION" --dir dist --commit "$CI_COMMIT_SHA" \
    --repository s3://my-tuf?region=eu-west-1 --staging s3://my-staging?region=eu-west-1 \
    --root root.json

  # With no notary, staging can be a folder that one job passes to the next
  sigillum release stage mytool 1.4.0 --commit "$CI_COMMIT_SHA" --staging ./staging`

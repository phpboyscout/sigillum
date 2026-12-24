package revoke

import (
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
)

// RevokeOptions holds the revoke command's flags.
type RevokeOptions struct {
	Backend           string
	KeyID             string
	Tool              string
	Previous          string
	First             bool
	KeyFiles          []string
	BuildFiles        []string
	Builds            []string
	HostVersions      []string
	Since             string
	PreviousAuthority string
	PreviousTool      string
	OutputDir         string
	Force             bool

	interactive func(in io.Reader, out io.Writer) bool
}

// NewCmdRevoke returns the revoke command. It is kept off the MCP tool surface:
// a revoke is permanent, and is always a person's act (spec 0009 D4, D8).
func NewCmdRevoke(p *props.Props) *setup.Command {
	return newCmd(p, onTerminal)
}

func newCmd(p *props.Props, interactive func(io.Reader, io.Writer) bool) *setup.Command {
	opts := &RevokeOptions{interactive: interactive}

	cmd := setup.Wrap("revoke", &cobra.Command{
		Use:   "revoke",
		Short: "Issue a signed revocation list for a tool's plugins",
		Long:  longHelp,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunRevoke(cmd, p, opts, args)
		},
	})

	fs := cmd.Flags()
	fs.StringVar(&opts.Tool, flagTool, "",
		"Name of the tool whose plugins are revoked (required). You type it again to sign.")
	fs.StringVar(&opts.Previous, flagPrevious, "",
		"The tool's last revocations.json; its .minisig must sit beside it. Everything in it is carried over.")
	fs.BoolVar(&opts.First, flagFirst, false,
		"Issue the tool's first list. Only for a tool that has never published one.")
	fs.StringArrayVar(&opts.KeyFiles, flagKeyFile, nil,
		"OpenPGP public key file of a plugin signing key to revoke. Every plugin it signed stops. Repeatable.")
	fs.StringArrayVar(&opts.BuildFiles, flagBuildFile, nil,
		"Published plugin executable to revoke, not an archive. Give one for every platform. Repeatable.")
	fs.StringArrayVar(&opts.Builds, flagBuild, nil,
		"Digest of a plugin executable to revoke, as sha256:<hex>, when the file has gone. Repeatable.")
	fs.StringArrayVar(&opts.HostVersions, flagHostVersion, nil,
		"Version of the tool that must not run plugins. Repeatable.")
	fs.StringVar(&opts.Since, flagSince, "",
		"RFC 3339 time to show users for everything new in this list. Defaults to now. It has no other effect.")
	fs.StringVar(&opts.PreviousAuthority, flagPreviousAuthority, "",
		"Minisign public key that signed --previous, when the tool's authority key has changed.")
	fs.StringVar(&opts.PreviousTool, flagPreviousTool, "",
		"Name that --previous gives the tool, when the tool has been renamed.")
	fs.StringVar(&opts.OutputDir, "output-dir", ".",
		"Directory to write revocations.json and revocations.json.minisig into. Created if missing.")
	fs.BoolVar(&opts.Force, "force", false,
		"Overwrite existing revocations.json and revocations.json.minisig.")

	signcmd.AddBackendFlags(cmd.Command, &opts.Backend, &opts.KeyID)

	_ = cmd.MarkFlagRequired(flagTool)
	cmd.MarkFlagsOneRequired(flagPrevious, flagFirst)
	cmd.MarkFlagsMutuallyExclusive(flagPrevious, flagFirst)
	cmd.MarkFlagsMutuallyExclusive(flagPreviousAuthority, flagFirst)
	cmd.MarkFlagsMutuallyExclusive(flagPreviousTool, flagFirst)

	return setup.ExcludeFromMCP(cmd)
}

// onTerminal reports whether a person can both see the question and answer it.
func onTerminal(in io.Reader, out io.Writer) bool {
	inFile, inOK := in.(*os.File)
	outFile, outOK := out.(*os.File)

	return inOK && outOK && term.IsTerminal(int(inFile.Fd())) && term.IsTerminal(int(outFile.Fd()))
}

const (
	flagTool              = "tool"
	flagPrevious          = "previous"
	flagFirst             = "first"
	flagKeyFile           = "key-file"
	flagBuildFile         = "build-file"
	flagBuild             = "build"
	flagHostVersion       = "host-version"
	flagSince             = "since"
	flagPreviousAuthority = "previous-authority"
	flagPreviousTool      = "previous-tool"
)

const longHelp = `Write revocations.json and its minisign signature, revocations.json.minisig,
signed by a tool's plugin revocation authority. Installed copies of the tool
that read the list stop trusting the plugin signing keys, plugin builds and
tool versions it names.

A revoke can't be undone. The command shows what will change, and signs only
when you type the tool's name. It needs a terminal, and no flag skips the
question.

Pass the tool's last list as --previous. Everything in it is carried over, and
the new list takes the next epoch. Use the latest list there is: the command
can't tell that an older one is out of date. --first starts a tool that has
never published a list, and may revoke nothing.

The authority key must be Ed25519, held by any signing backend. Its public key
is shown before you sign; check it against the one the tool was built with.

Examples:

  # The first list, before the first plugin ships. It revokes nothing
  sigillum revoke --tool mytool --first \
      --backend local --key-id ./authority.pem --output-dir ./out

  # One bad plugin release, on both platforms it was published for
  sigillum revoke --tool mytool --previous ./revocations.json \
      --build-file ./linux_amd64/mytool-plugin-aws \
      --build-file ./darwin_arm64/mytool-plugin-aws \
      --backend local --key-id ./authority.pem --output-dir ./out

  # A stolen plugin signing key
  sigillum revoke --tool mytool --previous ./revocations.json \
      --key-file ./old-plugin-key.asc \
      --backend local --key-id ./authority.pem --output-dir ./out`

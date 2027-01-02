// Package ceremony is the root command group: what the holders of a TUF repository's
// offline keys run (sigillum spec 0010 D9). It isn't called root because that package
// is the tool's own root command.
package ceremony

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony/check"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony/key"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony/prepare"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony/sign"
)

// NewCmdCeremony returns the root command group. None of it is offered to agents
// (spec 0010 D11), and none of it uses the network, so it skips the update check.
func NewCmdCeremony(p *props.Props) *setup.Command {
	cmd := setup.Wrap("root", &cobra.Command{
		Use:   "root",
		Short: "Say who may sign releases, with a TUF repository's offline keys",
		Long:  longHelp,
		RunE:  setup.GroupRunE,
	})

	for _, sub := range []*setup.Command{key.NewCmdKey(p), prepare.NewCmdPrepare(p), sign.NewCmdSign(p), check.NewCmdCheck(p)} {
		setup.MarkSkipUpdateCheck(sub.Command)
		cmd.Register(setup.ExcludeFromMCP(sub))
	}

	setup.MarkSkipUpdateCheck(cmd.Command)

	return setup.ExcludeFromMCP(cmd)
}

const longHelp = `Commands for the people who hold the offline keys of a TUF repository. Those keys
sign two files: the root, and the top-level targets, which list who may sign
each product's releases.

Run them on a machine with no network. They never open a connection.

A change can take two steps. The first adds a new key and keeps the old one, so
that releases which are already out stay valid. The second removes the old key.
Sign both at one ceremony, and publish the second once every product has moved.`

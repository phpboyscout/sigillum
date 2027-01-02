// Package release is the release command group, which puts a product's releases through
// a TUF repository (sigillum spec 0010).
package release

import (
	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/await"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/publish"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/refresh"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/sign"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/stage"
	"gitlab.com/phpboyscout/sigillum/pkg/cmd/release/status"
)

// NewCmdRelease returns the release command group. None of it is offered to agents
// (spec 0010 D11).
func NewCmdRelease(p *props.Props) *setup.Command {
	cmd := setup.Wrap("release", &cobra.Command{
		Use:   "release",
		Short: "Publish releases through a TUF repository",
		Long:  longHelp,
		RunE:  setup.GroupRunE,
	})

	for _, sub := range []*setup.Command{
		stage.NewCmdStage(p), sign.NewCmdSign(p), await.NewCmdAwait(p), publish.NewCmdPublish(p), refresh.NewCmdRefresh(p), status.NewCmdStatus(p),
	} {
		cmd.Register(setup.ExcludeFromMCP(sub))
	}

	return setup.ExcludeFromMCP(cmd)
}

const longHelp = `Commands that a release pipeline runs to publish through a TUF repository.

Who may sign each product comes from the repository's signed files, never from a
flag or a setting. To change that, see sigillum root.`

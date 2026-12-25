package root_test

import (
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go-tool-base/pkg/version"

	"gitlab.com/phpboyscout/sigillum/pkg/cmd/root"
)

// The generator writes the binary's description from the manifest, and leaves
// the site's alone, so the site's copy can fall behind.
func TestTheDescriptionIsTheSameEverywhere(t *testing.T) {
	t.Parallel()

	_, p, err := root.NewCmdRoot(version.Info{})
	require.NoError(t, err)

	manifest, err := os.ReadFile("../../../.gtb/manifest.yaml")
	require.NoError(t, err)
	assert.Contains(t, string(manifest), "\n  description: "+p.Tool.Description+"\n")

	site, err := os.ReadFile("../../../zensical.toml")
	require.NoError(t, err)
	assert.Contains(t, string(site), "\nsite_description = "+strconv.Quote(p.Tool.Description)+"\n")
}

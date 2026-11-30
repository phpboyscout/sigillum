package root_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go-tool-base/pkg/version"

	"gitlab.com/phpboyscout/sigillum/pkg/cmd/root"
)

// sigillum signs the estate's releases, so its own self-update must refuse an
// unsigned release and trust only the key compiled into it.
func TestSelfUpdateRequiresASignatureFromTheEmbeddedKey(t *testing.T) {
	t.Parallel()

	_, p, err := root.NewCmdRoot(version.Info{})
	require.NoError(t, err)

	require.NotNil(t, p.Tool.Signing.RequireSignature)
	assert.True(t, *p.Tool.Signing.RequireSignature)
	assert.Equal(t, "embedded", p.Tool.Signing.KeySource)
}

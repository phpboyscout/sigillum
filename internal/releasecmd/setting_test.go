package releasecmd_test

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go/config"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/signtest"
)

// The setting picks which bucket a release goes to, so the order is a promise.
func TestAFlagBeatsTheVariableAndTheVariableBeatsTheConfig(t *testing.T) {
	yaml := "release:\n  root: config\n  buckets:\n    repository: config\n    staging: config\n"
	store, err := config.NewStore(t.Context(), config.WithReaders(config.NamedSource{Name: "user", Content: []byte(yaml)}))
	require.NoError(t, err)

	for _, setting := range []releasecmd.Setting{releasecmd.Repository, releasecmd.Staging, releasecmd.Root} {
		t.Run(setting.Flag, func(t *testing.T) {
			p := signtest.Props()
			p.Config = store

			cmd := &cobra.Command{}
			releasecmd.AddFlags(cmd, setting)

			value := func() string {
				got, err := setting.Value(p, cmd)
				require.NoError(t, err)

				return got
			}

			t.Setenv(setting.Variable(), "variable")
			require.NoError(t, cmd.Flags().Set(setting.Flag, "flag"))
			assert.Equal(t, "flag", value())

			require.NoError(t, cmd.Flags().Set(setting.Flag, ""))
			assert.Equal(t, "variable", value())

			t.Setenv(setting.Variable(), "")
			assert.Equal(t, "config", value())

			p.Config = nil
			_, err := setting.Value(p, cmd)
			require.ErrorIs(t, err, releasecmd.ErrSetting)
			require.ErrorContains(t, err, setting.Variable())
		})
	}
}

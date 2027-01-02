package ceremony_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go-tool-base/pkg/setup"

	"gitlab.com/phpboyscout/sigillum/pkg/cmd/ceremony"
)

// An offline machine has nowhere to ask for an update, and agents never hold a ceremony.
func TestTheGroupStaysOffTheNetworkAndMCP(t *testing.T) {
	t.Parallel()

	group := ceremony.NewCmdCeremony(&props.Props{})
	require.Equal(t, "root", group.Name())
	require.Len(t, group.Commands(), 4)

	for _, cmd := range append(group.Commands(), group.Command) {
		assert.Contains(t, cmd.Annotations, setup.SkipUpdateCheckAnnotation, cmd.Name())
		assert.Equal(t, setup.MCPExposureExcluded, setup.MCPExposureOf(cmd), cmd.Name())
	}
}

// go-tool-base links net/http into every command, so its packages are listed by name.
func TestNoCommandImportsTheNetwork(t *testing.T) {
	t.Parallel()

	const (
		module    = "gitlab.com/phpboyscout/sigillum/"
		framework = "gitlab.com/phpboyscout/go-tool-base/"
	)

	commands := goList(t, "{{.ImportPath}}", "./...")
	require.Len(t, commands, 5, "the group and its four commands")

	for _, command := range commands {
		for _, imported := range goList(t, `{{join .Imports "\n"}}`, command) {
			if strings.HasPrefix(imported, framework) {
				assert.Contains(t, []string{framework + "pkg/props", framework + "pkg/setup"}, imported, command)
			} else if !strings.HasPrefix(imported, module+"pkg/cmd/ceremony/") {
				assert.NotEqual(t, "net", imported, command)
				assert.NotContains(t, goList(t, "{{.ImportPath}}", "-deps", imported), "net/http", "%s imports %s", command, imported)
			}
		}
	}
}

func goList(t *testing.T, format string, args ...string) []string {
	t.Helper()

	out, err := exec.Command("go", append([]string{"list", "-f", format}, args...)...).Output()
	require.NoError(t, err)

	return strings.Fields(string(out))
}

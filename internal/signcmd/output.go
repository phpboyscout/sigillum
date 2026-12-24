package signcmd

import (
	"gitlab.com/phpboyscout/sigillum/internal/opdest"
	"gitlab.com/phpboyscout/sigillum/internal/opfile"
)

// RefuseOutputOverKey refuses an output that is the private key itself, which
// the local backend names by path, or another file the command reads. A link to
// one counts.
func RefuseOutputOverKey(output, keyID string, others ...opdest.Input) error {
	inputs := append([]opdest.Input{{Flag: "--" + flagKeyID, Path: keyID}}, others...)

	return opdest.CheckResolvedNotInput(opfile.OS(), output, inputs...) //nolint:wrapcheck // names the flags already
}

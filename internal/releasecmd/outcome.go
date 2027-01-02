package releasecmd

import (
	"gitlab.com/phpboyscout/go/errorhandling"
	"gitlab.com/phpboyscout/go/errors"
)

// The exit codes that tell a pipeline what happened (spec 0010 D12).
const (
	ExitWaiting = 11
	ExitStopped = 12
)

var (
	// ErrWaiting is returned when time runs out and a signature is still missing.
	ErrWaiting = errors.NewSentinel("sigillum.releasecmd.waiting", "out of time, and it still isn't signed")

	// ErrStopped is returned for a change that can't be published any more.
	ErrStopped = errors.NewSentinel("sigillum.releasecmd.stopped", "the change can't be published any more")
)

// Waiting is ErrWaiting, with its exit code.
func Waiting(why string) error {
	return errorhandling.WithExitCode(errors.Wrap(ErrWaiting, why), ExitWaiting)
}

// Stopped is ErrStopped, with its exit code.
func Stopped(why string) error {
	return errorhandling.WithExitCode(errors.Wrap(ErrStopped, why), ExitStopped)
}

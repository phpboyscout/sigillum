package releasecmd

import (
	"gitlab.com/phpboyscout/go/errorhandling"
	"gitlab.com/phpboyscout/go/errors"
)

// The exit codes that tell a pipeline what happened (spec 0010 D12).
const (
	ExitRefused = 10
	ExitWaiting = 11
	ExitStopped = 12
)

var (
	// ErrRefused is returned for a change that the notary refused.
	ErrRefused = errors.NewSentinel("sigillum.releasecmd.refused", "the notary refused it")

	// ErrWaiting is returned when time runs out before the change is published.
	ErrWaiting = errors.NewSentinel("sigillum.releasecmd.waiting", "out of time, and it still isn't published")

	// ErrStopped is returned for a change that can't be published any more.
	ErrStopped = errors.NewSentinel("sigillum.releasecmd.stopped", "the change can't be published any more")
)

// Refused is ErrRefused, with its exit code.
func Refused(why string) error {
	return errorhandling.WithExitCode(errors.Wrap(ErrRefused, why), ExitRefused)
}

// Waiting is ErrWaiting, with its exit code.
func Waiting(why string) error {
	return errorhandling.WithExitCode(errors.Wrap(ErrWaiting, why), ExitWaiting)
}

// Stopped is ErrStopped, with its exit code.
func Stopped(why string) error {
	return errorhandling.WithExitCode(errors.Wrap(ErrStopped, why), ExitStopped)
}

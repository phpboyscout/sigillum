package signtest

import (
	"bytes"
	"sync"
)

// Running is a command that waits for something the test does.
type Running struct {
	out     bytes.Buffer
	err     error
	once    sync.Once
	started chan struct{}
	done    chan struct{}
}

// NewRunning is the command's output too, so it exists before the command does.
func NewRunning() *Running {
	return &Running{started: make(chan struct{}), done: make(chan struct{})}
}

// Write implements io.Writer.
func (r *Running) Write(p []byte) (int, error) {
	defer r.once.Do(func() { close(r.started) })

	return r.out.Write(p)
}

// Start runs the command until it first says something, or ends.
func (r *Running) Start(command func() error) {
	go func() {
		defer close(r.done)

		r.err = command()
	}()

	select {
	case <-r.started:
	case <-r.done:
	}
}

// Wait returns what the command said, once it ends.
func (r *Running) Wait() (string, error) {
	<-r.done

	return r.out.String(), r.err
}

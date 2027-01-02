package ceremony

import (
	"fmt"
	"strings"
	"time"
)

// Describe says what each step changes, what has to be true before it's published, and
// what its choices cost. A person reads it before they sign.
func (f *Folder) Describe(names Names) (string, error) {
	var out strings.Builder

	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }

	err := f.each(func(i int, before, after State) error {
		line("Step %d of %d, in %s", i+1, len(f.Steps), StepName(i))

		if f.Steps[i].Root != nil {
			fingerprint, err := Fingerprint(after.Root)
			if err != nil {
				return err
			}

			line("  Root %d, until %s. Its fingerprint:", after.Root.Signed.Version, after.Root.Signed.Expires.Format(time.DateOnly))
			line("    %s", grouped(fingerprint))
		}

		line("  Top-level targets %d, until %s", after.Targets.Signed.Version, after.Targets.Signed.Expires.Format(time.DateOnly))

		changes := Changes(before, after, names)
		if len(changes) == 0 {
			changes = []string{"Nobody is added or removed."}
		}

		for _, change := range changes {
			line("  %s", change)
		}

		for _, condition := range Before(before, after) {
			line("  Before you publish this step: %s", condition)
		}

		line("")

		return nil
	})
	if err != nil {
		return "", err
	}

	for _, warning := range Warnings(f.last()) {
		line("Warning: %s", warning)
	}

	return out.String(), nil
}

// last is what is in force once every step is published.
func (f *Folder) last() State {
	var last State

	_ = f.each(func(_ int, _, after State) error {
		last = after

		return nil
	})

	return last
}

const groupLength = 4

// grouped splits a fingerprint up, so that it can be read aloud.
func grouped(fingerprint string) string {
	var groups []string
	for ; len(fingerprint) > groupLength; fingerprint = fingerprint[groupLength:] {
		groups = append(groups, fingerprint[:groupLength])
	}

	return strings.Join(append(groups, fingerprint), " ")
}

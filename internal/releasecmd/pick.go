package releasecmd

import (
	"context"
	"strings"
	"time"

	"gitlab.com/phpboyscout/go/errors"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

// ErrChange is returned when staging doesn't hold one change that could be published next.
var ErrChange = errors.NewSentinel("sigillum.releasecmd.change", "can't tell which change is meant")

// RoleUsage describes the --role flag.
const RoleUsage = "Hash of the role that is meant, as release stage prints it. Needed when staging holds several."

// Could reports whether change could be published next.
func Could(change staging.Change, product nextrole.Product, now time.Time) bool {
	published := int64(0)
	if product.Role != nil {
		published = product.Role.Signed.Version
	}

	return change.Role.Signed.Version == published+1 && change.Role.Signed.Expires.After(now)
}

// Pick finds the change that is meant. It never guesses by time, because another pipeline may
// have staged the newest.
func Pick(ctx context.Context, store *staging.Store, product nextrole.Product, hash string, now time.Time) (staging.Change, error) {
	if hash != "" {
		change, err := store.Change(ctx, product.Layout.Product, hash)
		if err != nil {
			return staging.Change{}, errors.Wrap(err, "--role")
		}

		if !Could(change, product, now) {
			return staging.Change{}, errors.Wrapf(ErrChange, "%s has expired, or doesn't follow what is published", hash)
		}

		return change, nil
	}

	changes, err := store.Changes(ctx, product.Layout.Product)
	if err != nil {
		return staging.Change{}, errors.Wrap(err, "reading staging")
	}

	var next []staging.Change

	for _, change := range changes {
		if Could(change, product, now) {
			next = append(next, change)
		}
	}

	switch len(next) {
	case 0:
		return staging.Change{}, errors.Wrapf(ErrChange, "staging has nothing of %s that could be published next", product.Layout.Product)
	case 1:
		return next[0], nil
	default:
		return staging.Change{}, errors.WithHint(errors.Wrapf(ErrChange, "staging has %d: %s", len(next), list(next)),
			"Pick one with --role. release stage printed the hash of each.")
	}
}

func list(changes []staging.Change) string {
	out := make([]string, 0, len(changes))
	for _, change := range changes {
		out = append(out, change.Hash)
	}

	return strings.Join(out, ", ")
}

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

// Could reports whether change could be published next. Its number has to be free, or used by a
// publication of the same change that never finished.
func Could(change staging.Change, product nextrole.Product, now time.Time) bool {
	published := int64(0)
	if product.Role != nil {
		published = product.Role.Signed.Version
	}

	version := change.Role.Signed.Version

	free := version == product.Number || product.Unfinished[version] == change.Hash

	return version > published && free && change.Role.Signed.Expires.After(now)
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

// PickOrPublished finds the change that a job has to publish or wait for, and reports true if it is
// published already. That is only ever reported for a change named by hash, because without one
// it may be another pipeline's. A named change may no longer be next: StillNext says so.
func PickOrPublished(
	ctx context.Context, store *staging.Store, product nextrole.Product, hash string, now time.Time,
) (staging.Change, bool, error) {
	published := ""

	if product.Role != nil {
		var err error
		if published, err = staging.Name(product.Role); err != nil {
			return staging.Change{}, false, errors.Wrap(err, "naming what is published")
		}
	}

	switch hash {
	case "":
		change, err := Pick(ctx, store, product, "", now)
		if errors.Is(err, ErrChange) && published != "" {
			err = errors.WithHintf(err, "The published role is %s. If it is your release, pass that as --role.", published)
		}

		return change, false, err
	case published:
		return staging.Change{Product: product.Layout.Product, Hash: published, Role: product.Role}, true, nil
	default:
		change, err := store.Change(ctx, product.Layout.Product, hash)

		return change, false, errors.Wrap(err, "--role")
	}
}

// StillNext returns ErrStopped for a change that can't be published any more.
func StillNext(product nextrole.Product, change staging.Change, now time.Time) error {
	if Could(change, product, now) {
		return nil
	}

	if !change.Role.Signed.Expires.After(now) {
		return Stopped("it has expired")
	}

	if product.Role != nil && change.Role.Signed.Version < product.Role.Signed.Version {
		return Stopped("a newer release is already published")
	}

	return Stopped("another release has taken its number, so stage it again")
}

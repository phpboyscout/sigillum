package await

import (
	"context"
	"crypto"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/internal/termtext"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

var (
	// ErrNoNotary is returned for a product that no notary publishes.
	ErrNoNotary = errors.NewSentinel("sigillum.release.await.no_notary", "no notary publishes that product")

	// ErrOutcome is returned when what is published about the change can't be trusted.
	ErrOutcome = errors.NewSentinel("sigillum.release.await.outcome", "the repository has an outcome that the notary didn't write for this change")
)

// RunAwait polls, because the notary has no way to call a pipeline back.
func RunAwait(cmd *cobra.Command, p *props.Props, opts *AwaitOptions) error {
	ctx := cmd.Context()

	live, err := releasecmd.Connect(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer live.Close()

	product, err := live.Product(ctx, opts.Product)
	if err != nil {
		return err //nolint:wrapcheck // names the product already
	}

	if product.Layout.Policy.Notary == tuf.NotaryNone {
		return errors.WithHint(errors.Wrap(ErrNoNotary, opts.Product), "Use release publish instead.")
	}

	bucket, _, err := releasecmd.Staging.Open(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer func() { _ = bucket.Close() }()

	change, done, err := releasecmd.PickOrPublished(ctx, staging.New(bucket), product, opts.Role, time.Now())
	if err != nil {
		return err //nolint:wrapcheck // says what staging holds
	}

	if !done {
		if err := wait(cmd, live, change, opts); err != nil {
			return err
		}
	}

	return say(cmd, "Published", change)
}

// wait returns nil once the change is published. It looks before it says that it is waiting,
// because the notary may have decided already.
func wait(cmd *cobra.Command, live *releasecmd.Live, change staging.Change, opts *AwaitOptions) error {
	ctx := cmd.Context()

	deadline := time.NewTimer(opts.Timeout)
	defer deadline.Stop()

	poll := time.NewTicker(opts.Poll)
	defer poll.Stop()

	for first := true; ; first = false {
		done, err := look(ctx, live, change)
		if done || err != nil {
			return err
		}

		if first {
			if err := say(cmd, "Waiting for the notary to publish", change); err != nil {
				return err
			}
		}

		select {
		case <-ctx.Done():
			return errors.Wrap(ctx.Err(), "waiting for the notary")
		case <-deadline.C:
			return releasecmd.Waiting("the notary or an approver hasn't finished") //nolint:wrapcheck // carries the exit code
		case <-poll.C:
		}
	}
}

// look reads the outcome before it asks whether the change could still be published, because
// the notary says why and the version number doesn't.
func look(ctx context.Context, live *releasecmd.Live, change staging.Change) (bool, error) {
	product, err := live.Product(ctx, change.Product)
	if err != nil {
		return false, err //nolint:wrapcheck // names the product already
	}

	if product.Role != nil {
		hash, err := staging.Name(product.Role)
		if err != nil {
			return false, errors.Wrap(err, "naming what is published")
		}

		if hash == change.Hash {
			return true, nil
		}
	}

	sealed, err := live.Outcome(ctx, change.Hash)
	if err != nil {
		return false, err //nolint:wrapcheck // names the file already
	}

	if sealed != nil {
		return false, stopped(sealed, product, change)
	}

	return false, releasecmd.StillNext(product, change, time.Now()) //nolint:wrapcheck // carries the exit code
}

// stopped is the notary's outcome as an error.
func stopped(sealed []byte, product nextrole.Product, change staging.Change) error {
	keys, err := notaryKeys(product)
	if err != nil {
		return err
	}

	outcome, _, err := countersign.Open[countersign.Outcome](sealed, keys)
	if err != nil {
		return errors.Wrapf(ErrOutcome, "%s", err)
	}

	if outcome.Product != change.Product || outcome.Role != change.Hash {
		return errors.Wrapf(ErrOutcome, "it is about another change of %s", outcome.Product)
	}

	why := termtext.Line(outcome.Reason)

	if outcome.Result == countersign.Refused {
		return releasecmd.Refused(why) //nolint:wrapcheck // carries the exit code
	}

	return releasecmd.Stopped(string(outcome.Result) + ": " + why) //nolint:wrapcheck // carries the exit code
}

func notaryKeys(product nextrole.Product) (map[string]crypto.PublicKey, error) {
	keys := map[string]crypto.PublicKey{}

	for _, id := range product.Layout.Policy.Required[tuf.NotarySigner] {
		key := product.Targets.Signed.Delegations.Keys[id]
		if key == nil {
			continue // another of the notary's keys may still do
		}

		public, err := key.ToPublicKey()
		if err != nil {
			return nil, errors.Wrap(err, "the notary's key")
		}

		keys[id] = public
	}

	return keys, nil
}

func say(cmd *cobra.Command, what string, change staging.Change) error {
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n  Role  %s\n", what, change.Product, change.Hash)

	return errors.Wrap(err, "writing the summary")
}

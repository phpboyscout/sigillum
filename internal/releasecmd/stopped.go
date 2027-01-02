package releasecmd

import (
	"crypto"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/internal/termtext"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

// ErrOutcome is returned when what is published about a change can't be trusted.
var ErrOutcome = errors.NewSentinel("sigillum.releasecmd.outcome",
	"the repository has an outcome that the notary didn't write for this change")

// OpenOutcome reads what Live.Outcome found. Its reason is safe to print.
func OpenOutcome(sealed []byte, product nextrole.Product, change staging.Change) (countersign.Outcome, error) {
	keys, err := notaryKeys(product)
	if err != nil {
		return countersign.Outcome{}, err
	}

	outcome, _, err := countersign.Open[countersign.Outcome](sealed, keys)
	if err != nil {
		return countersign.Outcome{}, errors.Wrapf(ErrOutcome, "%s", err)
	}

	if outcome.Product != change.Product || outcome.Role != change.Hash {
		return countersign.Outcome{}, errors.Wrapf(ErrOutcome, "it is about another change of %s", outcome.Product)
	}

	outcome.Reason = termtext.Line(outcome.Reason)

	return outcome, nil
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

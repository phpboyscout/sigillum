// Package releasestate works out where each product's releases have got to, for release status.
package releasestate

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

// Product is one product's state.
type Product struct {
	Name   string
	Policy tuf.Policy
	// Expires is zero before the first release.
	Expires time.Time
	// Newest has one version for each channel. Versions has them all, and Unchecked those that
	// are marked as not checked by a notary.
	Newest              []Newest
	Versions, Unchecked []string
	// Retiring is true while the published role is signed with a key that is being replaced, and
	// Joining until the notary that the product is getting has signed it.
	Retiring, Joining bool
	Waiting           []Change
}

// Newest is the newest version in a channel.
type Newest struct{ Channel, Version string }

// Change is a staged change that could be published next.
type Change struct {
	Hash string
	// Versions are those it adds.
	Versions []string
	// Missing are the signers it needs, and Approvals how many more approvers.
	Missing   []string
	Approvals int
	// Outcome says why the notary stopped it, and Problem why that can't be read. Both are
	// empty for a change that is still waiting.
	Outcome *countersign.Outcome
	Problem string
}

// Of reads one product's state. Store is nil for someone who can't read staging.
func Of(ctx context.Context, live *releasecmd.Live, store *staging.Store, product nextrole.Product, now time.Time) (Product, error) {
	policy := product.Layout.Policy
	state := Product{Name: product.Layout.Product, Policy: policy, Joining: product.Unchecked()}

	releases, err := product.Releases()
	if err != nil {
		return Product{}, errors.Wrap(err, state.Name)
	}

	state.list(releases)

	if product.Role != nil {
		state.Expires = product.Role.Signed.Expires
		state.Retiring = slices.ContainsFunc(policy.Retiring, signedBy(product.Role))
	}

	if store == nil {
		return state, nil
	}

	changes, err := store.Changes(ctx, state.Name)
	if err != nil {
		return Product{}, errors.Wrap(err, "reading staging")
	}

	for _, change := range changes {
		if !releasecmd.Could(change, product, now) {
			continue
		}

		waiting, err := look(ctx, live, store, product, change)
		if err != nil {
			return Product{}, errors.Wrap(err, state.Name)
		}

		waiting.Versions = without(waiting.Versions, state.Versions)
		state.Waiting = append(state.Waiting, waiting)
	}

	return state, nil
}

func (p *Product) list(releases []tuf.Release) {
	slices.SortStableFunc(releases, func(a, b tuf.Release) int { return tuf.CompareVersions(a.Version, b.Version) })

	newest := map[string]string{}

	for _, release := range releases {
		newest[release.Channel] = release.Version
		p.Versions = add(p.Versions, release.Version)

		if release.Notary == tuf.NotaryNone {
			p.Unchecked = add(p.Unchecked, release.Version)
		}
	}

	for channel, version := range newest {
		p.Newest = append(p.Newest, Newest{Channel: channel, Version: version})
	}

	slices.SortFunc(p.Newest, func(a, b Newest) int { return strings.Compare(a.Channel, b.Channel) })
}

func look(
	ctx context.Context, live *releasecmd.Live, store *staging.Store, product nextrole.Product, change staging.Change,
) (Change, error) {
	signed, err := store.Signed(ctx, product.Targets, change)
	if err != nil {
		return Change{}, errors.Wrap(err, "reading the signatures")
	}

	found := Change{Hash: change.Hash}
	found.Missing, found.Approvals = missing(product.Layout.Policy, signed)

	releases, err := nextrole.Product{Layout: product.Layout, Targets: product.Targets, Role: change.Role}.Releases()
	if err != nil {
		return Change{}, errors.Wrap(err, change.Hash)
	}

	for _, release := range releases {
		found.Versions = add(found.Versions, release.Version)
	}

	sealed, err := live.Outcome(ctx, change.Hash)
	if err != nil || sealed == nil {
		return found, errors.Wrap(err, "reading what the notary said")
	}

	outcome, err := releasecmd.OpenOutcome(sealed, product, change)
	if err != nil {
		found.Problem = err.Error()

		return found, nil //nolint:nilerr // it is shown with the change, and the others still matter
	}

	found.Outcome = &outcome

	return found, nil
}

// missing counts signatures that have been verified already.
func missing(policy tuf.Policy, role *staging.Role) ([]string, int) {
	var signers []string

	signed := func(keys []string) bool { return slices.ContainsFunc(policy.Active(keys), signedBy(role)) }

	for _, name := range policy.RequiredSigners() {
		if !signed(policy.Required[name]) {
			signers = append(signers, name)
		}
	}

	approvals := policy.Approvals

	for _, keys := range policy.Approvers {
		if signed(keys) {
			approvals--
		}
	}

	return signers, max(approvals, 0)
}

func signedBy(role *staging.Role) func(id string) bool {
	return func(id string) bool {
		return slices.ContainsFunc(role.Signatures, func(s metadata.Signature) bool { return s.KeyID == id })
	}
}

func add(versions []string, version string) []string {
	if slices.Contains(versions, version) {
		return versions
	}

	return slices.SortedFunc(slices.Values(append(versions, version)), tuf.CompareVersions)
}

func without(versions, published []string) []string {
	return slices.DeleteFunc(versions, func(v string) bool { return slices.Contains(published, v) })
}

// Until says how far off an expiry is. One in the past is in capitals, because every update
// has stopped.
func Until(expires, now time.Time) string {
	left := expires.Sub(now)
	if left <= 0 {
		return "EXPIRED " + span(-left) + " ago"
	}

	return "expires in " + span(left)
}

// Ago is how long ago something was signed.
func Ago(signed, now time.Time) string { return span(now.Sub(signed)) + " ago" }

func span(d time.Duration) string {
	const day = 24 * time.Hour

	switch {
	case d >= day:
		return count(int(d/day), "day")
	case d >= time.Hour:
		return count(int(d/time.Hour), "hour")
	case d >= time.Minute:
		return count(int(d/time.Minute), "minute")
	default:
		return "less than a minute"
	}
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}

	return fmt.Sprintf("%d %ss", n, what)
}

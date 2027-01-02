package ceremony

import (
	"maps"
	"slices"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
)

// Step is one pair of files to publish together. Root is nil when it doesn't change.
type Step struct {
	Root    *root
	Targets *targets
	Layouts []tuf.Layout
}

// Prepare works out the steps from what is published, which is nil for a repository's
// first files, to what the plan says. A new root goes in the first step.
func (p *Plan) Prepare(published *State, renewRoot bool, now time.Time) ([]Step, error) {
	var state State

	if published != nil {
		if err := checkShape(State{}, *published); err != nil {
			return nil, errors.Wrap(err, "what is published")
		}

		state = *published
		p.keys.add(state.Root.Signed.Keys)
		p.keys.add(state.Targets.Signed.Delegations.Keys)
	}

	steps, err := p.targetsSteps(state, now)
	if err != nil {
		return nil, err
	}

	root, err := p.newRoot(published, now)
	if err != nil {
		return nil, err
	}

	// A plan that changes nothing is a renewal of both files.
	unchanged := samePolicies(steps[0].Layouts, state.Layouts)
	if published == nil || renewRoot || unchanged || !sameRoles(root, published.Root) {
		steps[0].Root = root
	}

	return steps, checkSteps(state, steps)
}

func (p *Plan) targetsSteps(published State, now time.Time) ([]Step, error) {
	version := int64(0)
	if published.Targets != nil {
		version = published.Targets.Signed.Version
	}

	lists, err := p.lists(published.Layouts)
	if err != nil {
		return nil, err
	}

	steps := make([]Step, 0, len(lists))

	for _, layouts := range lists {
		version++

		targets, err := repo.NewTargets(version, p.keys.delegations(layouts), now)
		if err != nil {
			return nil, errors.Wrap(err, "building the top-level targets")
		}

		steps = append(steps, Step{Targets: targets, Layouts: layouts})
	}

	return steps, nil
}

func checkSteps(state State, steps []Step) error {
	for _, step := range steps {
		after := state.after(step)
		if err := checkShape(state, after); err != nil {
			return err
		}

		state = after
	}

	return nil
}

// after is what is in force once step is published.
func (s State) after(step Step) State {
	next := State(step)
	if next.Root == nil {
		next.Root = s.Root
	}

	return next
}

// newRoot leaves out the library's check of the targets role, which needs that role
// to be signed. Sign and Check make it.
func (p *Plan) newRoot(published *State, now time.Time) (*root, error) {
	root, err := repo.NewRoot(p.roles, repo.RootInput{}, now)
	if err != nil {
		return nil, errors.Wrap(err, "building the root")
	}

	if published != nil {
		root.Signed.Version = published.Root.Signed.Version + 1
	}

	return root, nil
}

// sameRoles compares two roots by who signs what.
func sameRoles(a, b *root) bool {
	return slices.Equal(describeRoot(a, nil), describeRoot(b, nil))
}

// lists gives the products of each step. Clients stop at the first listed product
// that has no role yet, so a step adds one new product at most, at the end.
func (p *Plan) lists(current []tuf.Layout) ([][]tuf.Layout, error) {
	var during, final, added []tuf.Layout

	for _, old := range current {
		i := slices.IndexFunc(p.products, func(product product) bool { return product.Product == old.Product })
		if i < 0 {
			continue
		}

		between, err := p.products[i].during(old.Policy)
		if err != nil {
			return nil, errors.Wrapf(ErrPlan, "product %q: %s", old.Product, err)
		}

		during = append(during, tuf.Layout{Product: old.Product, Policy: between})
		final = append(final, p.products[i].Layout)
	}

	for _, product := range p.products {
		if !slices.ContainsFunc(current, func(old tuf.Layout) bool { return old.Product == product.Product }) {
			added = append(added, product.Layout)
		}
	}

	if len(added) > 0 {
		during, final, added = append(during, added[0]), append(final, added[0]), added[1:]
	}

	var lists [][]tuf.Layout
	if !samePolicies(during, final) && !samePolicies(during, current) {
		lists = append(lists, during)
	}

	lists = append(lists, final)

	for _, next := range added {
		final = append(slices.Clone(final), next)
		lists = append(lists, final)
	}

	return lists, nil
}

func samePolicies(a, b []tuf.Layout) bool {
	return slices.EqualFunc(a, b, func(a, b tuf.Layout) bool {
		return a.Product == b.Product && slices.Equal(describePolicy(a.Policy, nil), describePolicy(b.Policy, nil))
	})
}

// during is the policy that holds while releases move from old to p's own. It keeps
// every old key, so each published role stays valid, and marks them as retiring.
func (p product) during(old tuf.Policy) (tuf.Policy, error) {
	policy := p.Policy
	policy.Required = map[string][]string{}
	policy.Approvals = min(old.Approvals, p.Policy.Approvals)

	if policy.Notary == tuf.NotaryRequired && old.Notary != tuf.NotaryRequired {
		policy.Notary = tuf.NotaryJoining
	}

	for name, keys := range p.Policy.Required {
		policy.Required[name] = union(keys, old.Required[name])
	}

	var err error
	if policy.Approvers, err = p.approversDuring(old); err != nil {
		return policy, err
	}

	wanted := p.Policy.KeyIDs()
	policy.Retiring = slices.DeleteFunc(policy.KeyIDs(), func(id string) bool { return slices.Contains(wanted, id) })

	return policy, errors.Wrap(policy.Validate(), "while its keys change")
}

// approversDuring puts a replacement with the key it replaces, so that the two
// never count as two people.
func (p product) approversDuring(old tuf.Policy) ([][]string, error) {
	var groups [][]string

	taken := make([]string, len(old.Approvers))

	for _, approver := range p.approvers {
		group := []string{approver.key}

		for i, keys := range old.Approvers {
			if !slices.ContainsFunc(append([]string{approver.key}, approver.replaces...), func(id string) bool { return slices.Contains(keys, id) }) {
				continue
			}

			if taken[i] != "" {
				return nil, errors.Newf("approver keys %s and %s both take over from the same approver", taken[i], approver.key)
			}

			taken[i] = approver.key
			group = union(group, keys)
		}

		groups = append(groups, group)
	}

	for i, keys := range old.Approvers {
		if taken[i] == "" {
			groups = append(groups, keys)
		}
	}

	return groups, nil
}

// Unmatched names each approver whose key replaces nothing that is published. That is
// right once the change is finished, and a mistake before it.
func (p *Plan) Unmatched(published State) []string {
	var out []string

	for _, product := range p.products {
		var old []string

		for _, layout := range published.Layouts {
			if layout.Product == product.Product {
				old = layout.Policy.KeyIDs()
			}
		}

		for _, approver := range product.approvers {
			for _, id := range approver.replaces {
				if !slices.Contains(old, id) {
					out = append(out, product.Product+": nothing published lists "+p.Names().of(id)+", which "+p.Names().of(approver.key)+" replaces.")
				}
			}
		}
	}

	return out
}

func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)

	return slices.Compact(out)
}

func (k keyring) add(keys map[string]*metadata.Key) { maps.Copy(k.keys, keys) }

func (k keyring) delegations(layouts []tuf.Layout) []repo.Delegation {
	out := make([]repo.Delegation, 0, len(layouts))

	for _, layout := range layouts {
		delegation := repo.Delegation{Layout: layout}
		for _, id := range layout.Policy.KeyIDs() {
			delegation.Keys = append(delegation.Keys, k.keys[id])
		}

		out = append(out, delegation)
	}

	return out
}

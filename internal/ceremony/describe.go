package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
)

// Names gives a key's ID a name that its reader knows, or is nil.
type Names map[string]string

func (n Names) of(id string) string {
	if name := n[id]; name != "" {
		return id + " (" + name + ")"
	}

	return id
}

// Names are the files that the plan's keys came from.
func (p *Plan) Names() Names { return p.keys.files }

// Changes lists what a step changes, one line each: "+" for what it adds and "-" for
// what it takes away. Before is empty for a repository's first step.
func Changes(before, after State, names Names) []string {
	var was, is []string
	if before.Root != nil {
		was = append(describeRoot(before.Root, names), describe(before.Layouts, names)...)
	}

	is = append(describeRoot(after.Root, names), describe(after.Layouts, names)...)

	var out []string

	for _, line := range was {
		if !slices.Contains(is, line) {
			out = append(out, "- "+line)
		}
	}

	for _, line := range is {
		if !slices.Contains(was, line) {
			out = append(out, "+ "+line)
		}
	}

	return out
}

func describeRoot(root *root, names Names) []string {
	var out []string

	for _, role := range []struct{ name, title string }{
		{metadata.ROOT, "root"}, {metadata.TARGETS, "top-level targets"}, {metadata.TIMESTAMP, "online key"},
	} {
		holders := root.Signed.Roles[role.name]
		if role.name != metadata.TIMESTAMP {
			out = append(out, fmt.Sprintf("%s: %d of %d keys must sign", role.title, holders.Threshold, len(holders.KeyIDs)))
		}

		for _, id := range slices.Sorted(slices.Values(holders.KeyIDs)) {
			out = append(out, role.title+": "+names.of(id))
		}
	}

	return out
}

func describe(layouts []tuf.Layout, names Names) []string {
	var out []string

	for _, layout := range layouts {
		for _, line := range describePolicy(layout.Policy, names) {
			out = append(out, layout.Product+": "+line)
		}
	}

	return out
}

func describePolicy(policy tuf.Policy, names Names) []string {
	out := []string{"notary " + string(policy.Notary), fmt.Sprintf("approvals needed: %d", policy.Approvals)}
	if policy.Older == tuf.OlderKeep {
		out = append(out, "releases from before the notary are kept")
	}

	signer := func(title string, ids []string) string {
		keys := make([]string, 0, len(ids))

		for _, id := range slices.Sorted(slices.Values(ids)) {
			key := names.of(id)
			if slices.Contains(policy.Retiring, id) {
				key += " retiring"
			}

			keys = append(keys, key)
		}

		return title + " " + strings.Join(keys, ", ")
	}

	for _, name := range []string{ciSigner, tuf.NotarySigner} {
		if ids, ok := policy.Required[name]; ok {
			out = append(out, signer(name, ids))
		}
	}

	approvers := make([]string, 0, len(policy.Approvers))
	for _, ids := range policy.Approvers {
		approvers = append(approvers, signer("approver", ids))
	}

	slices.Sort(approvers)

	return append(out, approvers...)
}

// Warnings says what weaker choices cost (spec 0010 D13).
func Warnings(s State) []string {
	var out []string

	root, top := s.Root.Signed.Roles[metadata.ROOT], s.Root.Signed.Roles[metadata.TARGETS]

	if len(root.KeyIDs) == root.Threshold {
		out = append(out, "Every root key is needed. If one is lost, nobody can change the signers once the current list needs it, "+
			"and every user has to reinstall when the root expires.")
	}

	if root.Threshold == 1 {
		out = append(out, "One root key is enough to sign. Whoever steals it can replace everything, for good.")
	}

	if top.Threshold == 1 {
		out = append(out, "One top-level key is enough to sign. Whoever steals it can replace every product's signers, until the root keys undo it.")
	}

	for _, id := range top.KeyIDs {
		if slices.Contains(root.KeyIDs, id) {
			out = append(out, "Key "+id+" is both a root key and a top-level key, so losing it loses both.")
		}
	}

	return append(out, policyWarnings(s.Layouts)...)
}

func policyWarnings(layouts []tuf.Layout) []string {
	var out []string

	for _, layout := range layouts {
		if layout.Policy.Approvals > 0 {
			continue
		}

		cost := "Whoever controls its pipeline can release anything."
		if layout.Policy.Notary == tuf.NotaryRequired {
			cost = "A bad release gets out if the notary misses it."
		}

		out = append(out, layout.Product+" needs no person's approval. "+cost)
	}

	return out
}

// Before says what has to be true of each product before a step that follows before
// can be published.
func Before(before, after State) []string {
	var out []string

	for i, layout := range after.Layouts {
		at := slices.IndexFunc(before.Layouts, func(old tuf.Layout) bool { return old.Product == layout.Product })
		if at < 0 {
			if i > 0 {
				out = append(out, layout.Product+" is new, so every product listed above it needs its first release.")
			}

			continue
		}

		out = append(out, beforeProduct(layout.Product, before.Layouts[at].Policy, layout.Policy)...)
	}

	return out
}

func beforeProduct(name string, was, is tuf.Policy) []string {
	var out []string

	if was.Notary != tuf.NotaryRequired && is.Notary == tuf.NotaryRequired {
		out = append(out, name+" needs a release that the notary has checked and signed.")
	}

	if is.Approvals > was.Approvals {
		out = append(out, fmt.Sprintf("%s needs its current release signed by %d approvers.", name, is.Approvals))
	}

	for _, id := range was.KeyIDs() {
		if !slices.Contains(is.KeyIDs(), id) && slices.Contains(was.Retiring, id) {
			out = append(out, name+" needs its current release signed without its retiring keys.")

			break
		}
	}

	return out
}

package countersign

import "gitlab.com/phpboyscout/go/errors"

// OverrideKind is the kind of reason an approver gives.
type OverrideKind string

// The reasons an approver can give.
const (
	// NotShown means that the quoted text doesn't show what the finding claims.
	NotShown OverrideKind = "not-shown"
	// Intended means that it is real, and meant.
	Intended OverrideKind = "intended"
	// OutOfScope means that it is true, and isn't about this release.
	OutOfScope OverrideKind = "out-of-scope"
	// Fixed means that the text is gone because the fault was fixed.
	Fixed OverrideKind = "fixed"
	// AcceptUnreviewed means that the release can't wait for a review.
	AcceptUnreviewed OverrideKind = "unreviewed"
)

// answers reports whether an approver can give this reason for a finding with hold.
func (k OverrideKind) answers(hold Hold) bool {
	switch k {
	case NotShown, Intended, OutOfScope:
		return hold == Held
	case Fixed:
		return hold == Gone
	case AcceptUnreviewed:
		return false
	default:
		return false
	}
}

// Override lifts one hold on one commit. It names no role, so it still counts when
// the same commit is staged again.
type Override struct {
	Product string       `json:"product"`
	Version string       `json:"version"`
	Commit  string       `json:"commit"`
	Kind    OverrideKind `json:"kind"`
	// Finding is the Fingerprint of the finding. An unreviewed release has none.
	Finding string `json:"finding,omitempty"`
	// Reviewers are those that did answer, for an unreviewed release.
	Reviewers []string `json:"reviewers,omitempty"`
	// Reason is the approver's own words. Fixed needs none.
	Reason string `json:"reason,omitempty"`
}

func (Override) kind() string { return "application/vnd.sigillum.override+json" }

func (Override) limit() int { return small }

func (o Override) validate() error {
	return first(
		named("product", o.Product), version(o.Version), commit(o.Commit),
		oneOf("kind", o.Kind, NotShown, Intended, OutOfScope, Fixed, AcceptUnreviewed),
		check(o.Reason != "" || o.Kind == Fixed, "it gives no reason"),
		o.checkTarget(),
	)
}

func (o Override) checkTarget() error {
	if o.Kind == AcceptUnreviewed {
		return check(o.Finding == "", "it accepts an unreviewed release, and names a finding")
	}

	return first(hash("finding", o.Finding), check(len(o.Reviewers) == 0, "it lists reviewers, and isn't for an unreviewed release"))
}

// Disclosure asks for what was withheld about one finding to be published.
type Disclosure struct {
	Product string `json:"product"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	// Finding is the Fingerprint of the finding.
	Finding string `json:"finding"`
}

func (Disclosure) kind() string { return "application/vnd.sigillum.disclosure+json" }

func (Disclosure) limit() int { return small }

func (d Disclosure) validate() error {
	return first(named("product", d.Product), version(d.Version), commit(d.Commit), hash("finding", d.Finding))
}

// Brake stops one change.
type Brake struct {
	Product string `json:"product"`
	// Version is the change's, as in Digest.
	Version string `json:"version,omitempty"`
	// Role is the sha256 of the product's new role, without its signatures.
	Role string `json:"role"`
}

func (Brake) kind() string { return "application/vnd.sigillum.brake+json" }

func (Brake) limit() int { return small }

func (b Brake) validate() error {
	return first(named("product", b.Product), optional(b.Version, version), hash("role", b.Role))
}

// Proposal asks the notary to change a setting it trusts.
type Proposal struct {
	// Setting is the name of the setting. The notary says which there are.
	Setting string `json:"setting"`
	// Product is empty for a setting that covers every product.
	Product string `json:"product,omitempty"`
	// Replaces is the sha256 of the current value. It is empty when there is none.
	Replaces string `json:"replaces,omitempty"`
	// Value is the whole of the new value.
	Value string `json:"value"`
}

func (Proposal) kind() string { return "application/vnd.sigillum.proposal+json" }

func (Proposal) limit() int { return large }

func (p Proposal) validate() error {
	return first(
		named("setting", p.Setting),
		optional(p.Product, func(product string) error { return named("product", product) }),
		optional(p.Replaces, func(replaced string) error { return hash("replaced value", replaced) }),
		check(p.Value != "", "it has no value"),
	)
}

func optional(value string, rule func(string) error) error {
	if value == "" {
		return nil
	}

	return errors.Wrap(rule(value), "an optional field")
}

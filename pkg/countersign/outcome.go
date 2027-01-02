package countersign

import "time"

// Result is why the notary stopped a change.
type Result string

// The ways a change can stop.
const (
	Refused  Result = "refused"
	Braked   Result = "braked"
	Replaced Result = "replaced"
	TimedOut Result = "timed-out"
)

// Outcome says that the notary stopped a change, and why. It is public, so it never
// holds the text of a finding.
type Outcome struct {
	Product string `json:"product"`
	// Version is the change's, as in Digest.
	Version string `json:"version,omitempty"`
	// Role is the sha256 of the product's new role, without its signatures.
	Role    string    `json:"role"`
	Result  Result    `json:"result"`
	Reason  string    `json:"reason"`
	Created time.Time `json:"created"`
}

func (Outcome) kind() string { return "application/vnd.sigillum.outcome+json" }

func (Outcome) limit() int { return small }

func (o Outcome) validate() error {
	return first(
		named("product", o.Product), optional(o.Version, version), hash("role", o.Role),
		oneOf("result", o.Result, Refused, Braked, Replaced, TimedOut),
		check(o.Reason != "", "it gives no reason"),
		check(!o.Created.IsZero(), "it has no time"),
	)
}

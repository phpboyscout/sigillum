package countersign

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"gitlab.com/phpboyscout/go/errors"
)

// Change is what a new version of a product's role is for.
type Change string

// The changes a product's role can have.
const (
	Release    Change = "release"
	Withdrawal Change = "withdrawal"
	Floor      Change = "floor"
	Renewal    Change = "renewal"
	Resign     Change = "resign"
)

// Digest is what the notary found in one change. It signs every one, held or not.
type Digest struct {
	Change  Change `json:"change"`
	Product string `json:"product"`
	// Version is the one released or withdrawn, or the new floor. A renewal and a
	// resign have none.
	Version string `json:"version,omitempty"`
	// Commit is what a release was built from. The other changes have none.
	Commit string `json:"commit,omitempty"`
	// Role is the sha256 of the product's new role, without its signatures.
	Role string `json:"role"`
	// Published is the version of the product's published role that Role was compared
	// with. It is 0 before the first.
	Published int64     `json:"published"`
	Created   time.Time `json:"created"`

	Checks []Check `json:"checks"`
	// Build and Review are for a release alone, which must have both.
	Build    *Build    `json:"build,omitempty"`
	Review   *Review   `json:"review,omitempty"`
	Findings []Finding `json:"findings"`
	// NotChecked says what nobody could check.
	NotChecked []string `json:"not_checked"`
}

// CheckResult is how a mechanical check ended.
type CheckResult string

// The results of a mechanical check.
const (
	Passed CheckResult = "passed"
	// Noted is for what an approver should know, and doesn't stop the change.
	Noted  CheckResult = "noted"
	Failed CheckResult = "failed"
)

// Check is one mechanical check.
type Check struct {
	Name    string      `json:"name"`
	Result  CheckResult `json:"result"`
	Summary string      `json:"summary"`
}

// BuildState is how far the notary's own build of a release got.
type BuildState string

// The states of the notary's build.
const (
	// NotBuilt is for a held release, because nothing is built until it is answered.
	NotBuilt BuildState = "not-built"
	Rebuilt  BuildState = "rebuilt"
	// ProvenanceOnly is for a product that can't be rebuilt yet.
	ProvenanceOnly BuildState = "provenance-only"
)

// Build is how many of a release's archives the notary's own build matched.
type Build struct {
	State    BuildState `json:"state"`
	Matched  int        `json:"matched"`
	Archives int        `json:"archives"`
}

// ReviewState is how far the review of a release got.
type ReviewState string

// The states of a review.
const (
	Reviewed ReviewState = "reviewed"
	// Unreviewed is for a release that too few reviewers read. It is held.
	Unreviewed ReviewState = "unreviewed"
)

// Review is who reviewed a release, and under which settings.
type Review struct {
	State     ReviewState `json:"state"`
	Reviewers []Reviewer  `json:"reviewers"`
	Warnings  []string    `json:"warnings"`
	// Settings is the sha256 of the review's settings and criteria.
	Settings string `json:"settings"`
	// Answer lifts the hold on an unreviewed release.
	Answer *Answer `json:"answer,omitempty"`
}

// Reviewer is one model that was asked.
type Reviewer struct {
	Name     string `json:"name"`
	Family   string `json:"family"`
	Answered bool   `json:"answered"`
}

// Severity is how bad a finding is.
type Severity string

// The severities of a finding.
const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
)

// Hold is whether a finding stops the release.
type Hold string

// What a finding does to the release.
const (
	NoHold Hold = "none"
	Held   Hold = "held"
	// Gone is for a hold on an earlier commit whose text isn't in this one. An
	// approver still has to say that it is fixed.
	Gone Hold = "gone"
)

// Finding is one thing a reviewer found.
type Finding struct {
	// ID is what an approver types, such as H-1. It means something only in this
	// digest, so an override names the Fingerprint.
	ID       string   `json:"id"`
	Reviewer string   `json:"reviewer"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	// Security keeps the finding's text out of the public record.
	Security bool `json:"security"`
	// Commit is where it was first found.
	Commit string `json:"commit"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Quote  string `json:"quote"`
	Text   string `json:"text"`
	// Verified is whether the quote really is at that line.
	Verified bool `json:"verified"`

	Arbiter Verdict `json:"arbiter"`
	// Agreed is how many of the Asked other reviewers agree.
	Agreed int `json:"agreed"`
	Asked  int `json:"asked"`

	Hold   Hold    `json:"hold"`
	Answer *Answer `json:"answer,omitempty"`
}

// VerdictResult is what the arbiter decided.
type VerdictResult string

// The arbiter's verdicts.
const (
	Confirmed    VerdictResult = "confirmed"
	Refuted      VerdictResult = "refuted"
	NotCheckable VerdictResult = "not-checkable"
)

// Verdict is the arbiter's view of a finding. It never lifts a hold.
type Verdict struct {
	Result VerdictResult `json:"result"`
	Text   string        `json:"text"`
}

// Answer is an approver's override, once the notary has accepted it.
type Answer struct {
	Kind OverrideKind `json:"kind"`
	// Key is the TUF key ID of the approver, who may not sign the role as well when
	// there are two approvers.
	Key string `json:"key"`
}

// Fingerprint names a finding in an override and a disclosure. It is a hash of
// who found it, its category, its place and its quote.
func (f Finding) Fingerprint() string {
	sum := sha256.New()

	// Each part's length keeps the parts from running together.
	for _, part := range []string{f.Reviewer, f.Category, f.Path, strconv.Itoa(f.Line), f.Quote} {
		sum.Write(fmt.Appendf(nil, "%d:%s", len(part), part))
	}

	return hex.EncodeToString(sum.Sum(nil))
}

// Open reports whether the finding still waits for an approver.
func (f Finding) Open() bool { return f.Hold != NoHold && f.Answer == nil }

// Open returns the findings that still wait for an approver. An unreviewed release
// can wait for one without any.
func (d Digest) Open() []Finding {
	var open []Finding

	for _, finding := range d.Findings {
		if finding.Open() {
			open = append(open, finding)
		}
	}

	return open
}

// Held reports whether the change is waiting for an approver's answer.
func (d Digest) Held() bool {
	return len(d.Open()) > 0 || d.Review != nil && d.Review.State == Unreviewed && d.Review.Answer == nil
}

func (Digest) kind() string { return "application/vnd.sigillum.digest+json" }

func (Digest) limit() int { return large }

func (d Digest) validate() error {
	return first(
		oneOf("change", d.Change, Release, Withdrawal, Floor, Renewal, Resign),
		named("product", d.Product),
		d.checkSubject(),
		hash("role", d.Role),
		check(d.Published >= 0, "published is %d", d.Published),
		check(!d.Created.IsZero(), "it has no time"),
		each("check", d.Checks, Check.validate),
		d.checkRelease(),
		d.checkFindings(),
	)
}

// checkSubject needs exactly what names this kind of change.
func (d Digest) checkSubject() error {
	switch d.Change {
	case Release:
		return first(version(d.Version), commit(d.Commit))
	case Withdrawal, Floor:
		return first(version(d.Version), check(d.Commit == "", "a %s has no commit", d.Change))
	case Renewal, Resign:
		return check(d.Version == "" && d.Commit == "", "a %s has no version or commit", d.Change)
	default:
		return nil
	}
}

func (d Digest) checkRelease() error {
	if d.Change != Release {
		return check(d.Build == nil && d.Review == nil && len(d.Findings) == 0, "a %s has no build, review or findings", d.Change)
	}

	if d.Build == nil || d.Review == nil {
		return errors.Wrap(ErrInvalid, "a release needs a build and a review, even one that hasn't happened")
	}

	return first(
		d.Build.validate(),
		d.Review.validate(),
		check(!d.Held() || d.Build.State == NotBuilt, "a held release is %s", d.Build.State),
	)
}

func (b Build) validate() error {
	return first(
		oneOf("build", b.State, NotBuilt, Rebuilt, ProvenanceOnly),
		check(b.Matched >= 0 && b.Matched <= b.Archives, "%d of %d archives match", b.Matched, b.Archives),
		check(b.State == Rebuilt || b.Matched == 0, "archives match, but it is %s", b.State),
	)
}

func (r Review) validate() error {
	return first(
		oneOf("review", r.State, Reviewed, Unreviewed),
		hash("review settings", r.Settings),
		each("reviewer", r.Reviewers, func(r Reviewer) error { return check(r.Name != "", "it has no name") }),
		r.checkAnswer(),
	)
}

func (r Review) checkAnswer() error {
	if r.Answer == nil {
		return nil
	}

	return first(
		check(r.State == Unreviewed && r.Answer.Kind == AcceptUnreviewed, "a %s release was answered with %q", r.State, r.Answer.Kind),
		hash("approver", r.Answer.Key),
	)
}

func (c Check) validate() error {
	return first(check(c.Name != "", "it has no name"), oneOf("result", c.Result, Passed, Noted, Failed))
}

func (d Digest) checkFindings() error {
	ids, fingerprints := map[string]bool{}, map[string]bool{}

	return each("finding", d.Findings, func(f Finding) error {
		if err := f.validate(); err != nil {
			return err
		}

		// An answer to one of two alike would lift both.
		if ids[f.ID] || fingerprints[f.Fingerprint()] {
			return errors.Wrapf(ErrInvalid, "%s is listed twice", f.ID)
		}

		ids[f.ID], fingerprints[f.Fingerprint()] = true, true

		return nil
	})
}

func (f Finding) validate() error {
	return first(
		check(findingID.MatchString(f.ID), "its ID is %q", f.ID),
		check(f.Reviewer != "" && f.Category != "" && f.Path != "" && f.Text != "", "%s needs a reviewer, a category, a path and a text", f.ID),
		oneOf("severity", f.Severity, High, Medium, Low),
		commit(f.Commit),
		check(f.Line >= 0, "%s is at line %d", f.ID, f.Line),
		oneOf("verdict", f.Arbiter.Result, Confirmed, Refuted, NotCheckable),
		check(f.Agreed >= 0 && f.Agreed <= f.Asked, "%d of %d reviewers agree with %s", f.Agreed, f.Asked, f.ID),
		oneOf("hold", f.Hold, NoHold, Held, Gone),
		f.checkAnswer(),
	)
}

func (f Finding) checkAnswer() error {
	if f.Answer == nil {
		return nil
	}

	return first(
		check(f.Answer.Kind.answers(f.Hold), "%s has hold %q, and was answered with %q", f.ID, f.Hold, f.Answer.Kind),
		hash("approver", f.Answer.Key),
	)
}

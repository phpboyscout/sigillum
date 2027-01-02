package status

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/releasestate"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

// gap is the number of spaces between the columns.
const gap = 2

// RunStatus shows one product in full, or every product in a line or two each.
func RunStatus(cmd *cobra.Command, p *props.Props, args []string) error {
	ctx, now := cmd.Context(), time.Now()

	live, err := releasecmd.Connect(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer live.Close()

	store, closeStore, err := openStaging(ctx, p, cmd)
	if err != nil {
		return err
	}

	defer closeStore()

	published, err := live.Read(ctx)
	if err != nil {
		return errors.Wrap(err, "reading the repository")
	}

	states, err := read(ctx, live, store, published, args, now)
	if err != nil {
		return err
	}

	s := &screen{out: tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, gap, ' ', 0), now: now}

	if len(args) > 0 {
		s.product(states[0])
	} else {
		for _, state := range states {
			s.summary(state)
		}
	}

	if err := s.files(live.Root, published); err != nil {
		return err
	}

	if store == nil {
		s.line("", "Staging isn't set, so nothing that is waiting is shown.")
	}

	return errors.Wrap(s.out.Flush(), "writing the status")
}

// openStaging returns no store when nothing says where staging is.
func openStaging(ctx context.Context, p *props.Props, cmd *cobra.Command) (*staging.Store, func(), error) {
	if _, err := releasecmd.Staging.Value(p, cmd); err != nil {
		return nil, func() {}, nil //nolint:nilerr // a user of the repository has no access to it
	}

	bucket, _, err := releasecmd.Staging.Open(ctx, p, cmd)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // names the setting already
	}

	return staging.New(bucket), func() { _ = bucket.Close() }, nil
}

func read(
	ctx context.Context, live *releasecmd.Live, store *staging.Store, published publish.Published, names []string, now time.Time,
) ([]releasestate.Product, error) {
	if len(names) == 0 {
		var err error
		if names, err = listed(published); err != nil {
			return nil, err
		}
	}

	states := make([]releasestate.Product, 0, len(names))

	for _, name := range names {
		product, err := releasecmd.Find(ctx, published, name)
		if err != nil {
			return nil, err //nolint:wrapcheck // names the product already
		}

		state, err := releasestate.Of(ctx, live, store, product, now)
		if err != nil {
			return nil, err //nolint:wrapcheck // names the product already
		}

		states = append(states, state)
	}

	return states, nil
}

func listed(published publish.Published) ([]string, error) {
	if published.Targets == nil {
		return nil, releasecmd.NothingPublished() //nolint:wrapcheck // says what to do
	}

	targets, err := repo.Read[metadata.TargetsType]("the top-level targets", published.Targets)
	if err != nil {
		return nil, errors.Wrap(err, "reading the repository")
	}

	layouts, err := ceremony.Layouts(targets)
	if err != nil {
		return nil, err //nolint:wrapcheck // names the product already
	}

	names := make([]string, 0, len(layouts))
	for _, layout := range layouts {
		names = append(names, layout.Product)
	}

	slices.Sort(names)

	return names, nil
}

// screen keeps its errors for Flush, as a tabwriter does.
type screen struct {
	out *tabwriter.Writer
	now time.Time
}

func (s *screen) line(name, text string) {
	_, _ = fmt.Fprintf(io.Writer(s.out), "%s\t%s\n", name, text)
}

func (s *screen) summary(p releasestate.Product) {
	s.line(p.Name, s.published(p))

	for _, note := range notes(p) {
		s.line("", note)
	}

	for _, change := range p.Waiting {
		s.line("", title(change)+" "+progress(change))
	}
}

func (s *screen) published(p releasestate.Product) string {
	if p.Expires.IsZero() {
		return "nothing published yet"
	}

	newest := make([]string, 0, len(p.Newest))

	for _, n := range p.Newest {
		if n.Channel != "stable" {
			n.Version += " (" + n.Channel + ")"
		}

		newest = append(newest, n.Version)
	}

	return strings.Join(newest, ", ") + " published, role " + releasestate.Until(p.Expires, s.now)
}

func notes(p releasestate.Product) []string {
	var out []string

	if p.Joining {
		out = append(out, "its new notary hasn't signed a release yet")
	}

	if p.Retiring {
		out = append(out, "signed with a key that is being replaced, until its next release")
	}

	return out
}

func title(c releasestate.Change) string {
	if len(c.Versions) == 0 {
		return "a change to what is published"
	}

	return strings.Join(c.Versions, ", ")
}

func progress(c releasestate.Change) string {
	switch {
	case c.Problem != "":
		return "UNKNOWN: " + c.Problem
	case c.Outcome != nil && c.Outcome.Result == countersign.Refused:
		return "REFUSED by the notary: " + c.Outcome.Reason
	case c.Outcome != nil:
		return "STOPPED, " + string(c.Outcome.Result) + ": " + c.Outcome.Reason
	}

	needs := slices.Clone(c.Missing)

	switch c.Approvals {
	case 0:
	case 1:
		needs = append(needs, "1 approver")
	default:
		needs = append(needs, fmt.Sprintf("%d approvers", c.Approvals))
	}

	if len(needs) == 0 {
		return "has every signature, and isn't published yet"
	}

	return "waiting for " + strings.Join(needs, ", ")
}

func (s *screen) product(p releasestate.Product) {
	s.summary(p)

	for _, change := range p.Waiting {
		s.line("", "role "+change.Hash)
	}

	s.line("notary", notary(p.Policy))
	s.line("approvals", fmt.Sprintf("%d needed, %d can approve", p.Policy.Approvals, len(p.Policy.Approvers)))

	if len(p.Versions) > 0 {
		s.line("versions", strings.Join(p.Versions, ", "))
	}

	if len(p.Unchecked) > 0 {
		s.line("", "no notary checked "+strings.Join(p.Unchecked, ", "))
	}
}

func notary(policy tuf.Policy) string {
	switch policy.Notary {
	case tuf.NotaryNone:
		return "none, so nobody but the pipeline and its approvers checks a release"
	case tuf.NotaryJoining:
		return "being added"
	case tuf.NotaryRequired:
		return "required, with " + string(policy.Review) + " review"
	default:
		return string(policy.Notary)
	}
}

// files shows what expires for every product at once.
func (s *screen) files(root *metadata.Metadata[metadata.RootType], published publish.Published) error {
	timestamp, err := repo.Read[metadata.TimestampType]("the timestamp", published.Timestamp)
	if err != nil {
		return errors.Wrap(err, "reading the repository")
	}

	snapshot, err := repo.Read[metadata.SnapshotType]("the snapshot", published.Snapshot)
	if err != nil {
		return errors.Wrap(err, "reading the repository")
	}

	targets, err := repo.Read[metadata.TargetsType]("the top-level targets", published.Targets)
	if err != nil {
		return errors.Wrap(err, "reading the repository")
	}

	lifetime, err := tuf.LifetimeOf(tuf.RoleTimestamp)
	if err != nil {
		return errors.Wrap(err, "the timestamp")
	}

	expires := timestamp.Signed.Expires
	s.line("timestamp", "signed "+releasestate.Ago(expires.Add(-lifetime.SignedFor), s.now)+", "+releasestate.Until(expires, s.now))
	s.line("snapshot", releasestate.Until(snapshot.Signed.Expires, s.now))
	s.line("targets", s.offline(root, metadata.TARGETS, targets.Signed.Expires))
	s.line("root", s.offline(root, metadata.ROOT, root.Signed.Expires))

	return nil
}

func (s *screen) offline(root *metadata.Metadata[metadata.RootType], name string, expires time.Time) string {
	role := root.Signed.Roles[name]

	return fmt.Sprintf("%s, changed by %d of its %d offline keys", releasestate.Until(expires, s.now), role.Threshold, len(role.KeyIDs))
}

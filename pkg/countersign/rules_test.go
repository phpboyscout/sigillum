package countersign_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

type refusal[T countersign.Document] struct {
	change func(*T)
	says   string
}

func refuses[T countersign.Document](t *testing.T, right func() T, cases map[string]refusal[T]) {
	t.Helper()

	key := newKey(t)
	_, err := countersign.Seal(right(), keyID, key)
	require.NoError(t, err)

	for name, c := range cases {
		document := right()
		c.change(&document)

		_, err := countersign.Seal(document, keyID, key)
		require.ErrorIs(t, err, countersign.ErrInvalid, name)
		require.ErrorContains(t, err, c.says, name)
	}
}

func TestDigestRefusals(t *testing.T) {
	t.Parallel()

	type digest = countersign.Digest

	answer := func(kind countersign.OverrideKind) *countersign.Answer {
		return &countersign.Answer{Kind: kind, Key: keyID}
	}

	refuses(t, heldRelease, map[string]refusal[digest]{
		"change":               {func(d *digest) { d.Change = "hotfix" }, `change is "hotfix"`},
		"product":              {func(d *digest) { d.Product = "My Tool" }, "product"},
		"no version":           {func(d *digest) { d.Version = "" }, "version"},
		"short version":        {func(d *digest) { d.Version = "1.4" }, "version"},
		"no commit":            {func(d *digest) { d.Commit = "" }, "commit"},
		"short commit":         {func(d *digest) { d.Commit = "3f2a9c1" }, "commit"},
		"role":                 {func(d *digest) { d.Role = role[1:] }, "role"},
		"published":            {func(d *digest) { d.Published = -1 }, "published"},
		"no time":              {func(d *digest) { d.Created = countersign.Digest{}.Created }, "no time"},
		"check without a name": {func(d *digest) { d.Checks[0].Name = "" }, "check 1"},
		"check result":         {func(d *digest) { d.Checks[0].Result = "ok" }, "result"},

		"no build":              {func(d *digest) { d.Build = nil }, "needs a build and a review"},
		"no review":             {func(d *digest) { d.Review = nil }, "needs a build and a review"},
		"build state":           {func(d *digest) { d.Build.State = "" }, "build is"},
		"built while held":      {func(d *digest) { d.Build.State = countersign.Rebuilt }, "a held release is"},
		"matches without build": {func(d *digest) { d.Build.Matched = 1 }, "archives match"},
		"too many match":        {func(d *digest) { d.Build.Matched = 7 }, "7 of 6"},
		"fewer than none match": {func(d *digest) { d.Build.Matched = -1 }, "-1 of 6"},

		"review state":              {func(d *digest) { d.Review.State = "done" }, "review is"},
		"review settings":           {func(d *digest) { d.Review.Settings = "" }, "review settings"},
		"nameless reviewer":         {func(d *digest) { d.Review.Reviewers[0].Name = "" }, "reviewer 1"},
		"reviewed release answered": {func(d *digest) { d.Review.Answer = answer(countersign.AcceptUnreviewed) }, "a reviewed release was answered"},
		"unreviewed, wrong answer":  {func(d *digest) { d.Review.State = countersign.Unreviewed; d.Review.Answer = answer(countersign.Fixed) }, "answered with"},
		"unreviewed, nameless answer": {func(d *digest) {
			d.Review.State = countersign.Unreviewed
			d.Review.Answer = answer(countersign.AcceptUnreviewed)
			d.Review.Answer.Key = ""
		}, "approver"},

		"finding ID":          {func(d *digest) { d.Findings[0].ID = "1" }, "its ID"},
		"finding ID of 0":     {func(d *digest) { d.Findings[0].ID = "H-0" }, "its ID"},
		"finding reviewer":    {func(d *digest) { d.Findings[0].Reviewer = "" }, "needs a reviewer"},
		"finding category":    {func(d *digest) { d.Findings[0].Category = "" }, "needs a reviewer, a category"},
		"finding path":        {func(d *digest) { d.Findings[0].Path = "" }, "a path"},
		"finding text":        {func(d *digest) { d.Findings[0].Text = "" }, "a text"},
		"finding severity":    {func(d *digest) { d.Findings[0].Severity = "critical" }, "severity"},
		"finding commit":      {func(d *digest) { d.Findings[0].Commit = "" }, "commit"},
		"finding line":        {func(d *digest) { d.Findings[0].Line = -1 }, "line -1"},
		"verdict":             {func(d *digest) { d.Findings[0].Arbiter.Result = "" }, "verdict"},
		"too many agree":      {func(d *digest) { d.Findings[0].Agreed = 3 }, "3 of 2"},
		"fewer than none":     {func(d *digest) { d.Findings[0].Agreed = -1 }, "-1 of 2"},
		"no word on the hold": {func(d *digest) { d.Findings[0].Hold = "" }, "hold is"},
		"held, called fixed":  {func(d *digest) { d.Findings[0].Answer = answer(countersign.Fixed) }, `answered with "fixed"`},
		"gone, called shown": {func(d *digest) {
			d.Findings[0].Hold = countersign.Gone
			d.Findings[0].Answer = answer(countersign.NotShown)
		}, `answered with "not-shown"`},
		"no hold, answered": {func(d *digest) {
			d.Findings[0].Hold = countersign.NoHold
			d.Findings[0].Answer = answer(countersign.Intended)
		}, `hold "none"`},
		"held, as unreviewed": {func(d *digest) { d.Findings[0].Answer = answer(countersign.AcceptUnreviewed) }, `answered with "unreviewed"`},
		"answered by nobody":  {func(d *digest) { d.Findings[0].Answer = answer(countersign.NotShown); d.Findings[0].Answer.Key = "" }, "approver"},
		"two with one ID":     {func(d *digest) { d.Findings = append(d.Findings, finding()); d.Findings[1].Line++ }, "listed twice"},
		"one with two IDs":    {func(d *digest) { d.Findings = append(d.Findings, finding()); d.Findings[1].ID = "H-2" }, "listed twice"},
	})

	refuses(t, renewal, map[string]refusal[digest]{
		"version":         {func(d *digest) { d.Version = "1.4.0" }, "no version or commit"},
		"commit":          {func(d *digest) { d.Commit = commitID }, "no version or commit"},
		"build":           {func(d *digest) { d.Build = heldRelease().Build }, "no build, review or findings"},
		"review":          {func(d *digest) { d.Review = heldRelease().Review }, "no build, review or findings"},
		"findings":        {func(d *digest) { d.Findings = heldRelease().Findings }, "no build, review or findings"},
		"resign, version": {func(d *digest) { d.Change = countersign.Resign; d.Version = "1.4.0" }, "a resign has no version"},
		"floor, none":     {func(d *digest) { d.Change = countersign.Floor }, "version"},
		"floor, commit":   {func(d *digest) { d.Change = countersign.Floor; d.Version = "1.4.0"; d.Commit = commitID }, "a floor has no commit"},
		"withdraw, none":  {func(d *digest) { d.Change = countersign.Withdrawal }, "version"},
	})
}

func TestApproverDocumentRefusals(t *testing.T) {
	t.Parallel()

	refuses(t, override, map[string]refusal[countersign.Override]{
		"product":               {func(o *countersign.Override) { o.Product = "" }, "product"},
		"version":               {func(o *countersign.Override) { o.Version = "" }, "version"},
		"commit":                {func(o *countersign.Override) { o.Commit = "" }, "commit"},
		"kind":                  {func(o *countersign.Override) { o.Kind = "because" }, "kind"},
		"finding":               {func(o *countersign.Override) { o.Finding = "H-1" }, "finding"},
		"no reason":             {func(o *countersign.Override) { o.Reason = "" }, "no reason"},
		"reviewers":             {func(o *countersign.Override) { o.Reviewers = []string{"first"} }, "lists reviewers"},
		"unreviewed, a finding": {func(o *countersign.Override) { o.Kind = countersign.AcceptUnreviewed }, "names a finding"},
		"unreviewed, no reason": {func(o *countersign.Override) { o.Kind = countersign.AcceptUnreviewed; o.Finding = ""; o.Reason = "" }, "no reason"},
	})
	refuses(t, disclosure, map[string]refusal[countersign.Disclosure]{
		"product": {func(d *countersign.Disclosure) { d.Product = "" }, "product"},
		"version": {func(d *countersign.Disclosure) { d.Version = "" }, "version"},
		"commit":  {func(d *countersign.Disclosure) { d.Commit = "" }, "commit"},
		"finding": {func(d *countersign.Disclosure) { d.Finding = "" }, "finding"},
	})
	refuses(t, brake, map[string]refusal[countersign.Brake]{
		"product": {func(b *countersign.Brake) { b.Product = "" }, "product"},
		"version": {func(b *countersign.Brake) { b.Version = "latest" }, "version"},
		"role":    {func(b *countersign.Brake) { b.Role = "" }, "role"},
	})
	refuses(t, proposal, map[string]refusal[countersign.Proposal]{
		"setting":  {func(p *countersign.Proposal) { p.Setting = "../recipe" }, "setting"},
		"product":  {func(p *countersign.Proposal) { p.Product = "My Tool" }, "product"},
		"replaces": {func(p *countersign.Proposal) { p.Replaces = "the old one" }, "replaced value"},
		"value":    {func(p *countersign.Proposal) { p.Value = "" }, "no value"},
	})
	refuses(t, outcome, map[string]refusal[countersign.Outcome]{
		"product": {func(o *countersign.Outcome) { o.Product = "" }, "product"},
		"version": {func(o *countersign.Outcome) { o.Version = "v" }, "version"},
		"role":    {func(o *countersign.Outcome) { o.Role = "" }, "role"},
		"result":  {func(o *countersign.Outcome) { o.Result = "published" }, "result"},
		"reason":  {func(o *countersign.Outcome) { o.Reason = "" }, "no reason"},
		"no time": {func(o *countersign.Outcome) { o.Created = countersign.Outcome{}.Created }, "no time"},
	})
}

func TestDocumentsThatNeedLess(t *testing.T) {
	t.Parallel()

	fixed := override()
	fixed.Kind, fixed.Reason = countersign.Fixed, ""
	roundTrip(t, fixed)

	unreviewed := override()
	unreviewed.Kind, unreviewed.Finding, unreviewed.Reviewers = countersign.AcceptUnreviewed, "", []string{"first"}
	roundTrip(t, unreviewed)

	batched := brake()
	batched.Version = ""
	roundTrip(t, batched)

	roundTrip(t, countersign.Proposal{Setting: "reviewers", Value: "quorum: 2\n"})

	prerelease := brake()
	prerelease.Version = "1.4.0-rc.1+build.5"
	roundTrip(t, prerelease)
}

func TestAReleaseIsHeldUntilEveryHoldIsAnswered(t *testing.T) {
	t.Parallel()

	digest := heldRelease()
	gone := finding()
	gone.ID, gone.Hold, gone.Commit, gone.Line = "H-2", countersign.Gone, oldCommit, 12
	medium := finding()
	medium.ID, medium.Severity, medium.Hold, medium.Path = "M-1", countersign.Medium, countersign.NoHold, "cmd/serve.go"
	digest.Findings = append(digest.Findings, gone, medium)

	assert.True(t, digest.Held())
	assert.Len(t, digest.Open(), 2)

	digest.Findings[0].Answer = &countersign.Answer{Kind: countersign.OutOfScope, Key: keyID}
	assert.True(t, digest.Held())
	assert.Equal(t, "H-2", digest.Open()[0].ID)

	digest.Findings[1].Answer = &countersign.Answer{Kind: countersign.Fixed, Key: keyID}
	assert.False(t, digest.Held())

	digest.Review.State = countersign.Unreviewed
	assert.True(t, digest.Held())
	assert.Empty(t, digest.Open())

	digest.Review.Answer = &countersign.Answer{Kind: countersign.AcceptUnreviewed, Key: keyID}
	assert.False(t, digest.Held())

	digest.Build = &countersign.Build{State: countersign.Rebuilt, Matched: 6, Archives: 6}
	roundTrip(t, digest)
	assert.False(t, renewal().Held())
}

func TestAFingerprintNamesTheFindingAndNotTheDigest(t *testing.T) {
	t.Parallel()

	first := finding()

	moved := first
	moved.ID, moved.Commit, moved.Text, moved.Agreed = "H-9", oldCommit, "said another way", 0
	assert.Equal(t, first.Fingerprint(), moved.Fingerprint())

	for name, change := range map[string]func(*countersign.Finding){
		"reviewer": func(f *countersign.Finding) { f.Reviewer = "second" },
		"category": func(f *countersign.Finding) { f.Category = "correctness" },
		"path":     func(f *countersign.Finding) { f.Path = "cmd/serve.go" },
		"line":     func(f *countersign.Finding) { f.Line = 42 },
		"quote":    func(f *countersign.Finding) { f.Quote = "return nil" },
		"run on":   func(f *countersign.Finding) { f.Reviewer, f.Category = f.Reviewer+f.Category[:1], f.Category[1:] },
	} {
		other := first
		change(&other)
		assert.NotEqual(t, first.Fingerprint(), other.Fingerprint(), name)
	}
}

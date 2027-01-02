package ceremony_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

func TestTheFirstFiles(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	folder, state := k.hold(t, nil, offline+widget)

	require.Len(t, folder.Steps, 1)
	assert.EqualValues(t, 1, state.Root.Signed.Version)
	assert.EqualValues(t, 1, state.Targets.Signed.Version)
	assert.Equal(t, 2, state.Root.Signed.Roles["root"].Threshold)
	assert.Equal(t, 2, state.Root.Signed.Roles["targets"].Threshold)
	assert.Equal(t, now.AddDate(0, 0, 365), state.Root.Signed.Expires)

	policy := state.Layouts[0].Policy
	assert.Equal(t, tuf.NotaryRequired, policy.Notary)
	assert.Equal(t, tuf.ReviewStrict, policy.Review)
	assert.Equal(t, 1, policy.Approvals)
	assert.Equal(t, 3, policy.Threshold())
	assert.Empty(t, ceremony.Warnings(*state))
}

func TestAYearlyRenewalIsOneStep(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, first := k.hold(t, nil, offline+widget)
	folder, second := k.hold(t, first, offline+widget)

	require.Len(t, folder.Steps, 1)
	assert.EqualValues(t, 2, second.Root.Signed.Version)
	assert.EqualValues(t, 2, second.Targets.Signed.Version)
	assert.Empty(t, changes(first, second))
}

func TestTheRootIsLeftAloneUnlessItChanges(t *testing.T) {
	t.Parallel()

	k := newTable(t, "bob")
	_, first := k.hold(t, nil, offline+widget)
	plan := k.plan(t, offline+strings.Replace(widget, "]}", ", {key: bob.pub}]}", 1))

	steps, err := plan.Prepare(first, false, now)
	require.NoError(t, err)
	require.Len(t, steps, 1, "a new approver takes one step")
	assert.Nil(t, steps[0].Root)

	steps, err = plan.Prepare(first, true, now)
	require.NoError(t, err)
	assert.EqualValues(t, 2, steps[0].Root.Signed.Version)
}

// A replaced key stays until every release has moved, and never makes a second signer.
func TestReplacingAKeyTakesTwoSteps(t *testing.T) {
	t.Parallel()

	two := strings.Replace(widget, "{key: alice.pub}]", "{key: alice.pub}, {key: bob.pub}], approvals: 2", 1)

	for name, c := range map[string]struct {
		old, before, plan string
		// The first step's groups: ci, the notary, then each approver.
		during [][]string
	}{
		"ci": {"ci", widget, strings.Replace(widget, "ci.pub", "new.pub", 1),
			[][]string{{"ci", "new"}, {"notary"}, {"alice"}}},
		"notary": {"notary", widget, strings.Replace(widget, "notary.pub", "new.pub", 1),
			[][]string{{"ci"}, {"notary", "new"}, {"alice"}}},
		"approver": {"alice", widget, strings.Replace(widget, "{key: alice.pub}", "{key: new.pub, replaces: [alice.pub]}", 1),
			[][]string{{"ci"}, {"notary"}, {"alice", "new"}}},
		"approver, by ID": {"alice", widget, strings.Replace(widget, "{key: alice.pub}", "{key: new.pub, replaces: [ALICE]}", 1),
			[][]string{{"ci"}, {"notary"}, {"alice", "new"}}},
		"approver, where two must approve": {"alice", two, strings.Replace(two, "{key: alice.pub}", "{key: new.pub, replaces: [alice.pub]}", 1),
			[][]string{{"ci"}, {"notary"}, {"alice", "new"}, {"bob"}}},
		"approver, nothing says it's the same person": {"alice", widget, strings.Replace(widget, "alice.pub", "new.pub", 1),
			[][]string{{"ci"}, {"notary"}, {"alice"}, {"new"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			k := newTable(t, "new", "bob")
			_, first := k.hold(t, nil, offline+c.before)
			folder, last := k.hold(t, first, offline+strings.Replace(c.plan, "ALICE", k.id(t, "alice"), 1))
			old, replacement := k.id(t, c.old), k.id(t, "new")

			require.Len(t, folder.Steps, 2)

			during := folder.Steps[0].Layouts[0].Policy
			assert.Equal(t, []string{old}, during.Retiring)
			assert.Equal(t, first.Layouts[0].Policy.Threshold(), during.Threshold())

			assert.ElementsMatch(t, k.group(t, c.during[0]), during.Required["ci"])
			assert.ElementsMatch(t, k.group(t, c.during[1]), during.Required["notary"])

			var approvers [][]string
			for _, names := range c.during[2:] {
				approvers = append(approvers, k.group(t, names))
			}

			assert.ElementsMatch(t, approvers, sorted(during.Approvers))

			final := last.Layouts[0].Policy
			assert.Empty(t, final.Retiring)
			assert.NotContains(t, final.KeyIDs(), old)
			assert.Contains(t, final.KeyIDs(), replacement)
			assert.NotContains(t, last.Targets.Signed.Delegations.Keys, old)

			before := ceremony.Before(ceremony.State(folder.Steps[0]), ceremony.State(folder.Steps[1]))
			assert.Equal(t, []string{"widget needs its current release signed without its retiring keys."}, before)

			// Once the first step is out, the same plan gives the second alone.
			steps, err := k.plan(t, offline+strings.Replace(c.plan, "ALICE", old, 1)).Prepare(middle(first, folder), false, now)
			require.NoError(t, err)
			require.Len(t, steps, 1)
			again := ceremony.State{Root: last.Root, Targets: steps[0].Targets, Layouts: steps[0].Layouts}
			assert.Empty(t, changes(last, &again))
		})
	}
}

// group is the sorted IDs of the named keys.
func (k *table) group(t *testing.T, names []string) []string {
	t.Helper()

	var ids []string
	for _, name := range names {
		ids = append(ids, k.id(t, name))
	}

	slices.Sort(ids)

	return ids
}

func sorted(groups [][]string) [][]string {
	var out [][]string
	for _, group := range groups {
		out = append(out, slices.Sorted(slices.Values(group)))
	}

	return out
}

// middle is what is published after a folder's first step.
func middle(published *ceremony.State, folder *ceremony.Folder) *ceremony.State {
	state := ceremony.State(folder.Steps[0])
	if state.Root == nil {
		state.Root = published.Root
	}

	return &state
}

func TestRemovingAnApproverTakesTwoSteps(t *testing.T) {
	t.Parallel()

	k := newTable(t, "bob")
	both := strings.Replace(widget, "]}", ", {key: bob.pub}]}", 1)
	_, first := k.hold(t, nil, offline+both)
	folder, last := k.hold(t, first, offline+widget)

	require.Len(t, folder.Steps, 2)
	assert.Equal(t, []string{k.id(t, "bob")}, folder.Steps[0].Layouts[0].Policy.Retiring)
	assert.Equal(t, [][]string{{k.id(t, "alice")}}, last.Layouts[0].Policy.Approvers)
}

func TestMoreApprovalsWaitForARelease(t *testing.T) {
	t.Parallel()

	k := newTable(t, "bob")
	_, first := k.hold(t, nil, offline+widget)
	folder, last := k.hold(t, first, offline+strings.Replace(widget, "]}", ", {key: bob.pub}], approvals: 2}", 1))

	require.Len(t, folder.Steps, 2)
	assert.Equal(t, 1, folder.Steps[0].Layouts[0].Policy.Approvals)
	assert.Equal(t, 2, last.Layouts[0].Policy.Approvals)
	assert.Equal(t, []string{"widget needs its current release signed by 2 approvers."},
		ceremony.Before(ceremony.State(folder.Steps[0]), ceremony.State(folder.Steps[1])))

	folder, _ = k.hold(t, last, offline+strings.Replace(widget, "]}", ", {key: bob.pub}]}", 1))
	require.Len(t, folder.Steps, 1, "fewer can apply at once")
	assert.Empty(t, ceremony.Before(*last, ceremony.State(folder.Steps[0])))
}

func TestMovingToANotaryAndBack(t *testing.T) {
	t.Parallel()

	k := newTable(t, "notary-online")
	_, first := k.hold(t, nil, offline+alone)
	folder, second := k.hold(t, first, strings.Replace(offline, "online.pub", "notary-online.pub", 1)+widget)

	require.Len(t, folder.Steps, 2)
	assert.NotNil(t, folder.Steps[0].Root, "the notary takes over the online key with the first step")
	assert.Nil(t, folder.Steps[1].Root)

	joining := folder.Steps[0].Layouts[0].Policy
	assert.Equal(t, tuf.NotaryJoining, joining.Notary)
	assert.Equal(t, 2, joining.Threshold(), "the release that is out has no notary's signature")
	assert.Equal(t, tuf.NotaryRequired, second.Layouts[0].Policy.Notary)
	assert.Equal(t, []string{"widget needs a release that the notary has checked and signed."},
		ceremony.Before(ceremony.State(folder.Steps[0]), ceremony.State(folder.Steps[1])))

	folder, third := k.hold(t, second, offline+alone)
	require.Len(t, folder.Steps, 1)
	assert.Equal(t, tuf.NotaryNone, third.Layouts[0].Policy.Notary)
	assert.Equal(t, first.Layouts, third.Layouts)
	assert.Empty(t, ceremony.Before(*second, *third), "the release that is out has enough signatures without the notary")
}

func TestAProductCanStayOnJoining(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, first := k.hold(t, nil, offline+alone)
	folder, last := k.hold(t, first, offline+strings.Replace(widget, "ci_key", "notary: joining, older: keep, ci_key", 1))
	assert.Contains(t, changes(first, last), "+ widget: releases from before the notary are kept")

	require.Len(t, folder.Steps, 1)
	assert.Equal(t, tuf.NotaryJoining, folder.Steps[0].Layouts[0].Policy.Notary)
	assert.Equal(t, tuf.OlderKeep, folder.Steps[0].Layouts[0].Policy.Older)
}

// Clients stop at the first listed product that has no release yet.
func TestNewProductsComeOneToAStep(t *testing.T) {
	t.Parallel()

	k := newTable(t, "new")
	gadget, gizmo := strings.Replace(widget, "widget", "gadget", 1), strings.Replace(widget, "widget", "gizmo", 1)

	folder, _ := k.hold(t, nil, offline+widget+gadget+gizmo)
	require.Len(t, folder.Steps, 3)

	for i, step := range folder.Steps {
		assert.Len(t, step.Layouts, i+1)
	}

	assert.Equal(t, []string{"gadget is new, so every product listed above it needs its first release."},
		ceremony.Before(ceremony.State(folder.Steps[0]), ceremony.State(folder.Steps[1])))

	// A new product joins the first step of another's change.
	_, first := k.hold(t, nil, offline+widget)
	folder, _ = k.hold(t, first, offline+gadget+strings.Replace(widget, "ci.pub", "new.pub", 1))
	require.Len(t, folder.Steps, 2)

	for _, step := range folder.Steps {
		require.Len(t, step.Layouts, 2)
		assert.Equal(t, "gadget", step.Layouts[1].Product)
	}
}

func TestAProductIsRetiredInOneStep(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	gadget := strings.Replace(widget, "widget", "gadget", 1)
	_, first := k.hold(t, nil, offline+widget+gadget)
	folder, last := k.hold(t, first, offline+gadget)

	require.Len(t, folder.Steps, 1)
	require.Len(t, last.Layouts, 1)
	assert.Empty(t, ceremony.Before(*first, *last))
	assert.Contains(t, strings.Join(changes(first, last), "\n"), "- widget: notary required")
}

func TestReplacingOfflineKeys(t *testing.T) {
	t.Parallel()

	k := newTable(t, "root-4", "top-3")
	_, first := k.hold(t, nil, offline+widget)
	plan := strings.Replace(strings.Replace(offline, "root-3", "root-4", 1), "top-2", "top-3", 1) + widget

	steps, err := k.plan(t, plan).Prepare(first, false, now)
	require.NoError(t, err)
	require.Len(t, steps, 1)

	path := filepath.Join(t.TempDir(), "signing")
	folder := create(t, path, first, steps)

	// A root waits for its targets.
	result, err := folder.Sign(k.keys["root-1"], now)
	require.NoError(t, err)
	assert.Empty(t, result.Signed)
	assert.Len(t, result.Waiting, 1)

	_, err = folder.Sign(k.keys["top-2"], now)
	require.ErrorIs(t, err, ceremony.ErrNotListed)

	for _, name := range []string{"top-1", "top-3", "root-4", "root-1"} {
		result, err = folder.Sign(k.keys[name], now)
		require.NoError(t, err)
		require.Len(t, result.Signed, 1, name)
	}

	// Two of the new root's keyholders have signed, and one of the old root's.
	files, err := folder.Check(now)
	require.NoError(t, err)
	require.Len(t, files, 2)
	assert.True(t, files[0].Complete())
	assert.False(t, files[1].Complete())
	assert.Len(t, files[1].Needs[0].Signed, 2)
	assert.Equal(t, []string{k.id(t, "root-1")}, files[1].Needs[1].Signed)

	// A key that only the old root lists still counts there.
	result, err = folder.Sign(k.keys["root-3"], now)
	require.NoError(t, err)
	assert.Len(t, result.Signed, 1)

	files, err = folder.Check(now)
	require.NoError(t, err)
	assert.True(t, files[1].Complete())

	result, err = folder.Sign(k.keys["root-3"], now)
	require.NoError(t, err)
	assert.Empty(t, result.Signed)
	assert.Len(t, result.Already, 1)
}

func TestTheFingerprintDoesNotDependOnSignatures(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	steps, err := k.plan(t, offline+widget).Prepare(nil, false, now)
	require.NoError(t, err)

	unsigned, err := ceremony.Fingerprint(steps[0].Root)
	require.NoError(t, err)

	_, state := k.hold(t, nil, offline+widget)
	signed, err := ceremony.Fingerprint(state.Root)
	require.NoError(t, err)
	assert.Equal(t, unsigned, signed)

	_, other := k.hold(t, state, offline+widget)
	changed, err := ceremony.Fingerprint(other.Root)
	require.NoError(t, err)
	assert.NotEqual(t, signed, changed)
}

func TestWarnings(t *testing.T) {
	t.Parallel()

	for plan, want := range map[string][]string{
		strings.Replace(offline, "root-3.pub]", "root-3.pub], needed: 3", 1) + widget:                           {"Every root key is needed"},
		strings.Replace(offline, "root-3.pub]", "root-3.pub], needed: 1", 1) + widget:                           {"One root key is enough"},
		strings.Replace(offline, "[root-1.pub, root-2.pub, root-3.pub]", "[root-1.pub], needed: 1", 1) + widget: {"Every root key", "One root key"},
		strings.Replace(offline, "top-2.pub]", "top-2.pub], needed: 1", 1) + widget:                             {"One top-level key"},
		strings.Replace(offline, "top-2.pub", "root-1.pub", 1) + widget:                                         {"both a root key and a top-level key"},
		offline + strings.Replace(widget, "ci_key", "approvals: 0, ci_key", 1):                                  {"if the notary misses it"},
		offline + strings.Replace(widget, "ci_key", "notary: joining, approvals: 0, ci_key", 1):                 {"Whoever controls its pipeline"},
		offline + strings.Replace(alone, "approvers: [{key: alice.pub}]", "approvals: 0", 1):                    {"Whoever controls its pipeline"},
	} {
		k := newTable(t)
		steps, err := k.plan(t, plan).Prepare(nil, false, now)
		require.NoError(t, err, plan)

		got := ceremony.Warnings(ceremony.State(steps[0]))
		require.Len(t, got, len(want), plan)

		for i := range want {
			assert.Contains(t, got[i], want[i])
		}
	}
}

// A mistyped ID would leave the old key and the new one counting as two people.
func TestAReplacementOfNobodyIsPointedOut(t *testing.T) {
	t.Parallel()

	k := newTable(t, "new", "stranger")
	_, first := k.hold(t, nil, offline+widget)

	plan := k.plan(t, offline+strings.Replace(widget, "{key: alice.pub}", "{key: new.pub, replaces: [alice.pub, stranger.pub]}", 1))
	notes := plan.Unmatched(*first)
	require.Len(t, notes, 1)
	assert.Contains(t, notes[0], "widget: nothing published lists "+k.id(t, "stranger")+" (stranger.pub)")
}

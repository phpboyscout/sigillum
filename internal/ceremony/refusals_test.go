package ceremony_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

func TestReadPlanRefuses(t *testing.T) {
	t.Parallel()

	k := newTable(t)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	k.write(t, "p384.pub", publicPEM(t, p384))
	k.write(t, "two.pub", publicPEM(t, k.keys["ci"])+publicPEM(t, k.keys["alice"]))
	k.write(t, "text.pub", "not a key")
	k.write(t, "broken.pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")})))

	private, err := x509.MarshalPKCS8PrivateKey(k.keys["ci"])
	require.NoError(t, err)
	k.write(t, "ci.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})))

	right := offline + widget
	swap := func(old, replacement string) string {
		require.Contains(t, right, old)

		return strings.Replace(right, old, replacement, 1)
	}

	for name, c := range map[string]struct{ plan, says string }{
		"nothing":                       {"", "EOF"},
		"another version":               {swap("version: 1", "version: 2"), "version is 2"},
		"no version":                    {swap("version: 1", ""), "version is 0"},
		"an unknown field":              {swap("version: 1", "version: 1\nforce: true"), "force"},
		"a field twice":                 {swap("version: 1", "version: 1\nversion: 1"), "already"},
		"two documents":                 {right + "---\nversion: 1\n", "more than one document"},
		"no root keys":                  {swap("[root-1.pub, root-2.pub, root-3.pub]", "[]"), "root needs 2 signatures and lists 0"},
		"one root key, nothing said":    {swap("root-1.pub, root-2.pub, root-3.pub", "root-1.pub"), "root needs 2 signatures and lists 1"},
		"no root signature needed":      {swap("root-3.pub]", "root-3.pub], needed: 0"), "root needs 0"},
		"too many needed":               {swap("top-2.pub]", "top-2.pub], needed: 3"), "targets needs 3"},
		"a root key twice":              {swap("root-2.pub", "root-1.pub"), "twice"},
		"no online key":                 {swap("online: online.pub", ""), "no file for online"},
		"no products":                   {offline, "no products"},
		"a product twice":               {right + widget, "listed twice"},
		"a bad product name":            {swap("name: widget", "name: Widget"), "product name"},
		"no CI key":                     {swap("ci_key: ci.pub, ", ""), "no file for ci_key"},
		"no notary key":                 {swap("notary_key: notary.pub, ", ""), "no file for notary_key"},
		"a notary key with no notary":   {swap("notary_key", "notary: none, notary_key"), "says notary: none"},
		"an unknown kind":               {swap("ci_key", "notary: maybe, ci_key"), "maybe"},
		"older with no notary":          {strings.Replace(offline+alone, "ci_key", "older: keep, ci_key", 1), "older"},
		"an unknown older":              {swap("ci_key", "older: drop, ci_key"), "older"},
		"a notary and no approver":      {swap("[{key: alice.pub}]", "[]"), "no approver"},
		"more approvals than approvers": {swap("ci_key", "approvals: 2, ci_key"), "2 approvals"},
		"fewer than no approvals":       {swap("ci_key", "approvals: -1, ci_key"), "-1 approvals"},
		"one key for two signers":       {swap("notary_key: notary.pub", "notary_key: ci.pub"), "twice"},
		"an approver with no key":       {swap("{key: alice.pub}", "{}"), "no file for an approver"},
		"an approver who replaces self": {swap("{key: alice.pub}", "{key: alice.pub, replaces: [alice.pub]}"), "replaces itself"},
		"a missing replaced key":        {swap("{key: alice.pub}", "{key: alice.pub, replaces: [bob.pub]}"), "bob.pub"},
		"a missing file":                {swap("ci.pub", "gone.pub"), "gone.pub"},
		"a private key":                 {swap("ci.pub", "ci.pem"), "PRIVATE KEY"},
		"a P-384 key":                   {swap("ci.pub", "p384.pub"), "P-256"},
		"two keys in a file":            {swap("ci.pub", "two.pub"), "more than one"},
		"not PEM":                       {swap("ci.pub", "text.pub"), "not a PEM"},
		"not a key":                     {swap("ci.pub", "broken.pub"), "reading the public key"},
	} {
		_, err := ceremony.ReadPlan(k.write(t, "plan.yaml", c.plan))
		require.ErrorIs(t, err, ceremony.ErrPlan, name)
		require.ErrorContains(t, err, c.says, name)
	}

	_, err = ceremony.ReadPlan(filepath.Join(k.dir, "none.yaml"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestPrepareRefuses(t *testing.T) {
	t.Parallel()

	k := newTable(t, "bob", "carol")
	_, err := k.plan(t, strings.Replace(offline, "online: online.pub", "online: ci.pub", 1)+widget).Prepare(nil, false, now)
	require.ErrorIs(t, err, ceremony.ErrShape)
	require.ErrorContains(t, err, "online key")

	mixed := offline + widget + strings.Replace(alone, "widget", "gadget", 1)
	_, err = k.plan(t, mixed).Prepare(nil, false, now)
	require.ErrorIs(t, err, repo.ErrPolicy)

	_, first := k.hold(t, nil, offline+widget)
	both := strings.Replace(widget, "{key: alice.pub}", "{key: bob.pub, replaces: [alice.pub]}, {key: carol.pub, replaces: [alice.pub]}", 1)
	_, err = k.plan(t, offline+both).Prepare(first, false, now)
	require.ErrorIs(t, err, ceremony.ErrPlan)
	require.ErrorContains(t, err, "take over from the same approver")
}

// The jobs that publish and sign releases must never be able to change who signs them.
func TestAPipelinesKeyIsNeverAnOfflineKey(t *testing.T) {
	t.Parallel()

	for _, held := range []struct{ key, field, says string }{
		{"online", "online: ", "the online key"},
		{"ci", "ci_key: ", "widget's ci key"},
		{"notary", "notary_key: ", "widget's notary key"},
	} {
		for role, list := range map[string]string{
			"root":    "root: {keys: [root-1.pub, root-2.pub, root-3.pub",
			"targets": "targets: {keys: [top-1.pub, top-2.pub",
		} {
			t.Run(held.key+" in "+role, func(t *testing.T) {
				t.Parallel()

				k := newTable(t, "new")
				require.Contains(t, offline, list)
				plan := strings.Replace(offline, list, list+", "+held.key+".pub", 1) + widget

				_, err := k.plan(t, plan).Prepare(nil, false, now)
				require.ErrorIs(t, err, ceremony.ErrShape)
				require.ErrorContains(t, err, held.says)
				require.ErrorContains(t, err, "the "+role+" keys")

				// Nor once the same plan gives its job another key.
				_, first := k.hold(t, nil, offline+widget)
				moved := strings.Replace(offline+widget, held.field+held.key+".pub", held.field+"new.pub", 1)
				_, err = k.plan(t, strings.Replace(moved, list, list+", "+held.key+".pub", 1)).Prepare(first, false, now)
				require.ErrorIs(t, err, ceremony.ErrShape)
				require.ErrorContains(t, err, "was "+held.says)

				steps, err := k.plan(t, moved).Prepare(first, true, now)
				require.NoError(t, err)
				refuseAdded(t, k, first, steps, role, held.key)

				steps, err = k.plan(t, offline+widget).Prepare(nil, false, now)
				require.NoError(t, err)
				refuseAdded(t, k, nil, steps, role, held.key)
			})
		}
	}
}

// refuseAdded adds a key to an offline role in a folder, which needn't have come from
// prepare, and expects sign and check to refuse it.
func refuseAdded(t *testing.T, k *table, published *ceremony.State, steps []ceremony.Step, role, key string) {
	t.Helper()

	root := steps[0].Root
	root.Signed.Roles[role].KeyIDs = append(root.Signed.Roles[role].KeyIDs, k.id(t, key))
	root.Signed.Keys[k.id(t, key)] = publicKey(t, k.keys[key])

	folder := create(t, filepath.Join(t.TempDir(), "signing"), published, steps)
	_, err := folder.Check(now)
	require.ErrorIs(t, err, ceremony.ErrShape)
	_, err = folder.Sign(k.keys["top-1"], now)
	require.ErrorIs(t, err, ceremony.ErrShape)
}

// A product that a step removes is listed only in the files before it, so nothing but the
// comparison with those can refuse its keys.
func TestARemovedProductsKeyIsNeverAnOfflineKey(t *testing.T) {
	t.Parallel()

	gadget := strings.NewReplacer("widget", "gadget", "ci.pub", "gadget-ci.pub", "notary.pub", "gadget-notary.pub").Replace(widget)

	for _, signer := range []string{"ci", "notary"} {
		for role, list := range map[string]string{"root": "root-3.pub", "targets": "top-2.pub"} {
			t.Run(signer+" in "+role, func(t *testing.T) {
				t.Parallel()

				k := newTable(t, "gadget-ci", "gadget-notary")
				key := "gadget-" + signer
				_, first := k.hold(t, nil, offline+widget+gadget)

				_, err := k.plan(t, strings.Replace(offline, list, list+", "+key+".pub", 1)+widget).Prepare(first, false, now)
				require.ErrorIs(t, err, ceremony.ErrShape)
				require.ErrorContains(t, err, "was gadget's "+signer+" key")

				steps, err := k.plan(t, offline+widget).Prepare(first, true, now)
				require.NoError(t, err)
				refuseAdded(t, k, first, steps, role, key)
			})
		}
	}
}

func TestAnApproversKeyCanBeAnOfflineKey(t *testing.T) {
	t.Parallel()

	for role, list := range map[string]string{"root": "root-3.pub", "targets": "top-2.pub"} {
		t.Run(role, func(t *testing.T) {
			t.Parallel()

			k := newTable(t)
			require.Contains(t, offline, list)
			folder, _ := k.hold(t, nil, strings.Replace(offline, list, list+", alice.pub", 1)+widget)
			assert.Contains(t, folder.Steps[0].Root.Signed.Roles[role].KeyIDs, k.id(t, "alice"))

			_, err := folder.Check(now)
			require.NoError(t, err)
		})
	}
}

func publicKey(t *testing.T, key *ecdsa.PrivateKey) *metadata.Key {
	t.Helper()

	public, err := metadata.KeyFromPublicKey(key.Public())
	require.NoError(t, err)

	return public
}

// publish signs a state that Prepare would never write.
func (k *table) publish(t *testing.T, state *ceremony.State) string {
	t.Helper()

	state.Root.ClearSignatures()
	state.Targets.ClearSignatures()

	for _, name := range []string{"top-1", "top-2", "root-1", "root-2"} {
		bridge, err := signer.New(k.keys[name])
		require.NoError(t, err)

		if strings.HasPrefix(name, "top") {
			_, err = state.Targets.Sign(bridge)
		} else {
			_, err = state.Root.Sign(bridge)
		}

		require.NoError(t, err)
	}

	dir := t.TempDir()
	require.NoError(t, state.Root.ToFile(filepath.Join(dir, "1.root.json"), false))
	require.NoError(t, state.Targets.ToFile(filepath.Join(dir, "1.targets.json"), false))

	return dir
}

func TestWhatIsPublishedHasToBeOurs(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	policy := func(old, replacement string) func(*ceremony.State) {
		return func(s *ceremony.State) {
			custom := json.RawMessage(strings.Replace(string(*s.Targets.Signed.Targets["widget.policy.json"].Custom), old, replacement, 1))
			s.Targets.Signed.Targets["widget.policy.json"].Custom = &custom
		}
	}

	for name, c := range map[string]struct {
		change func(*ceremony.State)
		says   string
	}{
		"two online keys": {func(s *ceremony.State) {
			s.Root.Signed.Roles[metadata.SNAPSHOT].KeyIDs = append(s.Root.Signed.Roles[metadata.SNAPSHOT].KeyIDs, k.id(t, "root-1"))
		}, "one online key"},
		"two keys for both online roles": {func(s *ceremony.State) {
			for _, role := range []string{metadata.SNAPSHOT, metadata.TIMESTAMP} {
				s.Root.Signed.Roles[role].KeyIDs = append(s.Root.Signed.Roles[role].KeyIDs, k.id(t, "root-1"))
			}
		}, "one online key"},
		"another timestamp key": {func(s *ceremony.State) {
			s.Root.Signed.Roles[metadata.TIMESTAMP].KeyIDs = []string{k.id(t, "root-1")}
		}, "one online key"},
		"no products":        {func(s *ceremony.State) { s.Targets.Signed.Delegations = nil }, "no products"},
		"no policy":          {func(s *ceremony.State) { clear(s.Targets.Signed.Targets) }, "no signer policy"},
		"a delegated review": {policy(`"strict"`, `"delegated"`), "delegated"},
		"another signer":     {policy(`"required":{`, `"required":{"qa":["`+k.id(t, "root-3")+`"],`), `"qa"`},
		"no CI":              {policy(`"ci"`, `"qa"`), `"ci"`},
		"a broken policy":    {policy(`"version":1`, `"version":9`), "version 9"},
	} {
		t.Run(name, func(t *testing.T) {
			_, state := k.hold(t, nil, offline+widget)
			c.change(state)

			published, err := ceremony.ReadPublished(k.publish(t, state))
			if err == nil {
				plan, planErr := ceremony.ReadPlan(filepath.Join(k.dir, "plan.yaml"))
				require.NoError(t, planErr)

				_, err = plan.Prepare(published, false, now)
			}

			require.ErrorContains(t, err, c.says)
		})
	}
}

// signing writes a renewal, with nothing signed.
func (k *table) signing(t *testing.T) (string, *ceremony.Folder) {
	t.Helper()

	_, first := k.hold(t, nil, offline+widget)
	steps, err := k.plan(t, offline+widget).Prepare(first, false, now)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "signing")
	folder := create(t, path, first, steps)

	return path, folder
}

func edit(t *testing.T, path, old, replacement string) {
	t.Helper()

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(content), old)
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(content), old, replacement, 1)), 0o600)) //nolint:gosec // the test made this path
}

func TestAFolderThatWasChangedIsRefused(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		change func(t *testing.T, path string)
		says   string
	}{
		"an extra file": {func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(filepath.Join(path, "step-1", "notes.txt"), nil, 0o600))
		}, "notes.txt should not be"},
		"an extra folder": {func(t *testing.T, path string) {
			require.NoError(t, os.Mkdir(filepath.Join(path, "step-3"), 0o700))
		}, "step-2"},
		"a skipped version": {func(t *testing.T, path string) {
			require.NoError(t, os.Rename(filepath.Join(path, "step-1", "2.root.json"), filepath.Join(path, "step-1", "3.root.json")))
		}, "3.root.json should not be"},
		"a version that isn't its name's": {func(t *testing.T, path string) {
			edit(t, filepath.Join(path, "step-1", "2.targets.json"), `"version":2`, `"version":3`)
		}, "really version 3"},
		"no targets": {func(t *testing.T, path string) {
			require.NoError(t, os.Remove(filepath.Join(path, "step-1", "2.targets.json")))
		}, "needs 2.targets.json"},
		"no steps": {func(t *testing.T, path string) {
			require.NoError(t, os.RemoveAll(filepath.Join(path, "step-1")))
		}, "no steps"},
		"a changed published root": {func(t *testing.T, path string) {
			edit(t, filepath.Join(path, "published", "1.root.json"), `"threshold":2`, `"threshold":1`)
		}, "signatures"},
		"changed published targets": {func(t *testing.T, path string) {
			edit(t, filepath.Join(path, "published", "1.targets.json"), `"terminating":true`, `"terminating":false`)
		}, "doesn't trust"},
		"no published targets": {func(t *testing.T, path string) {
			require.NoError(t, os.Remove(filepath.Join(path, "published", "1.targets.json")))
		}, "no numbered"},
		"a first step with no root": {func(t *testing.T, path string) {
			require.NoError(t, os.RemoveAll(filepath.Join(path, "published")))
			require.NoError(t, os.Remove(filepath.Join(path, "step-1", "2.root.json")))
			require.NoError(t, os.Remove(filepath.Join(path, "step-1", "2.targets.json")))
		}, "first step of a new repository"},
		"a file that isn't a role": {func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(filepath.Join(path, "step-1", "2.root.json"), []byte("{}"), 0o600))
		}, "2.root.json"},
	} {
		k := newTable(t)
		path, _ := k.signing(t)
		c.change(t, path)

		_, err := ceremony.Open(path)
		require.ErrorContains(t, err, c.says, name)
	}

	_, err := ceremony.Open(filepath.Join(t.TempDir(), "none"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// Nothing is signed in a folder that breaks a rule.
func TestABrokenStepIsNotSigned(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		file, old, replacement string
		want                   error
	}{
		"a product open to others": {"2.targets.json", `"terminating":true`, `"terminating":false`, repo.ErrDelegation},
		"a lower threshold":        {"2.targets.json", `"threshold":3`, `"threshold":2`, repo.ErrDelegation},
		"an old expiry":            {"2.targets.json", `"expires":"2028`, `"expires":"2026`, repo.ErrExpired},
		"files overwritten":        {"2.root.json", `"consistent_snapshot":true`, `"consistent_snapshot":false`, repo.ErrRoot},
		"a far expiry":             {"2.root.json", `"expires":"2028`, `"expires":"2038`, nil},
	} {
		k := newTable(t)
		path, _ := k.signing(t)
		file := filepath.Join(path, "step-1", c.file)
		edit(t, file, c.old, c.replacement)
		before, err := os.ReadFile(file)
		require.NoError(t, err)

		folder, err := ceremony.Open(path)
		require.NoError(t, err, name)

		_, err = folder.Sign(k.keys["top-1"], now)
		require.Error(t, err, name)

		if c.want != nil {
			require.ErrorIs(t, err, c.want, name)
		}

		after, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, before, after, name)
	}
}

func TestACeremonyHeldTooLateIsRefused(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, folder := k.signing(t)

	_, err := folder.Check(now.AddDate(1, 0, 1))
	require.ErrorIs(t, err, repo.ErrExpired)
}

// A machine with no network has nothing to set its clock by.
func TestAClockThatIsBehindIsSuggested(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, folder := k.signing(t)

	_, err := folder.Check(now.Add(-time.Minute))
	require.ErrorIs(t, err, tuf.ErrLifetimeTooLong)
	assert.Contains(t, strings.Join(errors.GetAllHints(err), "\n"), "clock may be behind")
}

// An expired root can still be replaced, because that is what a late renewal does.
func TestWhatIsPublishedMayHaveExpired(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, first := k.hold(t, nil, offline+widget)
	late := now.AddDate(2, 0, 0)

	steps, err := k.plan(t, offline+widget).Prepare(first, false, late)
	require.NoError(t, err)

	folder := create(t, filepath.Join(t.TempDir(), "signing"), first, steps)

	for _, name := range []string{"top-1", "top-2", "root-1", "root-2"} {
		_, err = folder.Sign(k.keys[name], late)
		require.NoError(t, err)
	}
}

// A signature that doesn't verify counts as missing, and signing again replaces it.
func TestABadSignatureIsReplaced(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, folder := k.signing(t)
	targets, root := folder.Steps[0].Targets, folder.Steps[0].Root

	sign := func(name string) {
		_, err := folder.Sign(k.keys[name], now)
		require.NoError(t, err)
	}
	signed := func(file int) []string {
		files, err := folder.Check(now)
		require.NoError(t, err)

		return files[file].Needs[0].Signed
	}

	sign("top-1")

	targets.Signatures[0].Signature = []byte("forged")
	assert.Empty(t, signed(0))
	sign("top-1")
	assert.Len(t, targets.Signatures, 1)
	assert.Len(t, signed(0), 1)

	sign("top-2")
	sign("root-1")

	root.Signatures[0].Signature = []byte("forged")
	assert.Empty(t, signed(1))
	sign("root-1")
	assert.Len(t, root.Signatures, 1)
	assert.Len(t, signed(1), 1)
}

// The folder's shape is checked again before anyone signs, because it may not have
// come from Prepare.
func TestAnUnsafeStepIsNotSigned(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, folder := k.signing(t)
	root := folder.Steps[0].Root
	ci := k.id(t, "ci")
	root.Signed.Keys[ci] = folder.Steps[0].Targets.Signed.Delegations.Keys[ci]

	for _, role := range []string{metadata.SNAPSHOT, metadata.TIMESTAMP} {
		root.Signed.Roles[role].KeyIDs = []string{ci}
	}

	_, err := folder.Sign(k.keys["top-1"], now)
	require.ErrorIs(t, err, ceremony.ErrShape)
	require.ErrorContains(t, err, "online key")
}

func TestCreateWontMixFolders(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	path, folder := k.signing(t)

	require.ErrorIs(t, ceremony.New(path, folder.Published, folder.Steps).Create(), ceremony.ErrFolder)
}

func TestReadPublishedTakesTheNewest(t *testing.T) {
	t.Parallel()

	k := newTable(t)
	_, first := k.hold(t, nil, offline+widget)
	_, second := k.hold(t, first, offline+widget)
	dir := t.TempDir()

	for _, state := range []*ceremony.State{second, first} {
		version := strconv.FormatInt(state.Root.Signed.Version, 10)
		require.NoError(t, state.Root.ToFile(filepath.Join(dir, version+".root.json"), false))
		require.NoError(t, state.Targets.ToFile(filepath.Join(dir, version+".targets.json"), false))
	}

	for _, name := range []string{"9.widget.json", "timestamp.json", "9.x.root.json"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600))
	}

	got, err := ceremony.ReadPublished(dir)
	require.NoError(t, err)
	assert.EqualValues(t, 2, got.Root.Signed.Version)
	assert.EqualValues(t, 2, got.Targets.Signed.Version)
}

func TestNothingHereCanUseTheNetwork(t *testing.T) {
	t.Parallel()

	out, err := exec.Command("go", "list", "-deps", ".").Output()
	require.NoError(t, err)

	packages := strings.Fields(string(out))
	require.Contains(t, packages, "gitlab.com/phpboyscout/go/signing-tuf/repo", "the scan saw nothing")
	assert.NotContains(t, packages, "net/http")
	assert.NotContains(t, packages, "gitlab.com/phpboyscout/go/signing-tuf/publish")
	assert.NotContains(t, packages, "gitlab.com/phpboyscout/go/signing-tuf/client")
}

package ceremony_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

var now = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

// table is a room with a stick of keys, where ceremonies are held.
type table struct {
	dir  string
	keys map[string]*ecdsa.PrivateKey
}

func newTable(t testing.TB, names ...string) *table {
	t.Helper()

	k := &table{dir: t.TempDir(), keys: map[string]*ecdsa.PrivateKey{}}
	for _, name := range append([]string{"root-1", "root-2", "root-3", "top-1", "top-2", "online", "ci", "notary", "alice"}, names...) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		k.keys[name] = key
		k.write(t, name+".pub", publicPEM(t, key))
	}

	return k
}

func publicPEM(t testing.TB, key *ecdsa.PrivateKey) string {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func (k *table) write(t testing.TB, name, content string) string {
	t.Helper()

	path := filepath.Join(k.dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	return path
}

func (k *table) id(t testing.TB, name string) string {
	t.Helper()

	key, err := ceremony.ParsePublicKey([]byte(publicPEM(t, k.keys[name])))
	require.NoError(t, err)
	id, err := key.ID()
	require.NoError(t, err)

	return id
}

const offline = `version: 1
root: {keys: [root-1.pub, root-2.pub, root-3.pub]}
targets: {keys: [top-1.pub, top-2.pub]}
online: online.pub
products:
`

const (
	widget = "  - {name: widget, ci_key: ci.pub, notary_key: notary.pub, approvers: [{key: alice.pub}]}\n"
	alone  = "  - {name: widget, notary: none, ci_key: ci.pub, approvers: [{key: alice.pub}]}\n"
)

func (k *table) plan(t testing.TB, content string) *ceremony.Plan {
	t.Helper()

	plan, err := ceremony.ReadPlan(k.write(t, "plan.yaml", content))
	require.NoError(t, err)

	return plan
}

// hold prepares a plan, has everyone sign it, and returns what is then published.
func (k *table) hold(t testing.TB, published *ceremony.State, content string) (*ceremony.Folder, *ceremony.State) {
	t.Helper()

	steps, err := k.plan(t, content).Prepare(published, false, now)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "signing")
	create(t, path, published, steps)

	for _, name := range []string{"top-1", "top-2", "root-1", "root-2"} {
		folder, err := ceremony.Open(path)
		require.NoError(t, err)

		_, err = folder.Sign(k.keys[name], now)
		if err != nil {
			require.ErrorIs(t, err, ceremony.ErrNotListed)
		}
	}

	folder, err := ceremony.Open(path)
	require.NoError(t, err)
	files, err := folder.Check(now)
	require.NoError(t, err)

	for _, file := range files {
		assert.True(t, file.Complete(), "%+v", file)
	}

	state := ceremony.State{}
	if published != nil {
		state = *published
	}

	for _, step := range folder.Steps {
		root := state.Root
		state = ceremony.State(step)

		if state.Root == nil {
			state.Root = root
		}
	}

	return folder, &state
}

func changes(before, after *ceremony.State) []string {
	if before == nil {
		before = &ceremony.State{}
	}

	return ceremony.Changes(*before, *after, nil)
}

func create(t testing.TB, path string, published *ceremony.State, steps []ceremony.Step) *ceremony.Folder {
	t.Helper()

	folder := ceremony.New(path, published, steps)
	require.NoError(t, folder.Create())

	return folder
}

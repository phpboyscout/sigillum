package online_test

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/online"
	"gitlab.com/phpboyscout/sigillum/internal/releasetest"
)

func TestTheKeyNeedsBothFiles(t *testing.T) {
	t.Parallel()

	r, err := releasetest.Publish(t.Context(), t.TempDir(), time.Now())
	require.NoError(t, err)

	content, err := os.ReadFile(r.Root)
	require.NoError(t, err)

	for _, name := range []string{metadata.SNAPSHOT, metadata.TIMESTAMP} {
		root, err := repo.Read[metadata.RootType]("root", content)
		require.NoError(t, err)

		_, err = online.New(root, r.Keys["online"])
		require.NoError(t, err)

		root.Signed.Roles[name].KeyIDs = []string{r.IDs["ci"]}

		_, err = online.New(root, r.Keys["online"])
		require.ErrorIs(t, err, online.ErrKey)
		require.ErrorContains(t, err, "for the "+name)
	}
}

func TestCheckNoNotary(t *testing.T) {
	t.Parallel()

	layout := func(notary tuf.Notary) tuf.Layout {
		return tuf.Layout{Product: "a" + string(notary), Policy: tuf.Policy{Notary: notary}}
	}

	require.NoError(t, online.CheckNoNotary([]tuf.Layout{layout(tuf.NotaryNone), layout(tuf.NotaryNone)}))

	for _, notary := range []tuf.Notary{tuf.NotaryRequired, tuf.NotaryJoining} {
		err := online.CheckNoNotary([]tuf.Layout{layout(tuf.NotaryNone), layout(notary)})
		require.ErrorIs(t, err, online.ErrNotary, "one is enough")
		require.ErrorContains(t, err, "a"+string(notary))
	}
}

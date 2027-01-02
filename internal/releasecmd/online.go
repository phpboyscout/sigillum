package releasecmd

import (
	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
	"gitlab.com/phpboyscout/sigillum/internal/online"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
)

// OnlineKeyFlag names the flag for the key that signs the snapshot and the timestamp.
const OnlineKeyFlag = "online-key-id"

// CheckNoNotary refuses a repository that a notary publishes, whichever product has it.
func CheckNoNotary(published publish.Published) error {
	if published.Targets == nil {
		return NothingPublished()
	}

	targets, err := repo.Read[metadata.TargetsType](metadata.TARGETS, published.Targets)
	if err != nil {
		return errors.Wrap(err, "reading the repository")
	}

	layouts, err := ceremony.Layouts(targets)
	if err != nil {
		return err //nolint:wrapcheck // names the product already
	}

	return errors.WithHint(online.CheckNoNotary(layouts), "Use release await instead. It waits for the notary to publish.")
}

// OnlineSigner finds the online key, and checks it against the root.
func OnlineSigner(cmd *cobra.Command, live *Live, backend, keyID string) (*online.Signer, error) {
	key, _, err := signcmd.ResolveSigner(cmd.Context(), cmd.Flags(), backend, keyID)
	if err != nil {
		return nil, err //nolint:wrapcheck // names the backend already
	}

	signer, err := online.New(live.Root, key)

	return signer, errors.Wrapf(err, "--%s", OnlineKeyFlag)
}

package refresh

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
)

// ErrSnapshot is returned when the timestamp is new, but the snapshot can't be signed again.
var ErrSnapshot = errors.NewSentinel("sigillum.release.refresh.snapshot", "the timestamp is refreshed, but the snapshot is due and can't be")

// RunRefresh publishes the timestamp even when the snapshot can't be signed, because without it
// every product would stop updating.
func RunRefresh(cmd *cobra.Command, p *props.Props, opts *RefreshOptions) error {
	ctx := cmd.Context()

	live, err := releasecmd.Connect(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer live.Close()

	signer, err := releasecmd.OnlineSigner(cmd, live, opts.Backend, opts.KeyID)
	if err != nil {
		return err //nolint:wrapcheck // names the key already
	}

	var (
		release publish.Release
		stale   error
	)

	err = live.Publish(ctx, func(ctx context.Context, published publish.Published) (publish.Release, error) {
		if err := releasecmd.CheckNoNotary(published); err != nil {
			return publish.Release{}, err //nolint:wrapcheck // names the product already
		}

		var err error

		release, stale, err = signer.Refresh(ctx, published, time.Now())

		return release, err //nolint:wrapcheck // says which file
	})
	if err != nil {
		return errors.Wrap(err, "publishing")
	}

	if err := say(cmd, release); err != nil {
		return err
	}

	if stale != nil {
		return errors.Wrapf(ErrSnapshot, "%s", stale)
	}

	return nil
}

func say(cmd *cobra.Command, release publish.Release) error {
	timestamp, err := repo.Read[metadata.TimestampType](metadata.TIMESTAMP, release.Timestamp)
	if err != nil {
		return errors.Wrap(err, "reading the new timestamp")
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Refreshed the timestamp, which lasts until %s\n", timestamp.Signed.Expires.Format(time.DateOnly))
	if err == nil && release.Snapshot != nil {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Signed the snapshot again")
	}

	return errors.Wrap(err, "writing the summary")
}

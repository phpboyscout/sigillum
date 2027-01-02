package stage

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/distfiles"
	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

// RunStage uploads the archives first and the role last, because a change can be used
// as soon as its role is there.
func RunStage(cmd *cobra.Command, p *props.Props, opts *StageOptions) error {
	ctx, now := cmd.Context(), time.Now()

	files, err := distfiles.Read(opts.Dir, opts.Checksums, opts.Product, opts.Version)
	if err != nil {
		return errors.Wrap(err, "--dir")
	}

	defer func() { _ = files.Close() }()

	product, err := releasecmd.Published(ctx, p, cmd, opts.Product)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	next, err := product.Release(opts.targets(files.Archives), now)
	if err != nil {
		return err //nolint:wrapcheck // names the version already
	}

	bucket, _, err := releasecmd.Staging.Open(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer func() { _ = bucket.Close() }()

	store := staging.New(bucket)

	others, err := sameRelease(ctx, store, product, next.Role, now)
	if err != nil {
		return err
	}

	uploaded, err := upload(ctx, store, files)
	if err != nil {
		return err
	}

	change, err := store.PutChange(ctx, opts.Product, next.Role, files.Checksums)
	if err != nil {
		return errors.Wrap(err, "uploading the role")
	}

	_, err = fmt.Fprint(cmd.OutOrStdout(), opts.summary(change, files, next, uploaded, others))

	return errors.Wrap(err, "writing the summary")
}

func (o *StageOptions) targets(archives []distfiles.Archive) []repo.File {
	files := make([]repo.File, 0, len(archives))

	for _, a := range archives {
		files = append(files, repo.File{
			Name: a.Listed, Length: a.Size, SHA256: a.SHA256,
			Release: tuf.Release{
				Product: o.Product, Version: o.Version, Channel: o.Channel,
				OS: a.OS, Arch: a.Arch, Commit: o.Commit,
			},
		})
	}

	return files
}

// sameRelease gives role the expiry and number of an earlier run that staged the same thing,
// which makes them one change. A second would leave sign unable to tell which is meant. It
// returns the other changes that could be published next.
func sameRelease(ctx context.Context, store *staging.Store, product nextrole.Product, role *nextrole.Role, now time.Time) ([]staging.Change, error) {
	changes, err := store.Changes(ctx, product.Layout.Product)
	if err != nil {
		return nil, errors.Wrap(err, "reading staging")
	}

	changes = slices.DeleteFunc(changes, func(c staging.Change) bool {
		return !releasecmd.Could(c, product, now)
	})

	for i, change := range changes {
		expires, version := role.Signed.Expires, role.Signed.Version
		role.Signed.Expires, role.Signed.Version = change.Role.Signed.Expires, change.Role.Signed.Version

		name, err := staging.Name(role)
		if err != nil {
			return nil, err //nolint:wrapcheck // says what it was doing
		}

		if name == change.Hash {
			return slices.Delete(changes, i, i+1), nil
		}

		role.Signed.Expires, role.Signed.Version = expires, version
	}

	return changes, nil
}

func upload(ctx context.Context, store *staging.Store, files *distfiles.Files) (int, error) {
	uploaded := 0

	for _, archive := range files.Archives {
		added, err := uploadOne(ctx, store, files, archive)
		if err != nil {
			return uploaded, errors.Wrapf(err, "uploading %s", archive.Name)
		}

		if added {
			uploaded++
		}
	}

	return uploaded, nil
}

func uploadOne(ctx context.Context, store *staging.Store, files *distfiles.Files, archive distfiles.Archive) (bool, error) {
	content, err := files.Open(archive)
	if err != nil {
		return false, err //nolint:wrapcheck // the caller names the file
	}

	defer func() { _ = content.Close() }()

	return store.PutFile(ctx, hex.EncodeToString(archive.SHA256), archive.Size, content) //nolint:wrapcheck // the caller names the file
}

func (o *StageOptions) summary(
	change staging.Change, files *distfiles.Files, next nextrole.Next, uploaded int, others []staging.Change,
) string {
	var out strings.Builder

	fmt.Fprintf(&out, "Staged %s %s, commit %s\n", o.Product, o.Version, o.Commit)
	fmt.Fprintf(&out, "  Role      %s\n", change.Hash)
	fmt.Fprintf(&out, "  Archives  %d, of which %d uploaded now\n", len(files.Archives), uploaded)

	for _, archive := range files.Archives {
		fmt.Fprintf(&out, "    %-16s %s, listed as %s\n", archive.OS+"/"+archive.Arch, archive.Name, archive.Listed)
	}

	line := func(text string, values []string) {
		if len(values) > 0 {
			fmt.Fprintf(&out, "%s: %s\n", text, strings.Join(values, ", "))
		}
	}

	line("Left out, because the name doesn't end in a platform", files.Skipped)
	line("Not updated, because this release has nothing for them", o.behind(next.Role))
	line("No longer listed, because the notary never checked them", next.Dropped)
	line("Marked as not checked by the notary", next.Marked)

	hashes := make([]string, 0, len(others))
	for _, other := range others {
		hashes = append(hashes, other.Hash)
	}

	line("Warning: staging has another change that could be published in place of this one", hashes)

	return out.String()
}

// behind are the platforms on this channel whose newest release is older than this one.
func (o *StageOptions) behind(role *nextrole.Role) []string {
	var out []string

	for _, name := range slices.Sorted(maps.Keys(role.Signed.Targets)) {
		custom := role.Signed.Targets[name].Custom
		if custom == nil {
			continue
		}

		latest, err := tuf.ParseLatest(*custom)
		if err != nil || tuf.CompareVersions(latest.Version, o.Version) >= 0 {
			continue
		}

		platform, ok := strings.CutPrefix(strings.TrimSuffix(name, ".json"), strings.Join([]string{o.Product, "latest", o.Channel, ""}, "_"))
		if ok {
			out = append(out, strings.Replace(platform, "_", "/", 1)+" stays on "+latest.Version)
		}
	}

	return out
}

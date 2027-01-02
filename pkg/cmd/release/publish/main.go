package publish

import (
	"context"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-tuf/client"
	tufpublish "gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/nextrole"
	"gitlab.com/phpboyscout/sigillum/internal/online"
	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

// run is one release on its way out.
type run struct {
	live   *releasecmd.Live
	store  *staging.Store
	online *online.Signer
	opts   *PublishOptions
	cmd    *cobra.Command
}

// RunPublish checks the online key before it waits, so that a wrong one fails at once.
func RunPublish(cmd *cobra.Command, p *props.Props, opts *PublishOptions) error {
	ctx := cmd.Context()

	live, err := releasecmd.Connect(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer live.Close()

	published, err := live.Read(ctx)
	if err != nil {
		return errors.Wrap(err, "reading the repository")
	}

	if err := releasecmd.CheckNoNotary(published); err != nil {
		return err //nolint:wrapcheck // names the product already
	}

	product, err := releasecmd.Find(ctx, published, opts.Product)
	if err != nil {
		return err //nolint:wrapcheck // names the product already
	}

	signer, err := releasecmd.OnlineSigner(cmd, live, opts.Backend, opts.KeyID)
	if err != nil {
		return err //nolint:wrapcheck // names the key already
	}

	bucket, _, err := releasecmd.Staging.Open(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer func() { _ = bucket.Close() }()

	r := &run{live: live, store: staging.New(bucket), online: signer, opts: opts, cmd: cmd}

	change, done, err := releasecmd.PickOrPublished(ctx, r.store, product, opts.Role, time.Now())
	if err != nil {
		return err //nolint:wrapcheck // says what staging holds
	}

	if done {
		return r.say("Already published", change)
	}

	if err := r.wait(ctx, change); err != nil {
		return err
	}

	return r.publish(ctx, change)
}

// wait returns once the change has every signature it needs.
func (r *run) wait(ctx context.Context, change staging.Change) error {
	deadline := time.NewTimer(r.opts.Timeout)
	defer deadline.Stop()

	poll := time.NewTicker(r.opts.Poll)
	defer poll.Stop()

	for first := true; ; first = false {
		product, err := r.live.Product(ctx, r.opts.Product)
		if err != nil {
			return err //nolint:wrapcheck // names the product already
		}

		if err := releasecmd.StillNext(product, change, time.Now()); err != nil {
			return err //nolint:wrapcheck // carries the exit code
		}

		_, unsigned := r.signed(ctx, product, change)
		if !errors.Is(unsigned, repo.ErrSignatures) {
			return unsigned
		}

		if first {
			if err := r.say("Waiting for signatures on", change); err != nil {
				return err
			}
		}

		select {
		case <-ctx.Done():
			return errors.Wrap(ctx.Err(), "waiting for signatures")
		case <-deadline.C:
			return releasecmd.Waiting(unsigned.Error()) //nolint:wrapcheck // carries the exit code
		case <-poll.C:
		}
	}
}

// signed is the change with its signatures, once there are enough of them.
func (r *run) signed(ctx context.Context, product nextrole.Product, change staging.Change) (*staging.Role, error) {
	role, err := r.store.Signed(ctx, product.Targets, change)
	if err != nil {
		return nil, errors.Wrap(err, "reading the signatures")
	}

	return role, repo.CheckProductSignatures(product.Targets, role, product.Layout) //nolint:wrapcheck // names the product already
}

func (r *run) publish(ctx context.Context, change staging.Change) error {
	dir, err := os.MkdirTemp("", "sigillum-publish-")
	if err != nil {
		return errors.Wrap(err, "making a folder for the archives")
	}

	defer func() { _ = os.RemoveAll(dir) }()

	err = r.live.Publish(ctx, func(ctx context.Context, published tufpublish.Published) (tufpublish.Release, error) {
		return r.build(ctx, published, change, dir)
	})
	if err != nil {
		return errors.Wrap(err, "publishing")
	}

	return r.say("Published", change)
}

func (r *run) build(ctx context.Context, published tufpublish.Published, change staging.Change, dir string) (tufpublish.Release, error) {
	if err := releasecmd.CheckNoNotary(published); err != nil {
		return tufpublish.Release{}, err //nolint:wrapcheck // names the product already
	}

	product, err := releasecmd.Find(ctx, published, r.opts.Product)
	if err != nil {
		return tufpublish.Release{}, err //nolint:wrapcheck // names the product already
	}

	if err := releasecmd.StillNext(product, change, time.Now()); err != nil {
		return tufpublish.Release{}, err //nolint:wrapcheck // carries the exit code
	}

	role, content, err := r.role(ctx, product, change)
	if err != nil {
		return tufpublish.Release{}, err
	}

	if err := checkAsClient(product, role); err != nil {
		return tufpublish.Release{}, err
	}

	release, err := r.online.Release(ctx, published, r.opts.Product, content, time.Now())
	release.Files = files{ctx: ctx, store: r.store, role: role, dir: dir}

	return release, err //nolint:wrapcheck // says which file
}

// role is the signed role to publish, and its file. If an earlier try got as far as uploading
// it, that copy is used. A signature that has arrived since would make another file with the same
// name, and the repository never replaces one.
func (r *run) role(ctx context.Context, product nextrole.Product, change staging.Change) (*staging.Role, []byte, error) {
	content, err := r.live.RoleFile(ctx, r.opts.Product, change.Role.Signed.Version)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // names the file already
	}

	if content != nil {
		role := unfinished(content, product, change)
		if role == nil {
			return nil, nil, releasecmd.Stopped("its number is used by a publication that never finished, so stage it again") //nolint:wrapcheck // carries the exit code
		}

		return role, content, nil
	}

	role, err := r.signed(ctx, product, change)
	if err != nil {
		return nil, nil, err
	}

	content, err = role.ToBytes(false)

	return role, content, errors.Wrap(err, "writing the role")
}

// unfinished is the role in content, or nil if it isn't this change with all its signatures.
func unfinished(content []byte, product nextrole.Product, change staging.Change) *staging.Role {
	role, err := repo.Read[metadata.TargetsType](change.Product, content)
	if err != nil {
		return nil
	}

	if hash, err := staging.Name(role); err != nil || hash != change.Hash {
		return nil
	}

	if repo.CheckProductSignatures(product.Targets, role, product.Layout) != nil {
		return nil
	}

	return role
}

// checkAsClient applies the rule that an installed tool does, for a tool built to accept what
// the policy says.
func checkAsClient(product nextrole.Product, role *staging.Role) error {
	rule := client.Rule{
		Product: product.Layout.Product, PolicyName: product.Layout.PolicyName,
		Minimum: client.Minimum{AcceptNoNotary: true, Approvals: client.NoApprovals},
	}

	for name, file := range role.Signed.Targets {
		if _, err := client.CheckRelease(product.Targets, role, name, file, rule); err != nil {
			return errors.Wrap(err, "an installed tool would refuse it")
		}
	}

	return nil
}

// files gives the publisher the archives that aren't published yet, from staging.
type files struct {
	ctx   context.Context //nolint:containedctx // fs.FS has no other way to take one
	store *staging.Store
	role  *staging.Role
	dir   string
}

// Open downloads one archive, and fails if it isn't the one the role lists.
func (f files) Open(name string) (fs.File, error) {
	file := f.role.Signed.Targets[name]
	if file == nil {
		return nil, errors.Wrap(fs.ErrNotExist, name)
	}

	out, err := os.CreateTemp(f.dir, "archive-")
	if err != nil {
		return nil, errors.Wrap(err, name)
	}

	err = f.store.OpenFile(f.ctx, hex.EncodeToString(file.Hashes["sha256"]), file.Length, out)
	if err == nil {
		_, err = out.Seek(0, 0)
	}

	if err != nil {
		_ = out.Close()

		return nil, errors.Wrap(err, name)
	}

	return out, nil
}

func (r *run) say(what string, change staging.Change) error {
	_, err := fmt.Fprintf(r.cmd.OutOrStdout(), "%s %s\n  Role  %s\n", what, r.opts.Product, change.Hash)

	return errors.Wrap(err, "writing the summary")
}

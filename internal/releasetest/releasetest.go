// Package releasetest publishes a small TUF repository with throwaway keys, for the
// release commands' tests.
package releasetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/folder"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/internal/online"
	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

// Product is the one product that the repository has.
const Product = "widget"

const (
	private = 0o600
	folders = 0o700
)

// Repository is a published repository, and everyone's keys.
type Repository struct {
	// Dir is the published folder, and Root the file with its root.
	Dir, Root string
	// Keys are those of "root", "spare", "top", "online", "ci" and "alice", and any an option adds. IDs
	// are their TUF IDs.
	Keys map[string]*ecdsa.PrivateKey
	IDs  map[string]string
	// Layout is widget's, and Targets the top-level role that lists it.
	Layout  tuf.Layout
	Targets *metadata.Metadata[metadata.TargetsType]
}

// Option changes who signs widget.
type Option func(r *Repository) error

// WithNotary adds the key "notary", and requires it.
func WithNotary() Option {
	return func(r *Repository) error {
		r.Layout.Policy.Notary, r.Layout.Policy.Review = tuf.NotaryRequired, tuf.ReviewStrict

		return r.require(tuf.NotarySigner, "notary")
	}
}

// WithRetiring adds another key of CI's, which is on its way out.
func WithRetiring(name string) Option {
	return func(r *Repository) error {
		if err := r.require("ci", name); err != nil {
			return err
		}

		r.Layout.Policy.Retiring = append(r.Layout.Policy.Retiring, r.IDs[name])

		return nil
	}
}

// WithApprover adds another approver. One approval is still enough.
func WithApprover(name string) Option {
	return func(r *Repository) error {
		if err := r.newKey(name); err != nil {
			return err
		}

		r.Layout.Policy.Approvers = append(r.Layout.Policy.Approvers, []string{r.IDs[name]})

		return nil
	}
}

func (r *Repository) require(signer, name string) error {
	if err := r.newKey(name); err != nil {
		return err
	}

	r.Layout.Policy.Required[signer] = append(r.Layout.Policy.Required[signer], r.IDs[name])

	return nil
}

func (r *Repository) newKey(name string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return errors.Wrap(err, name)
	}

	r.Keys[name] = key
	r.IDs[name], err = r.holder(name).ID()

	return errors.Wrap(err, name)
}

func (r *Repository) holder(name string) *metadata.Key {
	// A P-256 key always has one.
	key, _ := metadata.KeyFromPublicKey(r.Keys[name].Public())

	return key
}

// KeyFile writes a private key beside the repository, for the local backend.
func (r *Repository) KeyFile(name string) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(r.Keys[name])
	if err != nil {
		return "", errors.Wrap(err, name)
	}

	path := filepath.Join(filepath.Dir(r.Root), name+".pem")

	return path, errors.Wrap(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), private), name)
}

// Sign returns one key's signature on a role, without adding it.
func (r *Repository) Sign(role *metadata.Metadata[metadata.TargetsType], name string) (metadata.Signature, error) {
	mine := &metadata.Metadata[metadata.TargetsType]{Signed: role.Signed}
	if _, err := sign(mine, r.Keys[name]); err != nil {
		return metadata.Signature{}, err
	}

	return mine.Signatures[0], nil
}

// Publish makes a repository under dir, where widget has no release yet. It is signed by CI and
// approved by alice, and has no notary unless an option adds one.
func Publish(ctx context.Context, dir string, now time.Time, options ...Option) (*Repository, error) {
	r := &Repository{
		Dir: filepath.Join(dir, "published"), Root: filepath.Join(dir, "root.json"),
		Keys: map[string]*ecdsa.PrivateKey{}, IDs: map[string]string{},
	}

	for _, name := range []string{"root", "spare", "top", "online", "ci", "alice"} {
		if err := r.newKey(name); err != nil {
			return nil, err
		}
	}

	r.Layout = tuf.Layout{Product: Product, Policy: tuf.Policy{
		Notary: tuf.NotaryNone, Approvals: 1,
		Required:  map[string][]string{"ci": {r.IDs["ci"]}},
		Approvers: [][]string{{r.IDs["alice"]}},
	}}

	for _, option := range options {
		if err := option(r); err != nil {
			return nil, err
		}
	}

	release, err := r.first(now)
	if err != nil {
		return nil, err
	}

	if err := os.WriteFile(r.Root, release.Roots[0], private); err != nil {
		return nil, errors.Wrap(err, "the root")
	}

	return r, r.publish(ctx, release.Roots[0], now, func(context.Context, publish.Published) (publish.Release, error) {
		return release, nil
	})
}

// by is any one of these keys.
func (r *Repository) by(names ...string) repo.Keyholders {
	holders := repo.Keyholders{Threshold: 1}
	for _, name := range names {
		holders.Keys = append(holders.Keys, r.holder(name))
	}

	return holders
}

func (r *Repository) first(now time.Time) (publish.Release, error) {
	root, err := repo.NewRoot(repo.TopLevel{
		Root: r.by("root", "spare"), Targets: r.by("top"), Snapshot: r.by("online"), Timestamp: r.by("online"),
	}, repo.RootInput{}, now.AddDate(0, 0, -1)) // so that its expiry isn't the targets'
	if err != nil {
		return publish.Release{}, errors.Wrap(err, "the root")
	}

	var listed []*metadata.Key

	for name, id := range r.IDs {
		if slices.Contains(r.Layout.Policy.KeyIDs(), id) {
			listed = append(listed, r.holder(name))
		}
	}

	targets, err := repo.NewTargets(1, []repo.Delegation{{Layout: r.Layout, Keys: listed}}, now)
	if err != nil {
		return publish.Release{}, errors.Wrap(err, "the targets")
	}

	r.Targets = targets

	rootJSON, err := sign(root, r.Keys["root"])
	if err != nil {
		return publish.Release{}, err
	}

	targetsJSON, err := sign(targets, r.Keys["top"])
	if err != nil {
		return publish.Release{}, err
	}

	snapshot, err := repo.NewSnapshot(repo.SnapshotInput{
		Root: root, Files: repo.RoleFiles{Targets: targetsJSON}, Layouts: []tuf.Layout{r.Layout},
	}, now)
	if err != nil {
		return publish.Release{}, errors.Wrap(err, "the snapshot")
	}

	snapshotJSON, err := sign(snapshot, r.Keys["online"])
	if err != nil {
		return publish.Release{}, err
	}

	timestamp, err := repo.NewTimestamp(repo.TimestampInput{Root: root, Snapshot: snapshotJSON}, now)
	if err != nil {
		return publish.Release{}, errors.Wrap(err, "the timestamp")
	}

	timestampJSON, err := sign(timestamp, r.Keys["online"])

	return publish.Release{
		Roots: [][]byte{rootJSON}, Targets: targetsJSON, Snapshot: snapshotJSON, Timestamp: timestampJSON,
	}, err
}

func (r *Repository) publish(ctx context.Context, root []byte, now time.Time, build publish.Build) error {
	bucket, err := folder.Open(r.Dir)
	if err != nil {
		return errors.Wrap(err, "the folder")
	}

	defer func() { _ = bucket.Close() }()

	publisher, err := publish.New(publish.Config{
		Bucket: bucket, Provider: folder.Provider, Root: root, Now: func() time.Time { return now },
	})
	if err != nil {
		return errors.Wrap(err, "the repository")
	}

	return errors.Wrap(publisher.Publish(ctx, build), "publishing")
}

func sign[T metadata.Roles](role *metadata.Metadata[T], key *ecdsa.PrivateKey) ([]byte, error) {
	s, err := signer.New(key)
	if err != nil {
		return nil, errors.Wrap(err, "the signer")
	}

	if _, err := role.Sign(s); err != nil {
		return nil, errors.Wrap(err, "signing")
	}

	content, err := role.ToBytes(false)

	return content, errors.Wrap(err, "writing")
}

// Release publishes a role of widget's as whoever holds the online key would, signed by the named
// keys. Files are the archives that aren't published yet.
func (r *Repository) Release(
	ctx context.Context, role *metadata.Metadata[metadata.TargetsType], files fs.FS, now time.Time, signers ...string,
) error {
	signed := &metadata.Metadata[metadata.TargetsType]{Signed: role.Signed}

	for _, name := range signers {
		signature, err := r.Sign(role, name)
		if err != nil {
			return err
		}

		signed.Signatures = append(signed.Signatures, signature)
	}

	content, err := signed.ToBytes(false)
	if err != nil {
		return errors.Wrap(err, "the role")
	}

	rootJSON, err := os.ReadFile(r.Root)
	if err != nil {
		return errors.Wrap(err, "the root")
	}

	root, err := repo.Read[metadata.RootType]("the root", rootJSON)
	if err != nil {
		return errors.Wrap(err, "the root")
	}

	key, err := online.New(root, r.Keys["online"])
	if err != nil {
		return err //nolint:wrapcheck // names the key already
	}

	return r.publish(ctx, rootJSON, now, func(ctx context.Context, published publish.Published) (publish.Release, error) {
		release, err := key.Release(ctx, published, Product, content, now)
		release.Files = files

		return release, err //nolint:wrapcheck // says which file
	})
}

// Stop publishes an outcome as the notary would, signed by the named key, in the place for
// the role with that hash.
func (r *Repository) Stop(outcome countersign.Outcome, role, name string) error {
	sealed, err := countersign.Seal(outcome, r.IDs[name], r.Keys[name])
	if err != nil {
		return errors.Wrap(err, "the outcome")
	}

	dir := filepath.Join(r.Dir, "records", "outcomes")
	if err := os.MkdirAll(dir, folders); err != nil {
		return errors.Wrap(err, "the outcomes")
	}

	return errors.Wrap(os.WriteFile(filepath.Join(dir, role+".json"), sealed, private), "the outcome")
}

// Build writes what a release build leaves behind: an archive for each platform, such as
// "Linux_x86_64", a package, and the checksums of them all.
func Build(dir string, platforms ...string) error {
	if err := os.MkdirAll(dir, folders); err != nil {
		return errors.Wrap(err, "the folder")
	}

	names := []string{Product + "_1.0.0_amd64.deb"}
	for _, platform := range platforms {
		names = append(names, Product+"_"+platform+".tar.gz")
	}

	var sums strings.Builder

	for _, name := range names {
		content := []byte("the contents of " + dir + "/" + name)
		digest := sha256.Sum256(content)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(digest[:]), name)

		if err := os.WriteFile(filepath.Join(dir, name), content, private); err != nil {
			return errors.Wrap(err, name)
		}
	}

	return errors.Wrap(os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(sums.String()), private), "the checksums")
}

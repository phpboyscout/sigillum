// Package online signs the two files that tell clients what is current, the snapshot and
// the timestamp, for a publisher with no notary (sigillum spec 0010 D13).
package online

import (
	"context"
	"crypto"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/publish"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

var (
	// ErrKey is returned for a key that the root doesn't list for this.
	ErrKey = errors.NewSentinel("sigillum.online.key", "that isn't the repository's online key")

	// ErrNotary is returned for a repository that a notary publishes.
	ErrNotary = errors.NewSentinel("sigillum.online.notary", "a notary publishes this repository")

	// ErrExpired is returned when a product's role has expired. No new snapshot can list it, so
	// it stops releases of the other products too.
	ErrExpired = errors.NewSentinel("sigillum.online.expired", "nothing new can be published until these products are signed again")
)

// Signer holds the online key.
type Signer struct {
	root *metadata.Metadata[metadata.RootType]
	key  signature.Signer
}

// New refuses a key that root doesn't list for both files.
func New(root *metadata.Metadata[metadata.RootType], key crypto.Signer) (*Signer, error) {
	public, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		return nil, errors.Wrapf(ErrKey, "%s", err)
	}

	id, err := public.ID()
	if err != nil {
		return nil, errors.Wrap(err, "working out the key's ID")
	}

	for _, name := range []string{metadata.SNAPSHOT, metadata.TIMESTAMP} {
		if role := root.Signed.Roles[name]; role == nil || !slices.Contains(role.KeyIDs, id) {
			return nil, errors.Wrapf(ErrKey, "the root doesn't list %s for the %s", id, name)
		}
	}

	s, err := signer.New(key)
	if err != nil {
		return nil, errors.Wrap(err, "using the key")
	}

	return &Signer{root: root, key: s}, nil
}

// CheckNoNotary refuses a repository where any product has a notary, or is joining one. The
// notary publishes from the moment the first product joins (spec 0010 D17).
func CheckNoNotary(layouts []tuf.Layout) error {
	for _, layout := range layouts {
		if layout.Policy.Notary != tuf.NotaryNone {
			return errors.Wrapf(ErrNotary, "the signed policy for %s says notary is %q", layout.Product, layout.Policy.Notary)
		}
	}

	return nil
}

// Release signs a snapshot and a timestamp for what is published, with one product's role
// replaced. The caller adds the files.
func (s *Signer) Release(
	ctx context.Context, published publish.Published, product string, role []byte, now time.Time,
) (publish.Release, error) {
	products := maps.Clone(published.Products)
	products[product] = role

	snapshot, err := s.snapshot(ctx, published, products, now)
	if err != nil {
		return publish.Release{}, err
	}

	timestamp, err := s.timestamp(published, snapshot, now)

	return publish.Release{Products: map[string][]byte{product: role}, Snapshot: snapshot, Timestamp: timestamp}, err
}

// Refresh signs a new timestamp, and a new snapshot once half of the old one's life is gone.
//
// A snapshot can't be signed while it lists a role that has expired. The timestamp still can,
// so stale is the reason the snapshot wasn't signed, and the release is good without it.
func (s *Signer) Refresh(ctx context.Context, published publish.Published, now time.Time) (release publish.Release, stale, err error) {
	old, err := repo.Read[metadata.SnapshotType](metadata.SNAPSHOT, published.Snapshot)
	if err != nil {
		return publish.Release{}, nil, errors.Wrap(err, "reading the repository")
	}

	life, err := tuf.LifetimeOf(tuf.RoleSnapshot)
	if err != nil {
		return publish.Release{}, nil, errors.Wrap(err, "the snapshot")
	}

	current := published.Snapshot

	if old.Signed.Expires.Sub(now) < life.SignedFor/2 { //nolint:mnd // half
		if release.Snapshot, stale = s.snapshot(ctx, published, published.Products, now); stale == nil {
			current = release.Snapshot
		}
	}

	release.Timestamp, err = s.timestamp(published, current, now)

	return release, stale, err
}

func (s *Signer) snapshot(
	ctx context.Context, published publish.Published, products map[string][]byte, now time.Time,
) ([]byte, error) {
	if err := checkExpired(products, now); err != nil {
		return nil, err
	}

	previous, err := repo.Read[metadata.SnapshotType](metadata.SNAPSHOT, published.Snapshot)
	if err != nil {
		return nil, errors.Wrap(err, "reading the repository")
	}

	targets, err := repo.Read[metadata.TargetsType](metadata.TARGETS, published.Targets)
	if err != nil {
		return nil, errors.Wrap(err, "reading the repository")
	}

	layouts, err := ceremony.Layouts(targets)
	if err != nil {
		return nil, err //nolint:wrapcheck // names the product already
	}

	in := repo.SnapshotInput{
		Root: s.root, Previous: previous, Layouts: layouts,
		Files: repo.RoleFiles{Targets: published.Targets, Products: products},
	}

	snapshot, err := repo.NewSnapshot(in, now)
	if err != nil {
		return nil, errors.Wrap(err, "the snapshot")
	}

	// An unfinished publication may have used the next number.
	if snapshot.Signed.Version, err = published.NextVersion(ctx, metadata.SNAPSHOT); err != nil {
		return nil, errors.Wrap(err, "the snapshot")
	}

	if err := repo.SignSnapshot(snapshot, in, s.key, now); err != nil {
		return nil, errors.Wrap(err, "signing the snapshot")
	}

	content, err := snapshot.ToBytes(false)

	return content, errors.Wrap(err, "writing the snapshot")
}

func checkExpired(products map[string][]byte, now time.Time) error {
	var expired []string

	for _, name := range slices.Sorted(maps.Keys(products)) {
		role, err := repo.Read[metadata.TargetsType](name, products[name])
		if err != nil {
			return errors.Wrap(err, "reading the repository")
		}

		if !role.Signed.Expires.After(now) {
			expired = append(expired, name)
		}
	}

	if expired == nil {
		return nil
	}

	return errors.Wrapf(ErrExpired, "expired: %s", strings.Join(expired, ", "))
}

func (s *Signer) timestamp(published publish.Published, snapshot []byte, now time.Time) ([]byte, error) {
	previous, err := repo.Read[metadata.TimestampType](metadata.TIMESTAMP, published.Timestamp)
	if err != nil {
		return nil, errors.Wrap(err, "reading the repository")
	}

	in := repo.TimestampInput{Root: s.root, Previous: previous, Snapshot: snapshot}

	timestamp, err := repo.NewTimestamp(in, now)
	if err != nil {
		return nil, errors.Wrap(err, "the timestamp")
	}

	if err := repo.SignTimestamp(timestamp, in, s.key, now); err != nil {
		return nil, errors.Wrap(err, "signing the timestamp")
	}

	content, err := timestamp.ToBytes(false)

	return content, errors.Wrap(err, "writing the timestamp")
}

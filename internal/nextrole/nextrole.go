// Package nextrole builds the product role that would follow the published one
// (sigillum spec 0010 D1, D7 and D17).
package nextrole

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
)

var (
	// ErrProduct is returned for a product that the top-level targets don't list.
	ErrProduct = errors.NewSentinel("sigillum.nextrole.product", "nobody may sign that product")

	// ErrVersion is returned for a version that can't be released.
	ErrVersion = errors.NewSentinel("sigillum.nextrole.version", "that version can't be released")
)

// Role is the top-level targets role, or a product's.
type Role = metadata.Metadata[metadata.TargetsType]

// Product is what the repository says about one product now.
type Product struct {
	Layout tuf.Layout
	// Targets is the top-level role.
	Targets *Role
	// Role is the product's own, and nil before its first release.
	Role *Role
	// Number is the lowest version the next role can have. It is usually one more than Role's, but
	// a publication that never finished leaves its number used.
	Number int64
	// Unfinished has the hash of each role that such a publication left with all its signatures, by
	// version. Running it again can still publish it.
	Unfinished map[int64]string
}

// Find picks a product out of the published roles, which have been verified.
func Find(targets, role *Role, product string) (Product, error) {
	layouts, err := ceremony.Layouts(targets)
	if err != nil {
		return Product{}, err //nolint:wrapcheck // names the product already
	}

	i := slices.IndexFunc(layouts, func(l tuf.Layout) bool { return l.Product == product })
	if i < 0 {
		return Product{}, errors.Wrapf(ErrProduct, "the top-level targets don't list %q", product)
	}

	found := Product{Layout: layouts[i], Targets: targets, Role: role, Number: 1}
	if role != nil {
		found.Number = role.Signed.Version + 1
	}

	return found, nil
}

// Next is a role that isn't signed yet, and what it does to the older releases.
type Next struct {
	Role *Role
	// Dropped and Marked are versions from before the product had a notary: those no
	// longer listed, and those kept and marked as not checked by it.
	Dropped, Marked []string
}

// Release adds one version's files to what is published.
func (p Product) Release(files []repo.File, now time.Time) (Next, error) {
	if len(files) == 0 {
		return Next{}, errors.Wrap(ErrVersion, "it has no files")
	}

	version := files[0].Release.Version

	floor, err := p.floor()
	if err != nil {
		return Next{}, err
	}

	if floor != nil && tuf.CompareVersions(version, floor.MinVersion) < 0 {
		return Next{}, errors.Wrapf(ErrVersion, "%s is older than %s, the oldest that may be installed", version, floor.MinVersion)
	}

	next := Next{}

	older, err := p.older(&next)
	if err != nil {
		return Next{}, err
	}

	for _, file := range older {
		if tuf.CompareVersions(file.Release.Version, version) == 0 {
			return Next{}, errors.Wrapf(ErrVersion, "%s is already published, as %s", version, file.Name)
		}
	}

	next.Role, err = repo.NewProduct(p.Layout, p.Number, append(older, files...), floor, now)

	return next, errors.Wrapf(err, "building the next role of %s", p.Layout.Product)
}

func (p Product) floor() (*tuf.Floor, error) {
	if p.Role == nil {
		return nil, nil //nolint:nilnil // nothing is published, so there is no floor
	}

	file := p.Role.Signed.Targets[p.Layout.FloorTarget()]
	if file == nil {
		return nil, nil //nolint:nilnil // a product needn't have a floor
	}

	if file.Custom == nil {
		return nil, errors.Wrapf(tuf.ErrInvalidFloor, "%s has no custom data", p.Layout.FloorTarget())
	}

	floor, err := tuf.ParseFloor(*file.Custom)

	return &floor, errors.Wrap(err, p.Layout.FloorTarget())
}

// Releases is every archive that Role lists. One that no notary checked is marked, if the product
// has a notary.
func (p Product) Releases() ([]tuf.Release, error) {
	if p.Role == nil {
		return nil, nil
	}

	var releases []tuf.Release

	unchecked := p.Unchecked()

	for _, name := range slices.Sorted(maps.Keys(p.Role.Signed.Targets)) {
		file, err := p.file(name)
		if err != nil {
			return nil, err
		}

		if file == nil {
			continue
		}

		if unchecked {
			file.Release.Notary = tuf.NotaryNone
		}

		releases = append(releases, file.Release)
	}

	return releases, nil
}

// Unchecked reports whether the product is getting a notary that hasn't signed its role yet.
// Once the policy requires a notary, no product still lacks its signature. An older role could
// then only look unsigned because the notary has a new key.
func (p Product) Unchecked() bool {
	return p.Role != nil && p.Layout.Policy.Notary == tuf.NotaryJoining && !p.notarised()
}

// older is every release that stays listed.
func (p Product) older(next *Next) ([]repo.File, error) {
	if p.Role == nil {
		return nil, nil
	}

	var files []repo.File

	unchecked := p.Unchecked()

	for _, name := range slices.Sorted(maps.Keys(p.Role.Signed.Targets)) {
		file, err := p.file(name)
		if err != nil {
			return nil, err
		}

		if file == nil {
			continue
		}

		if unchecked && p.Layout.Policy.Older != tuf.OlderKeep {
			next.Dropped = addVersion(next.Dropped, file.Release.Version)

			continue
		}

		if unchecked {
			file.Release.Notary = tuf.NotaryNone
			next.Marked = addVersion(next.Marked, file.Release.Version)
		}

		files = append(files, *file)
	}

	return files, nil
}

// file is nil for an entry that the next role gets afresh: its floor, or a "latest".
func (p Product) file(name string) (*repo.File, error) {
	target := p.Role.Signed.Targets[name]
	if name == p.Layout.FloorTarget() {
		return nil, nil //nolint:nilnil // the doc comment says what nil means
	}

	if target.Custom == nil {
		return nil, errors.Wrapf(tuf.ErrInvalidRelease, "%s has none", name)
	}

	if _, err := tuf.ParseLatest(*target.Custom); err == nil {
		return nil, nil //nolint:nilnil // the doc comment says what nil means
	}

	release, err := tuf.ParseRelease(*target.Custom)
	if err != nil {
		return nil, errors.Wrap(err, name)
	}

	// The release's own entry is written over this copy of it.
	extra := map[string]json.RawMessage{}
	if err := json.Unmarshal(*target.Custom, &extra); err != nil {
		return nil, errors.Wrap(err, name)
	}

	return &repo.File{
		Name: name, Length: target.Length, SHA256: target.Hashes["sha256"], Release: release, Extra: extra,
	}, nil
}

// notarised reports whether the notary signed the published role.
func (p Product) notarised() bool {
	alone := metadata.Targets()
	alone.Signed.Delegations = &metadata.Delegations{
		Keys: p.Targets.Signed.Delegations.Keys,
		Roles: []metadata.DelegatedRole{{
			Name: p.Layout.Product, KeyIDs: p.Layout.Policy.Required[tuf.NotarySigner], Threshold: 1,
		}},
	}

	return alone.VerifyDelegate(p.Layout.Product, p.Role) == nil
}

func addVersion(versions []string, version string) []string {
	if slices.Contains(versions, version) {
		return versions
	}

	return slices.SortedFunc(slices.Values(append(versions, version)), tuf.CompareVersions)
}

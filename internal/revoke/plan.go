package revoke

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"time"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-trust/revocation"
)

// Request is what the operator asked for.
type Request struct {
	Tool string
	// Previous is the last list, from revocation.Authority.Verify. It is nil
	// only for a tool's first list.
	Previous *revocation.List
	// NewAuthority says that another key signed Previous.
	NewAuthority bool
	Keys         []Key
	Builds       []Build
	HostVersions []string
	// Since dates the new entries. It only affects messages.
	Since time.Time
	Now   time.Time
}

// Plan is the list to sign, and how it differs from the one before it.
type Plan struct {
	List revocation.List
	// Keys, Builds and HostVersions are the entries the previous list lacks.
	Keys         []Key
	Builds       []Build
	HostVersions []string
	// Held names the requested entries the previous list already has.
	Held []string
	// Carried is the previous list, or an empty one.
	Carried revocation.List
}

// Adds reports whether the plan revokes anything new.
func (p *Plan) Adds() bool {
	return len(p.Keys)+len(p.Builds)+len(p.HostVersions) > 0
}

// NewPlan carries every entry of the previous list and adds the new ones. The
// list it returns is known to be one the library will sign.
func NewPlan(req Request) (Plan, error) {
	p := Plan{List: revocation.List{
		Schema: revocation.Schema, Tool: req.Tool, Epoch: 1, IssuedAt: req.Now,
	}}

	renamed := false

	if prev := req.Previous; prev != nil {
		p.Carried = *prev
		p.List.Keys = slices.Clone(prev.Keys)
		p.List.Builds = slices.Clone(prev.Builds)
		p.List.HostVersions = slices.Clone(prev.HostVersions)

		if renamed = prev.Tool != req.Tool; !renamed {
			p.List.Epoch = prev.Epoch + 1
		}
	}

	if err := p.add(req); err != nil {
		return Plan{}, err
	}

	if !p.Adds() && req.Previous != nil && !req.NewAuthority && !renamed {
		return Plan{}, nothingNew(p.Held)
	}

	return p, rehearse(p.List, req.Previous)
}

func nothingNew(held []string) error {
	if len(held) > 0 {
		return errors.Newf("nothing to sign: the previous list already revokes %s", strings.Join(held, ", "))
	}

	return errors.New("nothing to revoke: pass --key-file, --build-file, --build or --host-version")
}

func (p *Plan) add(req Request) error {
	seen := map[string]bool{}

	for _, k := range req.Keys {
		held := slices.ContainsFunc(p.Carried.Keys, func(c revocation.Key) bool { return c.Fingerprint == k.Fingerprint })

		isNew, err := p.sort(seen, k.Fingerprint, held)
		if err != nil {
			return err
		}

		if isNew {
			p.Keys = append(p.Keys, k)
			p.List.Keys = append(p.List.Keys, revocation.Key{Fingerprint: k.Fingerprint, Since: req.Since})
		}
	}

	for _, b := range req.Builds {
		held := slices.ContainsFunc(p.Carried.Builds, func(c revocation.Build) bool { return c.Digest == b.Digest })

		isNew, err := p.sort(seen, b.Digest, held)
		if err != nil {
			return err
		}

		if isNew {
			p.Builds = append(p.Builds, b)
			p.List.Builds = append(p.List.Builds, revocation.Build{Digest: b.Digest, Since: req.Since})
		}
	}

	for _, v := range req.HostVersions {
		v = strings.TrimPrefix(v, "v")
		held := slices.ContainsFunc(p.Carried.HostVersions, func(c revocation.HostVersion) bool { return c.Version == v })

		isNew, err := p.sort(seen, v, held)
		if err != nil {
			return err
		}

		if isNew {
			p.HostVersions = append(p.HostVersions, v)
			p.List.HostVersions = append(p.List.HostVersions, revocation.HostVersion{Version: v, Since: req.Since})
		}
	}

	return nil
}

// sort reports whether id is new. A repeat in one run is refused, because it is
// likely one platform's file given twice and another's forgotten.
func (p *Plan) sort(seen map[string]bool, id string, held bool) (bool, error) {
	if seen[id] {
		return false, errors.Newf("%s is given more than once; is one of the files the wrong one?", id)
	}

	seen[id] = true

	if held {
		p.Held = append(p.Held, id)
	}

	return !held, nil
}

// rehearse signs with a throwaway key, so that every rule the library has is
// checked before the operator is asked anything.
func rehearse(l revocation.List, previous *revocation.List) error {
	_, throwaway, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.Wrap(err, "generating a throwaway key")
	}

	_, _, err = revocation.Sign(throwaway, l, previous)

	return err //nolint:wrapcheck // the library names the rule the list breaks
}

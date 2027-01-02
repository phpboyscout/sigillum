// Package ceremony prepares, signs and checks the files that say who may sign: a
// TUF repository's root and top-level targets (sigillum spec 0010 D9, D10).
//
// It works on folders alone and never uses the network.
package ceremony

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
)

var (
	// ErrPlan is returned for a plan that can't be carried out.
	ErrPlan = errors.NewSentinel("sigillum.ceremony.plan", "the plan is not valid")

	// ErrShape is returned for a root or top-level targets that breaks a rule of
	// ours which TUF doesn't have.
	ErrShape = errors.NewSentinel("sigillum.ceremony.shape", "the files break a rule about who signs")

	// ErrFolder is returned for a folder that doesn't hold what it should.
	ErrFolder = errors.NewSentinel("sigillum.ceremony.folder", "the folder is not valid")

	// ErrNotListed is returned for a key that none of the files list.
	ErrNotListed = errors.NewSentinel("sigillum.ceremony.not_listed", "none of these files list this key")
)

type (
	root    = metadata.Metadata[metadata.RootType]
	targets = metadata.Metadata[metadata.TargetsType]
)

// ciSigner is the name of the pipeline among a policy's required signers.
const ciSigner = "ci"

// State is a root with the top-level targets that go with it.
type State struct {
	Root    *root
	Targets *targets
	Layouts []tuf.Layout
}

// Fingerprint identifies a root by its content and not its signatures, so it is the
// same before and after the root is signed.
func Fingerprint(root *root) (string, error) {
	content, err := cjson.EncodeCanonical(root.Signed)
	if err != nil {
		return "", errors.Wrap(err, "encoding the root")
	}

	sum := sha256.Sum256(content)

	return hex.EncodeToString(sum[:]), nil
}

// readLayouts works out what each product's policy says from the signed file alone.
func readLayouts(targets *targets) ([]tuf.Layout, error) {
	if targets.Signed.Delegations == nil {
		return nil, errors.Wrap(ErrShape, "the top-level targets list no products")
	}

	layouts := make([]tuf.Layout, 0, len(targets.Signed.Delegations.Roles))

	for _, role := range targets.Signed.Delegations.Roles {
		layout := tuf.Layout{Product: role.Name}

		file := targets.Signed.Targets[layout.PolicyTarget()]
		if file == nil || file.Custom == nil {
			return nil, errors.Wrapf(ErrShape, "%s has no signer policy called %s", role.Name, layout.PolicyTarget())
		}

		policy, err := tuf.ParsePolicy(*file.Custom)
		if err != nil {
			return nil, errors.Wrap(err, role.Name)
		}

		layout.Policy = policy
		layouts = append(layouts, layout)
	}

	return layouts, nil
}

// checkShape holds the files to the rules that TUF, and signing-tuf, leave open. Before
// is what was in force until then, if anything was.
func checkShape(before, s State) error {
	for _, keys := range []map[string]*metadata.Key{s.Root.Signed.Keys, s.Targets.Signed.Delegations.Keys} {
		for id, key := range keys {
			if err := checkP256(key); err != nil {
				return errors.Wrapf(ErrShape, "key %s: %s", id, err)
			}
		}
	}

	online, err := onlineKey(s.Root)
	if err != nil {
		return err
	}

	for _, layout := range s.Layouts {
		if err := checkPolicyShape(layout.Policy); err != nil {
			return errors.Wrapf(ErrShape, "%s: %s", layout.Product, err)
		}

		if slices.Contains(layout.Policy.KeyIDs(), online) {
			return errors.Wrapf(ErrShape, "%s lists the online key as one of its own, so the job that publishes could sign releases", layout.Product)
		}
	}

	return checkOffline(before, s)
}

// checkOffline refuses an offline role that lists a key which signs without a person,
// or did until this step.
func checkOffline(before, after State) error {
	unattended := map[string]string{}

	for _, s := range []State{before, after} {
		if err := s.unattended(unattended); err != nil {
			return err
		}
	}

	for _, role := range []string{metadata.ROOT, metadata.TARGETS} {
		for _, id := range after.Root.Signed.Roles[role].KeyIDs {
			if whose, ok := unattended[id]; ok {
				return errors.Wrapf(ErrShape, "one of the %s keys is or was %s, so whatever signs with it could help to change who signs releases", role, whose)
			}
		}
	}

	return nil
}

// unattended adds the keys that sign without a person to keys, with what each one is.
func (s State) unattended(keys map[string]string) error {
	if s.Root == nil {
		return nil // nothing is published yet
	}

	online, err := onlineKey(s.Root)
	if err != nil {
		return err
	}

	keys[online] = "the online key"

	for _, layout := range s.Layouts {
		for name, ids := range layout.Policy.Required {
			for _, id := range ids {
				keys[id] = layout.Product + "'s " + name + " key"
			}
		}
	}

	return nil
}

func checkPolicyShape(policy tuf.Policy) error {
	if _, ok := policy.Required[ciSigner]; !ok {
		return errors.Newf("no required signer is called %q", ciSigner)
	}

	for name := range policy.Required {
		if name != ciSigner && name != tuf.NotarySigner {
			return errors.Newf("it requires a signer called %q, and sigillum has no command to sign as one", name)
		}
	}

	if policy.Review == tuf.ReviewDelegated {
		return errors.New("its review is delegated, which tools refuse")
	}

	return nil
}

func checkP256(key *metadata.Key) error {
	public, err := key.ToPublicKey()
	if err != nil {
		return err //nolint:wrapcheck // the caller names the key
	}

	if public, ok := public.(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P256() {
		return errors.New("it is not an ECDSA P-256 key")
	}

	return nil
}

// onlineKey is the one key that signs both the snapshot and the timestamp.
func onlineKey(root *root) (string, error) {
	snapshot, timestamp := root.Signed.Roles[metadata.SNAPSHOT], root.Signed.Roles[metadata.TIMESTAMP]
	if snapshot == nil || timestamp == nil || len(snapshot.KeyIDs) != 1 || !slices.Equal(snapshot.KeyIDs, timestamp.KeyIDs) {
		return "", errors.Wrap(ErrShape, "one online key must sign both the snapshot and the timestamp")
	}

	return snapshot.KeyIDs[0], nil
}

// signedBy reports whether role carries a valid signature by key. go-tuf exports no
// check of a single signature, so it is asked about a root that lists this key alone.
func signedBy(name string, role any, id string, key *metadata.Key) bool {
	if key == nil {
		return false
	}

	alone := metadata.Root()
	alone.Signed.Keys = map[string]*metadata.Key{id: key}
	alone.Signed.Roles[name] = &metadata.Role{KeyIDs: []string{id}, Threshold: 1}

	return alone.VerifyDelegate(name, role) == nil
}

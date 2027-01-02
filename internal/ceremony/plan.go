package ceremony

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"go.yaml.in/yaml/v3"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
)

const (
	planVersion = 1
	// defaultNeeded is how many offline keys must sign unless a plan says otherwise
	// (spec 0010 D13).
	defaultNeeded = 2
)

// Plan is who should be able to sign, once every step is published.
type Plan struct {
	roles    repo.TopLevel
	products []product
	keys     keyring
}

// product is a layout, with the keys that each approver's replaces.
type product struct {
	tuf.Layout

	approvers []approver
}

type approver struct {
	key      string
	replaces []string
}

// keyring holds every key met so far by its ID, and the file each came from.
type keyring struct {
	keys  map[string]*metadata.Key
	files map[string]string
}

type planFile struct {
	Version  int           `yaml:"version"`
	Root     planHolders   `yaml:"root"`
	Targets  planHolders   `yaml:"targets"`
	Online   string        `yaml:"online"`
	Products []planProduct `yaml:"products"`
}

type planHolders struct {
	Keys   []string `yaml:"keys"`
	Needed *int     `yaml:"needed"`
}

type planProduct struct {
	Name      string         `yaml:"name"`
	Notary    *tuf.Notary    `yaml:"notary"`
	Older     tuf.Older      `yaml:"older"`
	Approvals *int           `yaml:"approvals"`
	CIKey     string         `yaml:"ci_key"`
	NotaryKey string         `yaml:"notary_key"`
	Approvers []planApprover `yaml:"approvers"`
}

type planApprover struct {
	Key      string   `yaml:"key"`
	Replaces []string `yaml:"replaces"`
}

// ReadPlan reads a plan and the public keys it names, whose paths are relative to it.
func ReadPlan(path string) (*Plan, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "reading the plan")
	}

	var file planFile

	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)

	if err := decoder.Decode(&file); err != nil {
		return nil, errors.Wrapf(ErrPlan, "%s: %s", path, err)
	}

	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.Wrapf(ErrPlan, "%s holds more than one document", path)
	}

	if file.Version != planVersion {
		return nil, errors.Wrapf(ErrPlan, "version is %d, and this sigillum reads %d", file.Version, planVersion)
	}

	reader := planReader{dir: filepath.Dir(path), keyring: keyring{keys: map[string]*metadata.Key{}, files: map[string]string{}}}

	plan, err := reader.plan(file)
	if err != nil {
		return nil, errors.Wrapf(ErrPlan, "%s", err)
	}

	return plan, nil
}

type planReader struct {
	keyring

	dir string
}

func (r planReader) plan(file planFile) (*Plan, error) {
	plan := &Plan{keys: r.keyring}

	var err error
	if plan.roles.Root, err = r.holders("root", file.Root); err != nil {
		return nil, err
	}

	if plan.roles.Targets, err = r.holders("targets", file.Targets); err != nil {
		return nil, err
	}

	online, err := r.key("online", file.Online)
	if err != nil {
		return nil, err
	}

	plan.roles.Snapshot = repo.Keyholders{Keys: []*metadata.Key{r.keys[online]}, Threshold: 1}
	plan.roles.Timestamp = plan.roles.Snapshot

	if len(file.Products) == 0 {
		return nil, errors.New("it lists no products")
	}

	for _, entry := range file.Products {
		if slices.ContainsFunc(plan.products, func(p product) bool { return p.Product == entry.Name }) {
			return nil, errors.Newf("product %q is listed twice", entry.Name)
		}

		read, err := r.product(entry)
		if err != nil {
			return nil, errors.Wrapf(err, "product %q", entry.Name)
		}

		plan.products = append(plan.products, read)
	}

	return plan, nil
}

func (r planReader) holders(role string, holders planHolders) (repo.Keyholders, error) {
	needed := defaultNeeded
	if holders.Needed != nil {
		needed = *holders.Needed
	}

	out := repo.Keyholders{Threshold: needed}
	seen := map[string]bool{}

	for _, file := range holders.Keys {
		id, err := r.key(role, file)
		if err != nil {
			return out, err
		}

		if seen[id] {
			return out, errors.Newf("%s lists the key in %s twice", role, file)
		}

		seen[id] = true
		out.Keys = append(out.Keys, r.keys[id])
	}

	if needed < 1 || needed > len(out.Keys) {
		return out, errors.Newf("%s needs %d signatures and lists %d keys; say how many with \"needed\"", role, needed, len(out.Keys))
	}

	return out, nil
}

func (r planReader) product(entry planProduct) (product, error) {
	out := product{Layout: tuf.Layout{Product: entry.Name, Policy: tuf.Policy{
		Notary: tuf.NotaryRequired, Required: map[string][]string{}, Approvals: 1, Older: entry.Older,
	}}}
	policy := &out.Policy

	if entry.Notary != nil {
		policy.Notary = *entry.Notary
	}

	if entry.Approvals != nil {
		policy.Approvals = *entry.Approvals
	}

	signers := map[string]string{ciSigner: entry.CIKey}

	switch {
	case policy.Notary != tuf.NotaryNone:
		signers[tuf.NotarySigner], policy.Review = entry.NotaryKey, tuf.ReviewStrict
	case entry.NotaryKey != "":
		return out, errors.New("it has a notary_key, and says notary: none")
	}

	for name, file := range signers {
		id, err := r.key(name+"_key", file)
		if err != nil {
			return out, err
		}

		policy.Required[name] = []string{id}
	}

	for _, entry := range entry.Approvers {
		approver, err := r.approver(entry)
		if err != nil {
			return out, err
		}

		out.approvers = append(out.approvers, approver)
		policy.Approvers = append(policy.Approvers, []string{approver.key})
	}

	return out, out.Validate() //nolint:wrapcheck // the caller names the product
}

func (r planReader) approver(entry planApprover) (approver, error) {
	id, err := r.key("an approver's key", entry.Key)
	if err != nil {
		return approver{}, err
	}

	out := approver{key: id}

	for _, old := range entry.Replaces {
		// The file may have gone with the key, so its ID will do.
		if !keyID.MatchString(old) {
			if old, err = r.key("replaces", old); err != nil {
				return out, err
			}
		}

		if old == id {
			return out, errors.Newf("%s replaces itself", entry.Key)
		}

		out.replaces = append(out.replaces, old)
	}

	return out, nil
}

var keyID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// key reads a public key and returns its ID.
func (r planReader) key(what, file string) (string, error) {
	if file == "" {
		return "", errors.Newf("it gives no file for %s", what)
	}

	path := file
	if !filepath.IsAbs(path) {
		path = filepath.Join(r.dir, path)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return "", errors.Wrap(err, what)
	}

	key, err := ParsePublicKey(content)
	if err != nil {
		return "", errors.Wrapf(err, "%s: %s", what, file)
	}

	id, err := key.ID()
	if err != nil {
		return "", errors.Wrapf(err, "%s: %s", what, file)
	}

	r.keys[id] = key
	if r.files[id] == "" {
		r.files[id] = file
	}

	return id, nil
}

// ParsePublicKey reads one ECDSA P-256 public key from PEM.
func ParsePublicKey(content []byte) (*metadata.Key, error) {
	block, rest := pem.Decode(content)

	switch {
	case block == nil:
		return nil, errors.New("it is not a PEM file")
	case block.Type != "PUBLIC KEY":
		return nil, errors.Newf("it holds a %q, and a plan needs a \"PUBLIC KEY\"", block.Type)
	case len(bytes.TrimSpace(rest)) != 0:
		return nil, errors.New("it holds more than one public key")
	}

	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.Wrap(err, "reading the public key")
	}

	key, err := metadata.KeyFromPublicKey(public)
	if err != nil {
		return nil, errors.Wrap(err, "reading the public key")
	}

	return key, checkP256(key)
}

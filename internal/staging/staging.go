// Package staging keeps a product's next release in a bucket until it is published:
// the archives, the role that lists them and the signatures on it (sigillum spec 0010).
//
// Anyone who can write to the bucket can put anything in it. So no name is trusted:
// what is read is hashed and compared, and a signature counts only if it verifies.
package staging

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
)

const (
	filesPrefix   = "files/"
	changesPrefix = "changes/"
	checksumsName = "checksums.txt"
	// A change without this is still being uploaded.
	roleName      = "role.json"
	signaturesDir = "signatures"

	// MaxChecksumsSize is the largest checksums file that is read.
	MaxChecksumsSize = 1 << 20
	maxSignatureSize = 16 << 10
)

var (
	// ErrTaken is returned when something else is already stored under the name.
	ErrTaken = errors.NewSentinel("sigillum.staging.taken", "staging already holds something else there")

	// ErrMissing is returned for something that staging doesn't hold.
	ErrMissing = errors.NewSentinel("sigillum.staging.missing", "staging doesn't hold it")

	// ErrChanged is returned for content that isn't what its name says.
	ErrChanged = errors.NewSentinel("sigillum.staging.changed", "the content isn't what its name says")

	// ErrSignature is returned for a signature that doesn't verify.
	ErrSignature = errors.NewSentinel("sigillum.staging.signature", "the signature doesn't verify")
)

// Role is a product's role.
type Role = metadata.Metadata[metadata.TargetsType]

// Change is a product's role, before it is published.
type Change struct {
	Product string
	// Hash names the change. It covers the role without its signatures.
	Hash string
	Role *Role
}

// Name hashes a role without its signatures, which is what a change is called.
func Name(role *Role) (string, error) {
	content, err := cjson.EncodeCanonical(role.Signed)
	if err != nil {
		return "", errors.Wrap(err, "encoding the role")
	}

	sum := sha256.Sum256(content)

	return hex.EncodeToString(sum[:]), nil
}

// Store is a staging bucket.
type Store struct{ bucket *blob.Bucket }

// New returns the store in bucket, which the caller closes.
func New(bucket *blob.Bucket) *Store { return &Store{bucket: bucket} }

// PutFile stores an archive under its SHA-256, in hex. It reports false when one of
// that length is there already. Whoever reads it hashes it, so a wrong one is found then.
func (s *Store) PutFile(ctx context.Context, sum string, size int64, content io.Reader) (bool, error) {
	if !isHash(sum) {
		return false, errors.Newf("%q isn't a SHA-256", sum)
	}

	name := filesPrefix + sum

	found, err := s.bucket.Attributes(ctx, name)
	if err == nil {
		if found.Size != size {
			return false, errors.Wrap(ErrTaken, name)
		}

		return false, nil
	}

	if gcerrors.Code(err) != gcerrors.NotFound {
		return false, errors.Wrap(err, name)
	}

	return s.upload(ctx, name, sum, size, content)
}

func (s *Store) upload(ctx context.Context, name, sum string, size int64, content io.Reader) (bool, error) {
	// Cancelling is the only way to abandon a writer without storing what it has.
	ctx, abandon := context.WithCancel(ctx)
	defer abandon()

	writer, err := s.bucket.NewWriter(ctx, name, &blob.WriterOptions{IfNotExist: true, ContentType: "application/octet-stream"})
	if err != nil {
		return false, errors.Wrap(err, name)
	}

	digest := sha256.New()

	written, err := io.Copy(io.MultiWriter(writer, digest), content)
	if err == nil && (written != size || hexSum(digest) != sum) {
		err = errors.Wrap(ErrChanged, "the file changed while it was uploading")
	}

	if err != nil {
		abandon()

		_ = writer.Close()

		return false, errors.Wrap(err, name)
	}

	if err := writer.Close(); err != nil {
		if gcerrors.Code(err) == gcerrors.FailedPrecondition {
			return false, nil // somebody else has just stored it
		}

		return false, errors.Wrap(err, name)
	}

	return true, nil
}

// OpenFile copies an archive to out, and fails if it isn't the one asked for. Nothing
// written to out may be used until it has returned without an error.
func (s *Store) OpenFile(ctx context.Context, sum string, size int64, out io.Writer) error {
	name := filesPrefix + sum

	reader, err := s.bucket.NewReader(ctx, name, nil)
	if err != nil {
		return missing(err, name)
	}

	defer func() { _ = reader.Close() }()

	digest := sha256.New()

	written, err := io.Copy(io.MultiWriter(out, digest), io.LimitReader(reader, size+1))
	if err != nil {
		return errors.Wrap(err, name)
	}

	if written != size || hexSum(digest) != sum {
		return errors.Wrap(ErrChanged, name)
	}

	return nil
}

// PutChange stores a role without its signatures, and CI's checksums file. Store its
// archives first, because a change can be used as soon as its role is there.
func (s *Store) PutChange(ctx context.Context, product string, role *Role, checksums []byte) (Change, error) {
	if err := tuf.CheckProductName(product); err != nil {
		return Change{}, err //nolint:wrapcheck // the library names the rule
	}

	sum, err := Name(role)
	if err != nil {
		return Change{}, err
	}

	unsigned := &Role{Signed: role.Signed, Signatures: []metadata.Signature{}}

	content, err := unsigned.ToBytes(false)
	if err != nil {
		return Change{}, errors.Wrap(err, "encoding the role")
	}

	change := Change{Product: product, Hash: sum, Role: unsigned}

	if checksums != nil {
		if err := s.putOnce(ctx, change.path(checksumsName), checksums, MaxChecksumsSize); err != nil {
			return Change{}, err
		}
	}

	return change, s.putOnce(ctx, change.path(roleName), content, tuf.MaxTargetsSize)
}

// Changes are the product's changes that have finished uploading, in order of name.
// It leaves out any whose role isn't the one it is named after.
func (s *Store) Changes(ctx context.Context, product string) ([]Change, error) {
	if err := tuf.CheckProductName(product); err != nil {
		return nil, err //nolint:wrapcheck // the library names the rule
	}

	var changes []Change

	list := s.bucket.List(&blob.ListOptions{Prefix: changesPrefix + product + "/", Delimiter: "/"})

	for {
		object, err := list.Next(ctx)
		if errors.Is(err, io.EOF) {
			return changes, nil
		}

		if err != nil {
			return nil, errors.Wrap(err, "listing staging")
		}

		sum := path.Base(object.Key)
		if !object.IsDir || !isHash(sum) {
			continue
		}

		change, err := s.Change(ctx, product, sum)
		if errors.Is(err, ErrMissing) || errors.Is(err, ErrChanged) {
			continue
		}

		if err != nil {
			return nil, err
		}

		changes = append(changes, change)
	}
}

// Change reads the change that a hash names.
func (s *Store) Change(ctx context.Context, product, sum string) (Change, error) {
	if err := tuf.CheckProductName(product); err != nil {
		return Change{}, err //nolint:wrapcheck // the library names the rule
	}

	if !isHash(sum) {
		return Change{}, errors.Newf("%q isn't the hash of a role", sum)
	}

	change := Change{Product: product, Hash: sum}
	name := change.path(roleName)

	content, err := s.read(ctx, name, tuf.MaxTargetsSize)
	if err != nil {
		return Change{}, err
	}

	role, err := repo.Read[metadata.TargetsType](name, content)
	if err != nil {
		return Change{}, errors.Wrapf(ErrChanged, "%s", err)
	}

	got, err := Name(role)
	if err != nil {
		return Change{}, err
	}

	if got != sum {
		return Change{}, errors.Wrap(ErrChanged, name)
	}

	// Signatures are read one by one, and only from their own files.
	role.ClearSignatures()
	change.Role = role

	return change, nil
}

// Checksums is CI's checksums file. Nothing vouches for it until its lines have been
// compared with the role.
func (s *Store) Checksums(ctx context.Context, change Change) ([]byte, error) {
	return s.read(ctx, change.path(checksumsName), MaxChecksumsSize)
}

// PutSignature stores one signature on a change, once it has verified under a key that
// targets, the top-level role, lists for the product.
func (s *Store) PutSignature(ctx context.Context, targets *Role, change Change, signature metadata.Signature) error {
	if !isHash(signature.KeyID) || !verifies(targets, change, signature) {
		return errors.Wrapf(ErrSignature, "%s", signature.KeyID)
	}

	content, err := json.Marshal(signature)
	if err != nil {
		return errors.Wrap(err, "encoding the signature")
	}

	err = s.putOnce(ctx, change.signature(signature.KeyID), content, maxSignatureSize)
	if !errors.Is(err, ErrTaken) {
		return err
	}

	// ECDSA gives another signature each time, so an earlier one is as good.
	earlier, readErr := s.signature(ctx, targets, change, signature.KeyID)
	if readErr != nil {
		return readErr
	}

	if earlier == nil {
		return err
	}

	return nil
}

// Signed returns the change's role with every stored signature that verifies under a key
// that targets lists for the product. Others are left out, since anyone could have put them there.
func (s *Store) Signed(ctx context.Context, targets *Role, change Change) (*Role, error) {
	role := &Role{Signed: change.Role.Signed, Signatures: []metadata.Signature{}}

	for _, id := range slices.Sorted(slices.Values(delegated(targets, change.Product).KeyIDs)) {
		signature, err := s.signature(ctx, targets, change, id)
		if err != nil {
			return nil, err
		}

		if signature != nil {
			role.Signatures = append(role.Signatures, *signature)
		}
	}

	return role, nil
}

// signature is nil when there isn't one that verifies.
func (s *Store) signature(ctx context.Context, targets *Role, change Change, id string) (*metadata.Signature, error) {
	content, err := s.read(ctx, change.signature(id), maxSignatureSize)
	if errors.Is(err, ErrMissing) || errors.Is(err, ErrChanged) {
		return nil, nil //nolint:nilnil // the doc comment says what nil means
	}

	if err != nil {
		return nil, err
	}

	var signature metadata.Signature

	readable := json.Unmarshal(content, &signature) == nil
	if !readable || signature.KeyID != id || !verifies(targets, change, signature) {
		return nil, nil //nolint:nilnil // the doc comment says what nil means
	}

	return &metadata.Signature{KeyID: id, Signature: signature.Signature}, nil
}

// verifies asks go-tuf about one signature, by making its key the only one that counts.
func verifies(targets *Role, change Change, signature metadata.Signature) bool {
	role := delegated(targets, change.Product)
	if !slices.Contains(role.KeyIDs, signature.KeyID) {
		return false
	}

	role.KeyIDs, role.Threshold = []string{signature.KeyID}, 1
	alone := metadata.Targets()
	alone.Signed.Delegations = &metadata.Delegations{
		Keys:  targets.Signed.Delegations.Keys,
		Roles: []metadata.DelegatedRole{role},
	}

	signed := &Role{Signed: change.Role.Signed, Signatures: []metadata.Signature{signature}}

	return alone.VerifyDelegate(change.Product, signed) == nil
}

func delegated(targets *Role, product string) metadata.DelegatedRole {
	if targets.Signed.Delegations != nil {
		for _, role := range targets.Signed.Delegations.Roles {
			if role.Name == product {
				return role
			}
		}
	}

	return metadata.DelegatedRole{Name: product}
}

// putOnce stores content that nothing may replace. The same content again is no error.
func (s *Store) putOnce(ctx context.Context, name string, content []byte, limit int64) error {
	if int64(len(content)) > limit {
		return errors.Newf("%s is %d bytes, and the most that is read is %d", name, len(content), limit)
	}

	err := s.bucket.WriteAll(ctx, name, content, &blob.WriterOptions{IfNotExist: true, ContentType: "application/octet-stream"})
	if err == nil {
		return nil
	}

	if gcerrors.Code(err) != gcerrors.FailedPrecondition {
		return errors.Wrap(err, name)
	}

	found, err := s.read(ctx, name, limit)
	if err != nil && !errors.Is(err, ErrChanged) {
		return err
	}

	if err != nil || !bytes.Equal(found, content) {
		return errors.Wrap(ErrTaken, name)
	}

	return nil
}

func (s *Store) read(ctx context.Context, name string, limit int64) ([]byte, error) {
	reader, err := s.bucket.NewReader(ctx, name, nil)
	if err != nil {
		return nil, missing(err, name)
	}

	defer func() { _ = reader.Close() }()

	content, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, errors.Wrap(err, name)
	}

	if int64(len(content)) > limit {
		return nil, errors.Wrapf(ErrChanged, "%s is over %d bytes", name, limit)
	}

	return content, nil
}

func (c Change) path(name string) string {
	return changesPrefix + c.Product + "/" + c.Hash + "/" + name
}

func (c Change) signature(id string) string { return c.path(signaturesDir + "/" + id) }

func missing(err error, name string) error {
	if gcerrors.Code(err) == gcerrors.NotFound {
		return errors.Wrap(ErrMissing, name)
	}

	return errors.Wrap(err, name)
}

func isHash(s string) bool {
	return len(s) == hex.EncodedLen(sha256.Size) && strings.Trim(s, "0123456789abcdef") == ""
}

func hexSum(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

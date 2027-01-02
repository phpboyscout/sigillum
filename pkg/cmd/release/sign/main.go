package sign

import (
	"crypto"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	tuf "gitlab.com/phpboyscout/go/signing-tuf"
	"gitlab.com/phpboyscout/go/signing-tuf/repo"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
	"gitlab.com/phpboyscout/sigillum/internal/staging"
)

// ErrKey is returned for a key that isn't the pipeline's.
var ErrKey = errors.NewSentinel("sigillum.release.sign.key", "that key can't sign for the pipeline")

// RunSign checks whose key it is before the key is used.
func RunSign(cmd *cobra.Command, p *props.Props, opts *SignOptions) error {
	ctx, now := cmd.Context(), time.Now()

	product, err := releasecmd.Published(ctx, p, cmd, opts.Product, now)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	key, _, err := signcmd.ResolveSigner(ctx, cmd.Flags(), opts.Backend, opts.KeyID)
	if err != nil {
		return err //nolint:wrapcheck // names the backend already
	}

	id, err := pipelineKey(product.Layout.Policy, key)
	if err != nil {
		return err
	}

	bucket, _, err := releasecmd.Staging.Open(ctx, p, cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the setting already
	}

	defer func() { _ = bucket.Close() }()

	store := staging.New(bucket)

	change, err := releasecmd.Pick(ctx, store, product, opts.Role, now)
	if err != nil {
		return err //nolint:wrapcheck // says what staging holds
	}

	signed, err := store.Signed(ctx, product.Targets, change)
	if err != nil {
		return errors.Wrap(err, "reading the signatures")
	}

	done := "Already signed"

	if !slices.ContainsFunc(signed.Signatures, func(s metadata.Signature) bool { return s.KeyID == id }) {
		done = "Signed"

		signature, err := signRole(change.Role, product.Layout, key, now)
		if err != nil {
			return err
		}

		if err := store.PutSignature(ctx, product.Targets, change, signature); err != nil {
			return errors.Wrap(err, "uploading the signature")
		}
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n  Role  %s\n  Key   %s\n", done, opts.Product, change.Hash, id)

	return errors.Wrap(err, "writing the summary")
}

// pipelineKey is the ID of a key that may sign without a person looking. The notary looks for
// itself, so its key isn't one.
func pipelineKey(policy tuf.Policy, key crypto.Signer) (string, error) {
	public, err := metadata.KeyFromPublicKey(key.Public())
	if err != nil {
		return "", errors.Wrapf(ErrKey, "%s", err)
	}

	id, err := public.ID()
	if err != nil {
		return "", errors.Wrap(err, "working out the key's ID")
	}

	for name, keys := range policy.Required {
		if name == tuf.NotarySigner || !slices.Contains(keys, id) {
			continue
		}

		if slices.Contains(policy.Retiring, id) {
			return "", errors.Wrapf(ErrKey, "%s is being replaced, and can't sign anything new", id)
		}

		return id, nil
	}

	return "", errors.Wrapf(ErrKey, "the repository doesn't list %s as the pipeline's", id)
}

func signRole(role *staging.Role, layout tuf.Layout, key crypto.Signer, now time.Time) (metadata.Signature, error) {
	s, err := signer.New(key)
	if err != nil {
		return metadata.Signature{}, errors.Wrap(err, "using the key")
	}

	// It gets its own copy, because signing adds to the role.
	mine := &staging.Role{Signed: role.Signed, Signatures: []metadata.Signature{}}
	if err := repo.SignProduct(mine, layout, s, now); err != nil {
		return metadata.Signature{}, errors.Wrap(err, "signing the role")
	}

	return mine.Signatures[0], nil
}

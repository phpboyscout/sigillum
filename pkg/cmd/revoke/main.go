package revoke

import (
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"
	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-trust/revocation"

	"gitlab.com/phpboyscout/sigillum/internal/revoke"
	"gitlab.com/phpboyscout/sigillum/internal/signcmd"
)

const outputDirPerm = 0o755

// RunRevoke shows a tool's next revocation list, asks, then signs and writes it
// (sigillum spec 0009).
func RunRevoke(cmd *cobra.Command, p *props.Props, opts *RevokeOptions, _ []string) error {
	if !opts.interactive(cmd.InOrStdin(), cmd.OutOrStdout()) {
		return errors.New("revoke asks a question before it signs, so it must run in a terminal; nothing was signed")
	}

	req, err := request(opts)
	if err != nil {
		return err
	}

	listPath := filepath.Join(opts.OutputDir, revocation.ListFile)
	signaturePath := filepath.Join(opts.OutputDir, revocation.SignatureFile)

	if err := signcmd.CheckOutputs(opts.Force, listPath, signaturePath); err != nil {
		return err //nolint:wrapcheck // names the file and the flag already
	}

	signer, backendID, err := signcmd.ResolveSigner(cmd.Context(), cmd.Flags(), opts.Backend, opts.KeyID)
	if err != nil {
		return err //nolint:wrapcheck // worded for the user already
	}

	key, err := signcmd.MinisignPublicKey(signer)
	if err != nil {
		return errors.Wrap(err, "a revocation authority signs with minisign, so --key-id must be an Ed25519 key")
	}

	authority := key.Encode()

	plan, err := planAndConfirm(cmd, opts, &req, authority)
	if err != nil {
		return err
	}

	list, signature, err := sign(signer, authority, plan, req.Previous)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(opts.OutputDir, outputDirPerm); err != nil {
		return errors.Wrap(err, "--output-dir")
	}

	if err := signcmd.WriteSigned("list", listPath, list, signaturePath, signature, opts.Force); err != nil {
		return err //nolint:wrapcheck // names the file already
	}

	p.GetLogger().Info("Wrote revocation list",
		"backend", backendID, "tool", req.Tool, "epoch", plan.List.Epoch, "list", listPath)

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s and %s\n", listPath, signaturePath)

	return errors.Wrap(err, "writing the summary")
}

func planAndConfirm(cmd *cobra.Command, opts *RevokeOptions, req *revoke.Request, authority string) (revoke.Plan, error) {
	if err := readPrevious(req, opts, authority); err != nil {
		return revoke.Plan{}, err
	}

	plan, err := revoke.NewPlan(*req)
	if err != nil {
		return revoke.Plan{}, err //nolint:wrapcheck // names the entry or the rule already
	}

	return plan, confirm(cmd, screen(plan, *req, authority, opts.PreviousAuthority), req.Tool)
}

func request(opts *RevokeOptions) (revoke.Request, error) {
	req := revoke.Request{Tool: opts.Tool, HostVersions: opts.HostVersions, Now: time.Now().UTC().Truncate(time.Second)}

	if opts.Tool == "" || strings.ContainsFunc(opts.Tool, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		return req, errors.Newf("--%s %q is not a tool's name", flagTool, opts.Tool)
	}

	req.Since = req.Now

	if opts.Since != "" {
		since, err := time.Parse(time.RFC3339, opts.Since)
		if err != nil {
			return req, errors.Newf("--%s %q is not an RFC 3339 time", flagSince, opts.Since)
		}

		req.Since = since.UTC()
	}

	err := readFiles(&req, opts)

	return req, err
}

func readFiles(req *revoke.Request, opts *RevokeOptions) error {
	for _, path := range opts.KeyFiles {
		k, err := revoke.ReadKey(path)
		if err != nil {
			return err //nolint:wrapcheck // names the flag and file already
		}

		req.Keys = append(req.Keys, k)
	}

	for _, path := range opts.BuildFiles {
		b, err := revoke.ReadBuild(path)
		if err != nil {
			return err //nolint:wrapcheck // names the flag and file already
		}

		req.Builds = append(req.Builds, b)
	}

	for _, digest := range opts.Builds {
		req.Builds = append(req.Builds, revoke.Build{Digest: digest})
	}

	return nil
}

func readPrevious(req *revoke.Request, opts *RevokeOptions, authority string) error {
	if opts.First {
		return nil
	}

	list, err := os.ReadFile(opts.Previous)
	if err != nil {
		return errors.Wrapf(err, "--%s", flagPrevious)
	}

	signature, err := os.ReadFile(opts.Previous + ".minisig")
	if err != nil {
		return errors.Wrapf(err, "--%s needs its signature beside it", flagPrevious)
	}

	signedBy := authority
	if opts.PreviousAuthority != "" {
		signedBy = opts.PreviousAuthority
	}

	a, err := revocation.NewAuthority(signedBy)
	if err != nil {
		return errors.Wrapf(err, "--%s", flagPreviousAuthority)
	}

	tool := opts.Tool
	if opts.PreviousTool != "" {
		tool = opts.PreviousTool
	}

	req.Previous, err = a.Verify(tool, list, signature)
	req.NewAuthority = strings.TrimSpace(signedBy) != authority

	return errors.Wrapf(hint(err, opts), "--%s %s", flagPrevious, opts.Previous)
}

func hint(err error, opts *RevokeOptions) error {
	switch {
	case errors.Is(err, revocation.ErrSignatureInvalid) && opts.PreviousAuthority == "":
		return errors.Wrapf(err, "not signed by this --key-id; if the tool's authority key has changed, name the old one with --%s",
			flagPreviousAuthority)
	case errors.Is(err, revocation.ErrWrongTool) && opts.PreviousTool == "":
		return errors.Wrapf(err, "if the tool has been renamed, name the old one with --%s", flagPreviousTool)
	default:
		return err
	}
}

// sign checks its own output, so a signer that misbehaves can't publish a list
// that no installed copy would accept.
func sign(signer crypto.Signer, authority string, plan revoke.Plan, previous *revocation.List) (list, signature []byte, err error) {
	list, signature, err = revocation.Sign(signer, plan.List, previous)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // the library names the rule the list breaks
	}

	a, err := revocation.NewAuthority(authority)
	if err != nil {
		return nil, nil, errors.Wrap(err, "reading back the authority key")
	}

	if _, err := a.Verify(plan.List.Tool, list, signature); err != nil {
		return nil, nil, errors.Wrap(err, "the signed list doesn't verify, so nothing was written")
	}

	return list, signature, nil
}

// printable quotes text that could move the cursor or hide part of the screen.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return strconv.Quote(s)
	}

	return s
}

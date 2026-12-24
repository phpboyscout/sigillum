package decrypt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gitlab.com/phpboyscout/go-tool-base/pkg/props"

	"gitlab.com/phpboyscout/go/encryption"

	"gitlab.com/phpboyscout/sigillum/internal/opdest"
	"gitlab.com/phpboyscout/sigillum/internal/openpgp"
	"gitlab.com/phpboyscout/sigillum/internal/opfile"
	"gitlab.com/phpboyscout/sigillum/internal/opfile/opfileafero"
	"gitlab.com/phpboyscout/sigillum/internal/oprun"
	"gitlab.com/phpboyscout/sigillum/internal/termtext"
)

// Errors this command reports.
var (
	// ErrMissingFlag and ErrNoBackends are the spine's, re-exported so
	// errors.Is against either this package's value or oprun's matches, and so
	// the two commands share one declaration rather than a copy each.
	ErrMissingFlag = oprun.ErrMissingFlag
	ErrNoBackends  = oprun.ErrNoBackends

	// ErrStdinTwice means both the certificate and the message were asked for
	// from stdin, which cannot work: reading the first drains it.
	ErrStdinTwice = errors.New("the certificate and the message cannot both come from stdin")

	// ErrTooManyArguments means more than one message was named.
	//
	// Only the first was ever read and the rest were discarded without a word,
	// so an operator who ran the command over a directory of reports was shown
	// one success and told nothing about the others. Refusing is the only
	// honest answer: there is one --output, so decrypting several in one run
	// was never something this could do.
	ErrTooManyArguments = errors.New("only one message can be decrypted at a time")

	// ErrNoUsableSubkey means the certificate's encryption subkey has expired or
	// been revoked, and its parameters could not be read to open old messages.
	ErrNoUsableSubkey = errors.New("the certificate has no encryption subkey left to decrypt with")
)

// RunDecrypt reads an encrypted report and writes its plaintext out.
//
// Exactly one operation needs the private key — the ECDH agreement, performed
// by the key service. Everything else happens here: the key derivation, the
// AES key unwrap, and opening the encrypted-data packet.
func RunDecrypt(ctx context.Context, p *props.Props, opts *DecryptOptions, args []string) error {
	if err := checkFlags(opts, args); err != nil {
		return err
	}

	service, err := oprun.LookupBackend(opts.Backend)
	if err != nil {
		return err
	}

	// Wrapped once. The certificate, the message and the output all go through
	// the same filesystem, and building three adapters over it left that fact
	// to be inferred by checking three call sites — and would let them diverge
	// silently if Wrap ever carried state.
	fsys := opfileafero.Wrap(p.GetFS())

	certificate, closeCert, err := openInput(fsys, opts.Certificate)
	if err != nil {
		return fmt.Errorf("reading the certificate: %w", err)
	}

	defer closeCert()

	// The certificate is the source of truth for the KDF parameters: the
	// derivation binds the subkey's fingerprint, so values that did not come
	// from the certificate the sender used cannot recover anything.
	recipient, err := readRecipient(p.GetLogger(), certificate)
	if err != nil {
		return err
	}

	message, closeMsg, err := openMessage(fsys, args)
	if err != nil {
		return err
	}

	defer closeMsg()

	// Owner-only: a decrypted vulnerability report is the most sensitive
	// thing this tool handles, and leaving it group-readable would undo the
	// point of having encrypted it.
	const plaintextMode = 0o600

	out, err := opdest.Open(fsys, opts.Output, plaintextMode, opts.FollowSymlinks)
	if err != nil {
		return err
	}

	// Unconditional, and safe after a commit. Without it a failed run leaves
	// its temporary file behind, and the common failures here are routine — a
	// message addressed to another key, a truncated paste — so they accumulate,
	// owner-readable, sometimes holding part of a report.
	defer out.Abandon()

	// The preflight in checkFlags compared the path the operator typed. It
	// cannot see a followed symbolic link: an --output that is a link to --key
	// passes it and resolves here to the key itself. Rechecked against the
	// resolved destination, by identity, before a single byte is written —
	// otherwise the decrypted report replaces the private key in a run that
	// exits 0.
	if err := opdest.CheckResolvedNotInput(fsys, out.Path(), decryptInputs(opts, args)...); err != nil {
		return err
	}

	// Wired lazily, and that matters. Decrypt refuses a message addressed to
	// another certificate before it asks for a shared secret, so building the
	// key service up front would spend an API call — and require credentials —
	// to reject something we already knew was not ours.
	deriver := &lazyDeriver{service: service, keyID: opts.Key, log: p.GetLogger()}

	open := func(w io.Writer) error {
		return openpgp.Decrypt(ctx, deriver, recipient, message, w,
			openpgp.OnUnverifiedSignature(func() { warnUnverified(p.GetLogger()) }))
	}

	if err := showReport(p.GetLogger(), out.Writer, termtext.IsTerminal(out.Writer), open); err != nil {
		return err
	}

	// Only now is the destination replaced. A failure above leaves whatever
	// was there untouched — which matters because the common failures are
	// routine: a message addressed to another key, or a truncated paste. A
	// durability-unconfirmed commit is a warning over a written file, not a
	// failure — the report is in place, only its survival across a crash is
	// unconfirmed — which CommitOrWarn handles.
	if err := out.CommitOrWarn(p.GetLogger().Warn); err != nil {
		return err
	}

	// Where it went and whether the mode is exact, said once — see
	// opdest.Report. The mode note used to be logged here and again inside the
	// reporter, so a single narrowing produced two identical lines (#32).
	out.Report(p.GetLogger(), "report decrypted")

	return nil
}

// warner is the sliver of the logger this needs.
//
// Narrowed so the reporting can be tested without standing up a logger, which
// is the difference between this having a test and not.
type warner interface {
	Warn(msg string, args ...any)
}

// reportNotes tells the operator what the parser found and could not decide.
//
// Warnings, not Debug, and not swallowed. certificate.Parse reports a
// revocation it cannot evaluate, and a certificate that did not parse to its
// end, as notes rather than refusals — refusing the first would let anyone
// retire a published encryption key by appending a packet, and refusing the
// second would make a stray trailing octet fatal. Neither is a decision the
// library can make, and the operator is who can: they may hold the revoker's
// key, or know the certificate was truncated in transit.
//
// A note nobody reads is the same silence this was changed to break, which is
// why it is a function with a test rather than a loop inside a long one.
//
// It takes the findings directly rather than reading them off the Recipient,
// because the parser now returns them as their own value — and reports them
// even when parsing failed, so a certificate with no usable subkey but a
// revocation nobody could evaluate still tells the operator what was seen.
func reportNotes(log warner, findings openpgp.Findings) {
	for _, note := range findings {
		log.Warn("the certificate carries something worth checking", "note", note)
	}
}

// showReport writes what open decrypts to out, escaping control characters when
// out is a terminal.
func showReport(log warner, out io.Writer, terminal bool, open func(io.Writer) error) error {
	if !terminal {
		return open(out)
	}

	var report bytes.Buffer
	if err := open(&report); err != nil {
		return err
	}

	text, escaped := termtext.Escape(report.Bytes())
	if escaped {
		log.Warn("the report has control characters, shown here as codes such as \\x1b: " +
			"use --output to save it exactly as sent")
	}

	if _, err := out.Write(text); err != nil {
		return fmt.Errorf("writing the report: %w", err)
	}

	return nil
}

func warnUnverified(log warner) {
	log.Warn("the message is signed, and decrypt does not check signatures: " +
		"don't take the sender's name as proof of who wrote it")
}

// lazyDeriver defers wiring the key service until a secret is actually needed.
//
// It exists to preserve, at the command layer, the property the library
// provides: a message for someone else costs nothing. Constructing the AWS
// deriver eagerly issues a GetPublicKey call, so an eager command would reach
// the network to reject a message it could reject from the certificate alone.
type lazyDeriver struct {
	service encryption.KeyService
	keyID   string
	log     interface {
		Debug(string, ...any)
	}

	deriver encryption.Deriver

	// wired records that construction has been attempted, so a failure is as
	// final as a success for the life of this run.
	wired bool
	err   error
}

func (d *lazyDeriver) wire(ctx context.Context) (encryption.Deriver, error) {
	// The FAILURE is remembered too, not only the success.
	//
	// Caching success alone meant a key service that could not be constructed
	// was rebuilt for every distinct ephemeral point the message carried, up to
	// the derivation ceiling — and for the AWS backend each attempt is a full
	// SDK config load plus a billed kms:GetPublicKey. A message a stranger
	// composed turned one misconfiguration into sixteen of them, and showed the
	// operator the same error sixteen times so they could not tell whether it
	// was one problem or several.
	//
	// Scoped to a single Decrypt, so nothing is remembered across runs and a
	// transient failure is not turned into a permanent verdict.
	if d.wired {
		return d.deriver, d.err
	}

	d.wired = true

	d.log.Debug("wiring the key service", "backend", d.service.Name(), "key", d.keyID)

	deriver, err := d.service.Deriver(ctx, d.keyID)
	if err != nil {
		d.err = fmt.Errorf("wiring the key service: %w", err)

		return nil, d.err
	}

	d.deriver = deriver

	return deriver, nil
}

func (d *lazyDeriver) DeriveSharedSecret(ctx context.Context, peerPoint []byte) ([]byte, error) {
	deriver, err := d.wire(ctx)
	if err != nil {
		return nil, err
	}

	// Returned unwrapped. internal/openpgp's unwrap already prefixes this with
	// "deriving the shared secret", so wrapping it again produced the phrase
	// twice in one line — and the second copy carried no information the first
	// did not, only the impression that two different things had gone wrong.
	return deriver.DeriveSharedSecret(ctx, peerPoint)
}

// CoordinateBytes is asked for after a secret has been derived, so the key
// service is already wired by the time this is reached. If it is not, the
// curve is unknowable and zero is the honest answer — SessionKey rejects it.
func (d *lazyDeriver) CoordinateBytes() int {
	if d.deriver == nil {
		return 0
	}

	return d.deriver.CoordinateBytes()
}

// openMessage opens the message named by the positional argument, or standard
// input when there is none.
//
// The "-" sentinel is decided in openInput and only there. This used to test
// for it too, one line before delegating to the function that tests for it
// again — so the rule lived in two places and could have drifted in either.
func openMessage(fsys opfile.FS, args []string) (io.Reader, func(), error) {
	if len(args) == 0 {
		return os.Stdin, func() {}, nil
	}

	return openInput(fsys, args[0])
}

func openInput(fsys opfile.FS, path string) (io.Reader, func(), error) {
	if path == "-" {
		return os.Stdin, func() {}, nil
	}

	f, err := opfile.Open(fsys, path)
	if err != nil {
		return nil, nil, err
	}

	return f, func() { _ = f.Close() }, nil
}

// ErrOutputOverInput means --output names a file this run is reading.
//
// Re-exported from opdest, which owns both the guard and the destination it
// protects. It used to be declared here, and the certificate command declared
// its own copy of nothing at all: that command staged its output over an input
// with no check for a whole release, because a guard written into one command
// has to be remembered separately for the next.
var ErrOutputOverInput = opdest.ErrOutputOverInput

// checkOutput refuses an --output that names a file this run reads.
//
// The inputs are passed in a fixed order. This function used to build a map and
// range over it, and Go randomises map iteration order, so with both the
// certificate and the message colliding the error named a different one on each
// run — the same defect checkFlags was fixed for, reintroduced two hundred lines
// below the test that guards against it.
func checkOutput(opts *DecryptOptions, args []string) error {
	// --key is an input. Under the local backend it is a PEM path — the e2e
	// suite passes one — so an --output naming it replaced the private key with
	// the decrypted report in a run that exited 0: round 8's top finding,
	// reproduced in this command one day after its sibling was fixed
	// (design-review N2). Under aws-kms the flag carries an alias and the
	// cleaned-string comparison almost never fires; when it does, refusing a
	// file literally named like the alias is the cheap side of the trade.
	//
	// The D4 spine makes this list declarative with a completeness test; until
	// then it is maintained by hand, which is exactly how the omission
	// happened.
	return opdest.CheckNotInput(opts.Output, decryptInputs(opts, args)...)
}

// readRecipient reads the certificate's subkey parameters for decryption,
// treating a withdrawn certificate as a loud warning rather than a refusal.
//
// The findings are reported before the error is weighed, so a certificate that
// yielded no usable subkey still surfaces what the parser noticed on the way. A
// revoked or expired certificate is not fatal here: ReadRecipient returns the
// recipient alongside the standing error because the key still opens messages
// sent before the certificate was withdrawn, so this warns and returns it.
// Anything else is a genuine failure.
func readRecipient(log warner, r io.Reader) (openpgp.Recipient, error) {
	recipient, findings, err := openpgp.ReadRecipient(r)

	reportNotes(log, findings)

	return acceptRecipient(log, recipient, err)
}

// acceptRecipient decides whether a run can go on with what the certificate gave.
func acceptRecipient(log warner, recipient openpgp.Recipient, standing error) (openpgp.Recipient, error) {
	if standing == nil {
		return recipient, nil
	}

	if !withdrawn(standing) {
		return openpgp.Recipient{}, standing
	}

	// An empty recipient matches no message, so going on would report the
	// message as somebody else's.
	if recipient.Fingerprint == ([20]byte{}) {
		return openpgp.Recipient{}, fmt.Errorf("%w: %w", ErrNoUsableSubkey, standing)
	}

	log.Warn("decrypting with a withdrawn certificate: the key still opens messages "+
		"sent before it was withdrawn, but nothing new should be encrypted to it", "reason", standing)

	return recipient, nil
}

// withdrawn reports whether an error is a certificate-standing one — revoked or
// expired — which decryption treats as a loud warning rather than a refusal,
// since the key still opens messages sent before the certificate was withdrawn.
func withdrawn(err error) bool {
	return errors.Is(err, encryption.ErrRevoked) || errors.Is(err, encryption.ErrExpired)
}

// decryptInputs is every file this run reads, named by the flag that supplied
// it. Shared by the lexical preflight (checkOutput) and the post-resolution
// identity check, so the two cannot fall out of step about what an input is.
func decryptInputs(opts *DecryptOptions, args []string) []opdest.Input {
	inputs := []opdest.Input{
		{Flag: "--certificate", Path: opts.Certificate},
		{Flag: "--key", Path: opts.Key},
	}
	if len(args) == 1 {
		inputs = append(inputs, opdest.Input{Flag: "the message", Path: args[0]})
	}

	return inputs
}

// checkFlags refuses the arguments that cannot produce a plaintext.
//
// The stdin pair is the one worth explaining. The certificate and the message
// can each be read from stdin, and the reference documents both — but not that
// they are mutually exclusive. The certificate is read first, and reading it
// drains stdin to EOF, so the message is then empty and the run fails with
// "malformed message: message is empty", pointing the operator at the report
// rather than at the flags.
//
// Refused here rather than left to fail, because the failure names the wrong
// thing and there is no arrangement of the two that works.
func checkFlags(opts *DecryptOptions, args []string) error {
	if err := checkOutput(opts, args); err != nil {
		return err
	}

	if len(args) > 1 {
		return fmt.Errorf("%w: %d were named (%s)", ErrTooManyArguments, len(args), strings.Join(args, ", "))
	}

	// Both named in one message when both are missing, rather than one at a
	// time — the defect N4 found on this side while the certificate command
	// collected them all. Shared through oprun.RequireFlags so they cannot
	// disagree again.
	if err := oprun.RequireFlags(
		oprun.Flag{Name: "--certificate", Value: opts.Certificate},
		oprun.Flag{Name: "--key", Value: opts.Key},
	); err != nil {
		return err
	}

	messageFromStdin := len(args) == 0 || args[0] == "-"

	if opts.Certificate == "-" && messageFromStdin {
		return fmt.Errorf(
			"%w: --certificate - reads the certificate from stdin, which leaves nothing for the message;"+
				" give the certificate or the message as a file", ErrStdinTwice)
	}

	return nil
}

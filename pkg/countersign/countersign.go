// Package countersign holds the signed documents that the approvers of a release
// and an independent notary exchange. Spec 0010 D5 says what each is for.
//
// Text in a document may come from the source under review. Remove its control
// characters before you print it.
package countersign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"fmt"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing-tuf/signer"
)

var (
	// ErrInvalid is returned for a document that doesn't say what its kind must, or
	// says something this version doesn't know.
	ErrInvalid = errors.NewSentinel("sigillum.countersign.invalid", "the document is invalid")

	// ErrWrongKind is returned for a document of another kind.
	ErrWrongKind = errors.NewSentinel("sigillum.countersign.wrong_kind", "the document is of another kind")

	// ErrSignature is returned when none of the keys given signed the document.
	ErrSignature = errors.NewSentinel("sigillum.countersign.signature", "the document has no valid signature by a key that may sign it")

	// ErrTooLarge is returned for a document over its kind's limit.
	ErrTooLarge = errors.NewSentinel("sigillum.countersign.too_large", "the document is too large")
)

// schemaVersion is the version of every document here.
const schemaVersion = 1

const (
	small = 64 << 10
	large = 4 << 20
)

// Document is one of the kinds in this package.
type Document interface {
	Digest | Override | Disclosure | Brake | Proposal | Outcome

	// kind is the DSSE payload type. It is signed, so one kind can't pass as another.
	kind() string
	// limit is the most bytes that the document itself may have.
	limit() int
	validate() error
}

type body[T Document] struct {
	Schema   int `json:"schema"`
	Document T   `json:"document"`
}

type envelope struct {
	PayloadType string              `json:"payloadType"`
	Payload     []byte              `json:"payload"`
	Signatures  []envelopeSignature `json:"signatures"`
}

type envelopeSignature struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

// Seal signs a document. KeyID is the TUF key ID of the key, which must be ECDSA
// P-256.
func Seal[T Document](document T, keyID string, key crypto.Signer) ([]byte, error) {
	if !sha256Hex.MatchString(keyID) {
		return nil, errors.Wrapf(ErrInvalid, "%q is not a key ID", keyID)
	}

	if err := document.validate(); err != nil {
		return nil, err
	}

	payload, err := jsonv2.Marshal(body[T]{Schema: schemaVersion, Document: document})
	if err != nil {
		return nil, errors.Wrapf(ErrInvalid, "%s", err)
	}

	if len(payload) > document.limit() {
		return nil, errors.Wrapf(ErrTooLarge, "%d bytes, and the limit is %d", len(payload), document.limit())
	}

	bridge, err := signer.New(key)
	if err != nil {
		return nil, err
	}

	sig, err := bridge.SignMessage(bytes.NewReader(signedBytes(document.kind(), payload)))
	if err != nil {
		return nil, err
	}

	sealed, err := jsonv2.Marshal(envelope{
		PayloadType: document.kind(), Payload: payload, Signatures: []envelopeSignature{{KeyID: keyID, Sig: sig}},
	})

	return sealed, errors.Wrap(err, "encoding the envelope")
}

// Open reads a document that one of keys signed, and returns the ID of that key.
// Keys maps the TUF key ID of each key that may sign this kind to the key.
//
// It says nothing about whether the document is for the change at hand, or was used
// before. To tell, keep the document itself or a hash of it, never of the sealed
// bytes: a signature can be written another way and still be valid.
func Open[T Document](sealed []byte, keys map[string]crypto.PublicKey) (T, string, error) {
	var none T

	// The rest of the envelope is short.
	if most := base64.StdEncoding.EncodedLen(none.limit()) + small; len(sealed) > most {
		return none, "", errors.Wrapf(ErrTooLarge, "%d bytes, and the limit is %d", len(sealed), most)
	}

	var outer envelope
	if err := jsonv2.Unmarshal(sealed, &outer, jsonv2.RejectUnknownMembers(true)); err != nil {
		return none, "", errors.Wrapf(ErrInvalid, "the envelope cannot be read: %s", err)
	}

	if outer.PayloadType != none.kind() {
		return none, "", errors.Wrapf(ErrWrongKind, "it is %q, not %q", outer.PayloadType, none.kind())
	}

	keyID, err := outer.signedBy(keys)
	if err != nil {
		return none, "", err
	}

	if len(outer.Payload) > none.limit() {
		return none, "", errors.Wrapf(ErrTooLarge, "%d bytes, and the limit is %d", len(outer.Payload), none.limit())
	}

	document, err := parse[T](outer.Payload)

	return document, keyID, err
}

func parse[T Document](payload []byte) (T, error) {
	var (
		none   T
		schema struct {
			Schema int `json:"schema"`
		}
		read body[T]
	)

	// Read alone first, because a later version's new fields would hide the reason.
	if err := jsonv2.Unmarshal(payload, &schema); err != nil {
		return none, errors.Wrapf(ErrInvalid, "it cannot be read: %s", err)
	}

	if schema.Schema != schemaVersion {
		return none, errors.Wrapf(ErrInvalid, "schema %d is not supported", schema.Schema)
	}

	if err := jsonv2.Unmarshal(payload, &read, jsonv2.RejectUnknownMembers(true)); err != nil {
		return none, errors.Wrapf(ErrInvalid, "it cannot be read: %s", err)
	}

	if err := read.Document.validate(); err != nil {
		return none, err
	}

	return read.Document, nil
}

func (e envelope) signedBy(keys map[string]crypto.PublicKey) (string, error) {
	// DSSE allows more, but each document here has one author.
	if len(e.Signatures) != 1 {
		return "", errors.Wrapf(ErrSignature, "it has %d signatures, not one", len(e.Signatures))
	}

	keyID, sig := e.Signatures[0].KeyID, e.Signatures[0].Sig

	public, ok := keys[keyID].(*ecdsa.PublicKey)
	if !ok || public == nil || public.Curve != elliptic.P256() {
		return "", errors.Wrapf(ErrSignature, "key %q is not one of the P-256 keys that may sign it", keyID)
	}

	if digest := sha256.Sum256(signedBytes(e.PayloadType, e.Payload)); !ecdsa.VerifyASN1(public, digest[:], sig) {
		return "", errors.Wrapf(ErrSignature, "the signature by key %s is wrong", keyID)
	}

	return keyID, nil
}

// signedBytes is DSSE's pre-authentication encoding.
func signedBytes(kind string, payload []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(kind), kind, len(payload)), payload...)
}

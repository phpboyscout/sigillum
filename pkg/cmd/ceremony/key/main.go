package key

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing/keyfile"
	"gitlab.com/phpboyscout/go/signing/local"

	"gitlab.com/phpboyscout/sigillum/internal/ceremony"
	"gitlab.com/phpboyscout/sigillum/internal/passphrase"
)

const publicExtension = ".pub"

// RunKey makes a key and writes both halves, or neither.
func RunKey(cmd *cobra.Command, ask passphrase.Asker, path string) error {
	publicPath := strings.TrimSuffix(path, filepath.Ext(path)) + publicExtension
	if publicPath == path {
		return errors.Newf("%s is where the public half goes, so give the private half another extension, such as .pem", path)
	}

	secret, err := choose(ask)
	if err != nil {
		return err
	}
	defer clear(secret)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return errors.Wrap(err, "making the key")
	}

	private, err := local.EncryptPKCS8(key, secret)
	if err != nil {
		return errors.Wrap(err, "encrypting the key")
	}

	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return errors.Wrap(err, "encoding the public half")
	}

	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	id, err := keyID(public)
	if err != nil {
		return err
	}

	if err := keyfile.WritePair(keyfile.Half{Path: path, Data: private}, keyfile.Half{Path: publicPath, Data: public}, false); err != nil {
		return err //nolint:wrapcheck // names the file already
	}

	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s and %s\nKey %s\n", path, publicPath, id)

	return errors.Wrap(err, "writing the summary")
}

func keyID(public []byte) (string, error) {
	key, err := ceremony.ParsePublicKey(public)
	if err != nil {
		return "", errors.Wrap(err, "reading the key back")
	}

	id, err := key.ID()

	return id, errors.Wrap(err, "naming the key")
}

func choose(ask passphrase.Asker) ([]byte, error) {
	first, err := ask("New passphrase: ")
	if err != nil {
		return nil, err
	}

	if len(first) == 0 {
		return nil, errors.New("the passphrase is empty, so no key was made")
	}

	second, err := ask("The same again: ")
	defer clear(second)

	if err != nil {
		clear(first)

		return nil, err
	}

	if !bytes.Equal(first, second) {
		clear(first)

		return nil, errors.New("the two passphrases differ, so no key was made")
	}

	return first, nil
}

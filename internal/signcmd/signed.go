package signcmd

import (
	"os"

	"gitlab.com/phpboyscout/go/errors"
	"gitlab.com/phpboyscout/go/signing/keyfile"
)

// publicPerm is the mode of both outputs: they are published.
const publicPerm = 0o644

// CheckOutputs refuses to replace any of paths unless force is set.
func CheckOutputs(force bool, paths ...string) error {
	if force {
		return nil
	}

	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return errors.Wrapf(ErrKeyFileExists, "%q (pass --force to overwrite)", path)
		}
	}

	return nil
}

// WriteSigned never leaves a document without the signature written with it.
// Under force, a failed signature write puts the earlier document back. what
// names the document in errors.
func WriteSigned(what, path string, document []byte, signaturePath string, signature []byte, force bool) error {
	if err := CheckOutputs(force, path, signaturePath); err != nil {
		return err
	}

	earlier, readErr := os.ReadFile(path) //nolint:gosec // the operator's output path
	hadEarlier := readErr == nil

	if err := keyfile.Write(path, document, publicPerm, force); err != nil {
		return errors.Wrapf(err, "writing %s", path)
	}

	if err := keyfile.Write(signaturePath, signature, publicPerm, force); err != nil {
		return errors.Wrapf(undoDocument(what, path, earlier, hadEarlier), "writing %s: %v", signaturePath, err)
	}

	return nil
}

// undoDocument returns what happened to the document after its signature failed.
func undoDocument(what, path string, earlier []byte, hadEarlier bool) error {
	if hadEarlier {
		if err := keyfile.Write(path, earlier, publicPerm, true); err != nil {
			return errors.Newf("%s now holds the new %s with the earlier signature, and restoring it failed: %v", path, what, err)
		}

		return errors.Newf("%s was restored to the earlier %s", path, what)
	}

	if err := os.Remove(path); err != nil {
		return errors.Newf("%s holds an unsigned %s, and removing it failed: %v", path, what, err)
	}

	return errors.Newf("%s was removed", path)
}

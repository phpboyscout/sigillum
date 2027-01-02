package main

// The storage services the release commands can use, as signing.go is for signing
// backends. Folders need nothing here. To leave a service out, drop its two imports
// and its line below.
import (
	_ "gocloud.dev/blob/azureblob"
	_ "gocloud.dev/blob/gcsblob"
	_ "gocloud.dev/blob/s3blob"

	"gitlab.com/phpboyscout/go/signing-tuf/publish/azureblob"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/gcs"
	"gitlab.com/phpboyscout/go/signing-tuf/publish/s3"

	"gitlab.com/phpboyscout/sigillum/internal/releasecmd"
)

//nolint:gochecknoinits // registration, as the signing backends do it
func init() {
	releasecmd.RegisterProvider("s3", s3.Provider)
	releasecmd.RegisterProvider("gs", gcs.Provider)
	releasecmd.RegisterProvider("azblob", azureblob.Provider)
}

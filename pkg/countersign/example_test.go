package countersign_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"strings"

	"gitlab.com/phpboyscout/sigillum/pkg/countersign"
)

// An approver stops a change, and the notary reads who did.
func Example() {
	approver, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	// The signed TUF targets list each approver's key by its ID.
	approverID := strings.Repeat("a1", 32)
	approvers := map[string]crypto.PublicKey{approverID: approver.Public()}

	sealed, err := countersign.Seal(countersign.Brake{
		Product: "mytool", Version: "1.4.0", Role: strings.Repeat("c3", 32),
	}, approverID, approver)
	if err != nil {
		panic(err)
	}

	brake, by, err := countersign.Open[countersign.Brake](sealed, approvers)
	if err != nil {
		panic(err)
	}

	fmt.Println(brake.Product, brake.Version, by == approverID)
	// Output: mytool 1.4.0 true
}

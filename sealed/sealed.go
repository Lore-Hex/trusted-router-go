// Package sealed lets a program that uses the trusted-router-go SDK seal
// batches: it verifies the Sigstore bundle of the signed list that a sealing
// key is checked against. Import it for its effect, in the program that
// seals:
//
//	import _ "github.com/Lore-Hex/trusted-router-go/sealed"
//
// It exports nothing. The SDK makes every other check of a sealing key
// itself, on the standard library alone, and says so and seals nothing in a
// program without this import. It is a module of its own because Sigstore's
// library needs a newer Go than the SDK does, and many modules that a program
// without sealed batches should not have to build.
package sealed

import "github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"

func init() { sigstorelink.Register(new(source)) }

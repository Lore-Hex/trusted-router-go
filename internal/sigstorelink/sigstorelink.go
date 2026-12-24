// Package sigstorelink is where the optional module
// github.com/Lore-Hex/trusted-router-go/sealed leaves its verifier of
// Sigstore bundles for the root module, as a database driver leaves itself
// with database/sql.
//
// Sigstore's own library needs a newer Go and many modules, which a program
// that never seals a batch should not have to build. The root module makes
// every other check of a sealing key itself, and without a registered
// verifier it refuses to seal.
package sigstorelink

import (
	"context"
	"sync/atomic"
)

// A Root verifies signed files under one trusted root of Sigstore.
type Root interface {
	// Verify checks that bundle, a Sigstore bundle in its JSON form, signs
	// exactly the bytes of artifact in the name of signer, an identity that
	// issuer vouched for, and that the transparency log has the signature.
	// It returns the time the log signed for it, in seconds since the epoch.
	// It fetches nothing. Its error is for the caller's eyes only: it may
	// quote the bundle.
	Verify(artifact, bundle []byte, signer, issuer string) (logTime int64, err error)
}

// Fetch makes one GET request and returns the answer's status and its body,
// of at most limit bytes. The body is empty for every status other than 200.
type Fetch func(ctx context.Context, url string, limit int64) (status int, body []byte, err error)

// A Source has the trusted roots.
type Source interface {
	// Packaged returns the root that was built into the module. It fetches
	// nothing.
	Packaged() (Root, error)
	// Refresh returns Sigstore's current root, checked by Sigstore's own
	// update rules. Every request goes through fetch.
	Refresh(ctx context.Context, fetch Fetch) (Root, error)
}

var registered atomic.Pointer[Source]

// Register makes source the verifier of this process. The module that has it
// calls Register once, as the program starts; a second call panics.
func Register(source Source) {
	if source == nil {
		panic("sigstorelink: Register with no source")
	}
	if !registered.CompareAndSwap(nil, &source) {
		panic("sigstorelink: Register called twice")
	}
}

// Registered returns the verifier of this process, or nil if the program was
// built without one.
func Registered() Source {
	source := registered.Load()
	if source == nil {
		return nil
	}
	return *source
}

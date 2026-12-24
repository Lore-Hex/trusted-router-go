package sealed

import (
	"bytes"
	_ "embed" // for the packaged root
	"errors"

	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
)

// packagedRoot is the trusted root of Sigstore's public instance, as its
// update repository publishes it (see README.md for where this copy is from).
// It is what a list is verified under until a refresh has succeeded.
//
//go:embed trusted_root.json
var packagedRoot []byte

// errGaveUp stands for a panic of Sigstore's library.
var errGaveUp = errors.New("the Sigstore library gave up")

// A trustedRoot verifies signed files under one trusted root of Sigstore. It
// is not changed once it is made, and safe for concurrent use.
type trustedRoot struct {
	verifier *verify.Verifier
}

func newTrustedRoot(rootJSON []byte) (*trustedRoot, error) {
	material, err := root.NewTrustedRootFromJSON(rootJSON)
	if err != nil {
		return nil, err
	}
	// One signed certificate timestamp, one entry of the transparency log,
	// and the log's own signed time for it, which the certificate has to be
	// valid at.
	verifier, err := verify.NewVerifier(material,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithIntegratedTimestamps(1),
	)
	if err != nil {
		return nil, err
	}
	return &trustedRoot{verifier: verifier}, nil
}

var _ sigstorelink.Root = (*trustedRoot)(nil)

// Verify implements sigstorelink.Root.
func (r *trustedRoot) Verify(artifact, bundleJSON []byte, signer, issuer string) (logTime int64, err error) {
	// The bundle comes from the network. One that makes a library panic is a
	// bundle that does not verify, and must not end the program.
	defer func() {
		if recover() != nil {
			logTime, err = 0, errGaveUp
		}
	}()
	message := new(protobundle.Bundle)
	if err := protojson.Unmarshal(bundleJSON, message); err != nil {
		return 0, err
	}
	signed, err := bundle.NewBundle(message)
	if err != nil {
		return 0, err
	}
	identity, err := verify.NewShortCertificateIdentity(issuer, "", signer, "")
	if err != nil {
		return 0, err
	}
	result, err := r.verifier.Verify(signed, verify.NewPolicy(
		verify.WithArtifact(bytes.NewReader(artifact)),
		verify.WithCertificateIdentity(identity),
	))
	if err != nil {
		return 0, err
	}
	if len(result.VerifiedTimestamps) != 1 || result.VerifiedTimestamps[0].Type != "Tlog" {
		return 0, errors.New("expected one time, of the transparency log")
	}
	return result.VerifiedTimestamps[0].Timestamp.Unix(), nil
}

//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
)

// The two suites of Appendix A, by their names. A suite names the KEM; both
// use HKDF-SHA256 and AES-256-GCM, in RFC 9180's base mode with an empty psk.
const (
	// SuiteX25519 is HPKE with DHKEM(X25519, HKDF-SHA256).
	SuiteX25519 = "x25519-hkdf-sha256-aes-256-gcm"
	// SuiteXWing is HPKE with X-Wing (ML-KEM-768 with X25519, KEM 0x647a) as
	// Go's crypto/hpke implements it.
	SuiteXWing = "xwing-hkdf-sha256-aes-256-gcm"
)

// suite is what this package knows of a suite: its KEM and the sizes of its
// encapsulation and of its public key.
type suite struct {
	kem        hpke.KEM
	encSize    int
	publicSize int
}

// suiteNamed returns the suite of a name, and false for any other name.
func suiteNamed(name string) (suite, bool) {
	switch name {
	case SuiteX25519:
		return suite{kem: hpke.DHKEM(ecdh.X25519()), encSize: 32, publicSize: 32}, true
	case SuiteXWing:
		return suite{kem: hpke.MLKEM768X25519(), encSize: 1120, publicSize: 1216}, true
	default:
		return suite{}, false
	}
}

// validSuite reports whether name is one of the two suites.
func validSuite(name string) bool {
	_, ok := suiteNamed(name)
	return ok
}

// EncSize returns the size of an encapsulation of the suite: 32 bytes for
// X25519 and 1120 for X-Wing.
func EncSize(suiteName string) (int, bool) {
	s, ok := suiteNamed(suiteName)
	return s.encSize, ok
}

// PublicKeySize returns the size of a public key of the suite: 32 bytes for
// X25519 and 1216 for X-Wing.
func PublicKeySize(suiteName string) (int, bool) {
	s, ok := suiteNamed(suiteName)
	return s.publicSize, ok
}

// validEnc reports whether enc has the size of some suite's encapsulation:
// what a reader can check of an object that does not name its suite.
func validEnc(enc []byte) bool {
	return len(enc) == 32 || len(enc) == 1120
}

// publicKey reads a public key of the suite with crypto/hpke. For X-Wing that
// is FIPS 203's check of the ML-KEM-768 part.
func (s suite) publicKey(raw []byte) (hpke.PublicKey, error) {
	if len(raw) != s.publicSize {
		return nil, ErrResultKeyUnusable
	}
	key, err := s.kem.NewPublicKey(raw)
	if err != nil {
		return nil, ErrResultKeyUnusable
	}
	return key, nil
}

// sameKEM reports whether a private key is of the suite's KEM.
func (s suite) sameKEM(key hpke.PrivateKey) bool {
	return key != nil && key.KEM().ID() == s.kem.ID()
}

// CheckResultKey refuses a result key that its suite cannot seal to, with
// ErrResultKeyUnusable. It makes a trial encapsulation to the key, which
// fails for an X25519 key of small order (the all-zero key among them), for
// an X-Wing key whose ML-KEM-768 part fails FIPS 203's modulus check, and for
// an X-Wing key whose X25519 half is of small order. The gateway refuses a
// create with such a key before anything is opened, and a client does not
// seal to one.
func CheckResultKey(suiteName string, publicKey []byte) error {
	s, ok := suiteNamed(suiteName)
	if !ok {
		return ErrResultKeyUnusable
	}
	key, err := s.publicKey(publicKey)
	if err != nil {
		return err
	}
	if _, _, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), nil); err != nil {
		return ErrResultKeyUnusable
	}
	return nil
}

// DeriveResultKey makes a result key pair of the suite from its private seed,
// the 32 bytes that a sealed job file keeps: the suite's DeriveKeyPair, RFC
// 9180's section 7.1.3 for X25519 and draft-ietf-hpke-pq's as Go 1.26's
// crypto/hpke implements it for X-Wing (step 4, "The result key in the file").
// It returns the private half as crypto/hpke takes it, and the public key's
// bytes.
func DeriveResultKey(suiteName string, privateSeed []byte) (hpke.PrivateKey, []byte, error) {
	s, ok := suiteNamed(suiteName)
	if !ok || len(privateSeed) != ResultSeedSize {
		return nil, nil, ErrValue
	}
	key, err := s.kem.DeriveKeyPair(privateSeed)
	if err != nil {
		return nil, nil, ErrValue
	}
	public := key.PublicKey().Bytes()
	if len(public) != s.publicSize {
		return nil, nil, ErrValue
	}
	return key, public, nil
}

// ResultKeyMatches reports whether a private key, the caller's own or one
// DeriveResultKey made, is of the suite and has the public key.
func ResultKeyMatches(suiteName string, key hpke.PrivateKey, publicKey []byte) bool {
	s, ok := suiteNamed(suiteName)
	return ok && s.sameKEM(key) && bytes.Equal(key.PublicKey().Bytes(), publicKey)
}

// openSingle opens one single-shot HPKE message with a private key of the
// suite, info and empty additional data.
func openSingle(suiteName string, privateKey hpke.PrivateKey, enc, info, ciphertext []byte) ([]byte, error) {
	s, ok := suiteNamed(suiteName)
	if !ok || !s.sameKEM(privateKey) || len(enc) != s.encSize {
		return nil, ErrOpen
	}
	recipient, err := hpke.NewRecipient(enc, privateKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, ErrOpen
	}
	plaintext, err := recipient.Open(nil, ciphertext)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// ItemSealer is the sending side of a create's HPKE context: Seal seals the
// context's next message with its additional data. crypto/hpke's Sender is
// one; the tests have one that takes given randomness.
type ItemSealer interface {
	Seal(aad, plaintext []byte) ([]byte, error)
}

// NewCreateSender opens the sending side of a create's HPKE context with
// crypto/hpke, the client's side: base mode, the sealing key of the header's
// suite, and the header as info. crypto/hpke draws the randomness, so the
// same requests sealed twice are two batches. It returns the context's enc
// and the sender, whose i-th message is request i (WriteCreate).
func NewCreateSender(header Header, sealingKey []byte) ([]byte, *hpke.Sender, error) {
	info, err := header.Encode()
	if err != nil {
		return nil, nil, err
	}
	s, _ := suiteNamed(header.Suite)
	if len(sealingKey) != s.publicSize {
		return nil, nil, ErrValue
	}
	key, err := s.kem.NewPublicKey(sealingKey)
	if err != nil {
		return nil, nil, ErrValue
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, ErrValue
	}
	if len(enc) != s.encSize {
		return nil, nil, ErrValue
	}
	return enc, sender, nil
}

// SuiteOf returns the suite whose KEM a private key is of, the caller's own
// key among them, and false for a key of any other KEM.
func SuiteOf(key hpke.PrivateKey) (string, bool) {
	if key == nil {
		return "", false
	}
	for _, name := range []string{SuiteX25519, SuiteXWing} {
		if s, _ := suiteNamed(name); s.sameKEM(key) {
			return name, true
		}
	}
	return "", false
}

//go:build go1.26

package sealedfmt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"testing"
)

// The sending side of RFC 9180's base mode with the sender's randomness
// given, as the published vectors give it, for the tests only: the gateway's
// test sender, ported. Production code seals with crypto/hpke, which takes no
// given randomness, and this file is compiled into the tests alone. It
// carries RFC 9180's key schedule and context itself, and takes every
// primitive from the standard library: the encapsulation is crypto/ecdh's
// X25519 and crypto/mlkem/mlkemtest's derandomized ML-KEM-768, put together
// as X-Wing as crypto/hpke puts them together. primitives_test.go pins it to
// the published vectors of RFC 9180 and of draft-ietf-hpke-pq. The gateway's
// copy also seals with ChaCha20-Poly1305 (AEAD 0x0003) for one published
// X-Wing vector; the standard library has no ChaCha20-Poly1305 of its own
// outside crypto/hpke, so here that vector's key schedule is checked value by
// value and its messages are opened by crypto/hpke.
//
// The randomness is given as ikm_e: for DHKEM(X25519) the ephemeral key pair
// is DeriveKeyPair(ikm_e); for ML-KEM-768 it is the encapsulation's m (32
// bytes); for X-Wing it is m followed by the ephemeral X25519 private key (64
// bytes).

// The identifiers of the KEMs, the KDF and the AEADs the vectors use.
const (
	testKEMX25519   uint16 = 0x0020
	testKEMMLKEM768 uint16 = 0x0041
	testKEMXWing    uint16 = 0x647a
	testKDFSHA256   uint16 = 0x0001
	testAEADAES128  uint16 = 0x0001
	testAEADAES256  uint16 = 0x0002
	testAEADChaCha  uint16 = 0x0003
)

// testXWingLabel is X-Wing's combiner label, the six characters backslash,
// dot, slash, slash, caret, backslash.
var testXWingLabel = []byte{'\\', '.', '/', '/', '^', '\\'}

func appendUint16(out []byte, v uint16) []byte {
	return binary.BigEndian.AppendUint16(out, v)
}

func testKEMSuiteID(kemID uint16) []byte {
	return appendUint16([]byte("KEM"), kemID)
}

func testHPKESuiteID(kemID, kdfID, aeadID uint16) []byte {
	out := appendUint16([]byte("HPKE"), kemID)
	out = appendUint16(out, kdfID)
	return appendUint16(out, aeadID)
}

// labeledExtract is RFC 9180's LabeledExtract with HKDF-SHA256.
func labeledExtract(t *testing.T, suiteID, salt []byte, label string, ikm []byte) []byte {
	t.Helper()
	labeled := append(append(append([]byte("HPKE-v1"), suiteID...), label...), ikm...)
	prk, err := hkdf.Extract(sha256.New, labeled, salt)
	if err != nil {
		t.Fatal(err)
	}
	return prk
}

// labeledExpand is RFC 9180's LabeledExpand with HKDF-SHA256.
func labeledExpand(t *testing.T, suiteID, prk []byte, label string, info []byte, length int) []byte {
	t.Helper()
	labeled := appendUint16(nil, uint16(length)) // #nosec G115 -- lengths of a few dozen bytes in tests.
	labeled = append(append(append(append(labeled, "HPKE-v1"...), suiteID...), label...), info...)
	out, err := hkdf.Expand(sha256.New, prk, string(labeled), length)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// testDeriveX25519 is RFC 9180's DeriveKeyPair for DHKEM(X25519): the 32
// bytes of the private key before clamping, as the vectors list them.
func testDeriveX25519(t *testing.T, ikm []byte) []byte {
	t.Helper()
	suiteID := testKEMSuiteID(testKEMX25519)
	prk := labeledExtract(t, suiteID, nil, "dkp_prk", ikm)
	return labeledExpand(t, suiteID, prk, "sk", nil, 32)
}

// testEncap is the KEM's encapsulation to publicKey with the given
// randomness: the shared secret and enc.
func testEncap(t *testing.T, kemID uint16, publicKey, ikmE []byte) (sharedSecret, enc []byte) {
	t.Helper()
	switch kemID {
	case testKEMX25519:
		recipient, err := ecdh.X25519().NewPublicKey(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		ephemeral, err := ecdh.X25519().NewPrivateKey(testDeriveX25519(t, ikmE))
		if err != nil {
			t.Fatal(err)
		}
		dh, err := ephemeral.ECDH(recipient)
		if err != nil {
			t.Fatal(err)
		}
		enc = ephemeral.PublicKey().Bytes()
		suiteID := testKEMSuiteID(kemID)
		prk := labeledExtract(t, suiteID, nil, "eae_prk", dh)
		return labeledExpand(t, suiteID, prk, "shared_secret", append(append([]byte{}, enc...), publicKey...), 32), enc
	case testKEMMLKEM768:
		key, err := mlkem.NewEncapsulationKey768(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		sharedSecret, enc, err = mlkemtest.Encapsulate768(key, ikmE)
		if err != nil {
			t.Fatal(err)
		}
		return sharedSecret, enc
	case testKEMXWing:
		if len(publicKey) != 1216 || len(ikmE) != 64 {
			t.Fatalf("X-Wing needs a 1216-byte key and 64 bytes of randomness, got %d and %d", len(publicKey), len(ikmE))
		}
		key, err := mlkem.NewEncapsulationKey768(publicKey[:1184])
		if err != nil {
			t.Fatal(err)
		}
		ssM, ctM, err := mlkemtest.Encapsulate768(key, ikmE[:32])
		if err != nil {
			t.Fatal(err)
		}
		recipient, err := ecdh.X25519().NewPublicKey(publicKey[1184:])
		if err != nil {
			t.Fatal(err)
		}
		ephemeral, err := ecdh.X25519().NewPrivateKey(ikmE[32:])
		if err != nil {
			t.Fatal(err)
		}
		ssX, err := ephemeral.ECDH(recipient)
		if err != nil {
			t.Fatal(err)
		}
		ctX := ephemeral.PublicKey().Bytes()
		combiner := sha3.New256()
		for _, part := range [][]byte{ssM, ssX, ctX, publicKey[1184:], testXWingLabel} {
			_, _ = combiner.Write(part)
		}
		return combiner.Sum(nil), append(ctM, ctX...)
	default:
		t.Fatalf("no KEM %#04x in the tests", kemID)
		return nil, nil
	}
}

// testSchedule is what RFC 9180's KeySchedule makes in base mode with an
// empty psk.
type testSchedule struct {
	suiteID        []byte
	aeadID         uint16
	sharedSecret   []byte
	key            []byte
	baseNonce      []byte
	exporterSecret []byte
}

func testKeySchedule(t *testing.T, kemID, kdfID, aeadID uint16, sharedSecret, info []byte) testSchedule {
	t.Helper()
	if kdfID != testKDFSHA256 {
		t.Fatalf("no KDF %#04x in the tests", kdfID)
	}
	keySize := 32
	if aeadID == testAEADAES128 {
		keySize = 16
	}
	suiteID := testHPKESuiteID(kemID, kdfID, aeadID)
	pskIDHash := labeledExtract(t, suiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(t, suiteID, nil, "info_hash", info)
	context := append(append([]byte{0}, pskIDHash...), infoHash...)
	secret := labeledExtract(t, suiteID, sharedSecret, "secret", nil)
	return testSchedule{
		suiteID:        suiteID,
		aeadID:         aeadID,
		sharedSecret:   sharedSecret,
		key:            labeledExpand(t, suiteID, secret, "key", context, keySize),
		baseNonce:      labeledExpand(t, suiteID, secret, "base_nonce", context, 12),
		exporterSecret: labeledExpand(t, suiteID, secret, "exp", context, 32),
	}
}

// testContext is an HPKE context of the tests: each seal or open uses the
// base nonce XOR the sequence number and advances it.
type testContext struct {
	t        *testing.T
	schedule testSchedule
	aead     cipher.AEAD
	sequence uint64
}

func newTestContext(t *testing.T, schedule testSchedule) *testContext {
	t.Helper()
	var aead cipher.AEAD
	var err error
	switch schedule.aeadID {
	case testAEADAES128, testAEADAES256:
		var block cipher.Block
		if block, err = aes.NewCipher(schedule.key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	default:
		t.Fatalf("no AEAD %#04x in the tests", schedule.aeadID)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &testContext{t: t, schedule: schedule, aead: aead}
}

// nonce is the base nonce XOR the sequence number, big-endian.
func (c *testContext) nonce() []byte {
	nonce := make([]byte, len(c.schedule.baseNonce))
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], c.sequence)
	for i := range nonce {
		nonce[i] ^= c.schedule.baseNonce[i]
	}
	return nonce
}

func (c *testContext) seal(aad, plaintext []byte) []byte {
	ciphertext := c.aead.Seal(nil, c.nonce(), plaintext, aad)
	c.sequence++
	return ciphertext
}

func (c *testContext) open(aad, ciphertext []byte) ([]byte, bool) {
	plaintext, err := c.aead.Open(nil, c.nonce(), ciphertext, aad)
	if err != nil {
		return nil, false
	}
	c.sequence++
	return plaintext, true
}

func (c *testContext) export(exporterContext []byte, length int) []byte {
	return labeledExpand(c.t, c.schedule.suiteID, c.schedule.exporterSecret, "sec", exporterContext, length)
}

// testKEMOf is the KEM identifier of a suite of this package.
func testKEMOf(t *testing.T, suiteName string) uint16 {
	t.Helper()
	switch suiteName {
	case SuiteX25519:
		return testKEMX25519
	case SuiteXWing:
		return testKEMXWing
	default:
		t.Fatalf("no suite %q", suiteName)
		return 0
	}
}

// testSender sets up a sending context of one of this package's suites to
// publicKey, with info and the given randomness: SetupBaseS. It returns enc
// and the context.
func testSender(t *testing.T, suiteName string, publicKey, info, ikmE []byte) ([]byte, *testContext) {
	t.Helper()
	kemID := testKEMOf(t, suiteName)
	sharedSecret, enc := testEncap(t, kemID, publicKey, ikmE)
	return enc, newTestContext(t, testKeySchedule(t, kemID, testKDFSHA256, testAEADAES256, sharedSecret, info))
}

//go:build go1.26

package sealedfmt

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"testing"
)

// epochs.json: the two test epochs, each made from a seed and a record as
// step 1 says under "Epochs". The derivation here is written from Appendix A
// with this package's canonical framing. (The gateway's copy of this test
// also checks it against step 1's own vectors, custody's
// testdata/vectors.json, which this repository does not carry; the README of
// the vectors says that their derivation agrees with them.)

// The HKDF labels of step 1 that the vectors use.
const (
	testDeriveX25519Label = "trustedrouter-sealed-v1/epoch/hpke-x25519"
	testDeriveXWingLabel  = "trustedrouter-sealed-v1/epoch/hpke-xwing"
	testDeriveSignLabel   = "trustedrouter-sealed-v1/epoch/result-sign"
)

// testEpochRecordBytes is Appendix A's canonical epoch record.
func testEpochRecordBytes(t *testing.T, r epochRecordVector) []byte {
	t.Helper()
	return must[[]byte](t)(newCanonical("trustedrouter-sealed-v1/epoch", 256).
		u64(r.Version).
		bytes(unhex(t, r.EpochID)).
		u64(r.CreatedAt).
		u64(r.SealNotAfter).
		u64(r.OpenNotAfter).
		text(r.Rule).
		text(r.GenesisDigest).
		u64(r.GenesisListIssuedAt).
		encoded())
}

// testKeyID is Appendix A's key id: the first 16 bytes of the SHA-256 of
// canonical(key-id, suite text, public key bytes), in hex.
func testKeyID(t *testing.T, suiteName string, public []byte) string {
	t.Helper()
	raw := must[[]byte](t)(newCanonical("trustedrouter-sealed-v1/key-id", 64+len(public)).
		text(suiteName).
		bytes(public).
		encoded())
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// testDerivedEpoch is every key of an epoch, derived from its seed and its
// record.
type testDerivedEpoch struct {
	recordBytes []byte
	salt        [32]byte
	prk         []byte
	ikm         map[string][]byte
	private     map[string][]byte
	public      map[string][]byte
	signingSeed []byte
	signing     ed25519.PublicKey
}

func testDeriveEpoch(t *testing.T, seed []byte, record epochRecordVector) testDerivedEpoch {
	t.Helper()
	d := testDerivedEpoch{ikm: map[string][]byte{}, private: map[string][]byte{}, public: map[string][]byte{}}
	d.recordBytes = testEpochRecordBytes(t, record)
	d.salt = sha256.Sum256(d.recordBytes)
	d.prk = must[[]byte](t)(hkdf.Extract(sha256.New, seed, d.salt[:]))
	expand := func(label string) []byte {
		return must[[]byte](t)(hkdf.Expand(sha256.New, d.prk, label, 32))
	}
	d.ikm[SuiteX25519] = expand(testDeriveX25519Label)
	d.ikm[SuiteXWing] = expand(testDeriveXWingLabel)
	// X25519's private key as DeriveKeyPair gives it, unclamped; crypto/hpke
	// derives the same public key.
	d.private[SuiteX25519] = testDeriveX25519(t, d.ikm[SuiteX25519])
	x25519 := must[hpke.PrivateKey](t)(hpke.DHKEM(ecdh.X25519()).DeriveKeyPair(d.ikm[SuiteX25519]))
	d.public[SuiteX25519] = x25519.PublicKey().Bytes()
	xwing := must[hpke.PrivateKey](t)(hpke.MLKEM768X25519().DeriveKeyPair(d.ikm[SuiteXWing]))
	d.private[SuiteXWing] = must[[]byte](t)(xwing.Bytes())
	d.public[SuiteXWing] = xwing.PublicKey().Bytes()
	d.signingSeed = expand(testDeriveSignLabel)
	d.signing = ed25519.NewKeyFromSeed(d.signingSeed).Public().(ed25519.PublicKey)
	return d
}

func TestEpochsVectors(t *testing.T) {
	var file epochsFile
	loadVector(t, "epochs.json", &file)
	if file.Set != "epochs" || file.About == "" {
		t.Fatalf("epochs.json is the set %q", file.Set)
	}
	names := make([]string, 0, len(file.Epochs))
	for name := range file.Epochs {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"epoch", "other-epoch"}) {
		t.Fatalf("epochs.json holds %q", names)
	}
	for _, name := range names {
		v := file.Epochs[name]
		d := testDeriveEpoch(t, unhex(t, v.SeedHex), v.Record)
		mustEqual(t, name+": record", d.recordBytes, unhex(t, v.RecordCanonicalHex))
		mustEqual(t, name+": salt", d.salt[:], unhex(t, v.SaltHex))
		suites := make([]string, 0, len(v.Suites))
		for suiteName := range v.Suites {
			suites = append(suites, suiteName)
		}
		slices.Sort(suites)
		if !slices.Equal(suites, []string{SuiteX25519, SuiteXWing}) {
			t.Fatalf("%s: suites %q", name, suites)
		}
		for _, suiteName := range suites {
			s := v.Suites[suiteName]
			mustEqual(t, name+" "+suiteName+": ikm", d.ikm[suiteName], unhex(t, s.DeriveIKMHex))
			mustEqual(t, name+" "+suiteName+": private", d.private[suiteName], unhex(t, s.PrivateHex))
			mustEqual(t, name+" "+suiteName+": public", d.public[suiteName], unb64(t, s.PublicB64))
			if got := testKeyID(t, suiteName, d.public[suiteName]); got != s.ID {
				t.Errorf("%s %s: key id %s, want %s", name, suiteName, got, s.ID)
			}
			if got := must[string](t)(KeyID(suiteName, d.public[suiteName])); got != s.ID {
				t.Errorf("%s %s: KeyID gives %s, want %s", name, suiteName, got, s.ID)
			}
			// The listed private key loads as crypto/hpke takes it, and gives
			// the listed public key.
			key := privateKeyOf(t, suiteName, unhex(t, s.PrivateHex))
			mustEqual(t, name+" "+suiteName+": loaded public", key.PublicKey().Bytes(), unb64(t, s.PublicB64))
		}
		if v.ResultSigning.Alg != "Ed25519" {
			t.Errorf("%s: signing algorithm %q", name, v.ResultSigning.Alg)
		}
		mustEqual(t, name+": signing seed", d.signingSeed, unhex(t, v.ResultSigning.SeedHex))
		mustEqual(t, name+": signing public", d.signing, unb64(t, v.ResultSigning.PublicB64))
		if base64.StdEncoding.EncodeToString(d.signing) != v.ResultSigning.PublicB64 {
			t.Errorf("%s: the signing key's base64 is not in its one spelling", name)
		}
	}
}

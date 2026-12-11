//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"io"
	"testing"
)

// The test sender of sender_test.go, pinned to published vectors before it
// reproduces a vector of sealed batches: RFC 9180's for DHKEM(X25519) with
// HKDF-SHA256 and AES-256-GCM, draft-ietf-hpke-pq's for ML-KEM-768 and for
// X-Wing, and C2SP's accumulated vectors for ML-KEM-768, which pin the
// derandomized encapsulation of crypto/mlkem/mlkemtest that it uses.

type rfc9180File struct {
	Source       string          `json:"source"`
	Accumulation string          `json:"accumulation"`
	Vectors      []rfc9180Vector `json:"vectors"`
}

type rfc9180Vector struct {
	Mode                   int    `json:"mode"`
	KEMID                  uint16 `json:"kem_id"`
	KDFID                  uint16 `json:"kdf_id"`
	AEADID                 uint16 `json:"aead_id"`
	Info                   string `json:"info"`
	IKME                   string `json:"ikmE"`
	IKMR                   string `json:"ikmR"`
	SKRm                   string `json:"skRm"`
	PKRm                   string `json:"pkRm"`
	Enc                    string `json:"enc"`
	EncryptionsAccumulated string `json:"encryptions_accumulated"`
	ExportsAccumulated     string `json:"exports_accumulated"`
}

type pqFile struct {
	Source     string     `json:"source"`
	Randomness string     `json:"randomness"`
	Vectors    []pqVector `json:"vectors"`
}

type pqVector struct {
	Mode           int    `json:"mode"`
	KEMID          uint16 `json:"kem_id"`
	KDFID          uint16 `json:"kdf_id"`
	AEADID         uint16 `json:"aead_id"`
	Info           string `json:"info"`
	IKME           string `json:"ikmE"`
	IKMR           string `json:"ikmR"`
	SKRm           string `json:"skRm"`
	PKRm           string `json:"pkRm"`
	Enc            string `json:"enc"`
	SharedSecret   string `json:"shared_secret"`
	SuiteID        string `json:"suite_id"`
	Key            string `json:"key"`
	BaseNonce      string `json:"base_nonce"`
	ExporterSecret string `json:"exporter_secret"`
	Encryptions    []struct {
		AAD   string `json:"aad"`
		CT    string `json:"ct"`
		Nonce string `json:"nonce"`
		PT    string `json:"pt"`
	} `json:"encryptions"`
	Exports []struct {
		ExporterContext string `json:"exporter_context"`
		L               int    `json:"L"`
		ExportedValue   string `json:"exported_value"`
	} `json:"exports"`
}

type mlkemAccumulatedFile struct {
	Source      string            `json:"source"`
	Procedure   string            `json:"procedure"`
	Accumulated map[string]string `json:"accumulated"`
}

// drawInput reads one byte n and then n bytes from the stream, as Go's own
// accumulated HPKE test does.
func drawInput(t *testing.T, source io.Reader) []byte {
	t.Helper()
	n := make([]byte, 1)
	if _, err := io.ReadFull(source, n); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, int(n[0]))
	if _, err := io.ReadFull(source, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTestSenderAgreesWithRFC9180(t *testing.T) {
	var file rfc9180File
	loadVector(t, "primitives/hpke-rfc9180.json", &file)
	if len(file.Vectors) != 1 {
		t.Fatalf("%d vectors, the test knows one", len(file.Vectors))
	}
	v := file.Vectors[0]
	if v.Mode != 0 || v.KEMID != testKEMX25519 || v.KDFID != testKDFSHA256 || v.AEADID != testAEADAES256 {
		t.Fatalf("the vector is of another suite: %+v", v)
	}
	skR := testDeriveX25519(t, unhex(t, v.IKMR))
	mustEqual(t, "skRm", skR, unhex(t, v.SKRm))
	recipient, err := ecdh.X25519().NewPrivateKey(skR)
	if err != nil {
		t.Fatal(err)
	}
	mustEqual(t, "pkRm", recipient.PublicKey().Bytes(), unhex(t, v.PKRm))
	// crypto/hpke derives the same pair.
	derived, err := hpke.DHKEM(ecdh.X25519()).DeriveKeyPair(unhex(t, v.IKMR))
	if err != nil {
		t.Fatal(err)
	}
	mustEqual(t, "crypto/hpke's pkRm", derived.PublicKey().Bytes(), unhex(t, v.PKRm))

	sharedSecret, enc := testEncap(t, testKEMX25519, unhex(t, v.PKRm), unhex(t, v.IKME))
	mustEqual(t, "enc", enc, unhex(t, v.Enc))
	schedule := testKeySchedule(t, v.KEMID, v.KDFID, v.AEADID, sharedSecret, unhex(t, v.Info))
	sender := newTestContext(t, schedule)
	// crypto/hpke opens every message the test sender seals.
	opener, err := hpke.NewRecipient(enc, derived, hpke.HKDFSHA256(), hpke.AES256GCM(), unhex(t, v.Info))
	if err != nil {
		t.Fatal(err)
	}

	source, sink := sha3.NewSHAKE128(), sha3.NewSHAKE128()
	for range 1000 {
		aad, plaintext := drawInput(t, source), drawInput(t, source)
		ciphertext := sender.seal(aad, plaintext)
		_, _ = sink.Write(ciphertext)
		opened, err := opener.Open(aad, ciphertext)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatal("crypto/hpke does not open what the test sender sealed")
		}
	}
	accumulated := make([]byte, 16)
	if _, err := sink.Read(accumulated); err != nil {
		t.Fatal(err)
	}
	mustEqual(t, "the accumulated encryptions", accumulated, unhex(t, v.EncryptionsAccumulated))

	source, sink = sha3.NewSHAKE128(), sha3.NewSHAKE128()
	for length := range 1000 {
		_, _ = sink.Write(sender.export(drawInput(t, source), length))
	}
	if _, err := sink.Read(accumulated); err != nil {
		t.Fatal(err)
	}
	mustEqual(t, "the accumulated exports", accumulated, unhex(t, v.ExportsAccumulated))
}

func TestTestSenderAgreesWithDraftHPKEPQ(t *testing.T) {
	var file pqFile
	loadVector(t, "primitives/hpke-pq.json", &file)
	kems := map[uint16]hpke.KEM{testKEMMLKEM768: hpke.MLKEM768(), testKEMXWing: hpke.MLKEM768X25519()}
	seen := map[uint16]bool{}
	for _, v := range file.Vectors {
		kem, ok := kems[v.KEMID]
		if !ok || v.Mode != 0 || v.KDFID != testKDFSHA256 {
			t.Fatalf("a vector of a suite the test does not know: KEM %#04x", v.KEMID)
		}
		seen[v.KEMID] = true
		derived, err := kem.DeriveKeyPair(unhex(t, v.IKMR))
		if err != nil {
			t.Fatal(err)
		}
		private, err := derived.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "skRm", private, unhex(t, v.SKRm))
		mustEqual(t, "pkRm", derived.PublicKey().Bytes(), unhex(t, v.PKRm))

		sharedSecret, enc := testEncap(t, v.KEMID, unhex(t, v.PKRm), unhex(t, v.IKME))
		mustEqual(t, "enc", enc, unhex(t, v.Enc))
		schedule := testKeySchedule(t, v.KEMID, v.KDFID, v.AEADID, sharedSecret, unhex(t, v.Info))
		mustEqual(t, "suite id", schedule.suiteID, unhex(t, v.SuiteID))
		checkSchedule(t, "the published vector", schedule, keyScheduleVector{
			SharedSecretHex: v.SharedSecret, KeyHex: v.Key, BaseNonceHex: v.BaseNonce, ExporterSecretHex: v.ExporterSecret,
		})
		if len(v.Encryptions) == 0 || len(v.Exports) == 0 {
			t.Fatal("a vector without encryptions or exports")
		}
		if v.AEADID == testAEADChaCha {
			checkChaChaVector(t, v, schedule, derived)
			continue
		}
		sender := newTestContext(t, schedule)
		for i, e := range v.Encryptions {
			mustEqual(t, "nonce", sender.nonce(), unhex(t, e.Nonce))
			if got := sender.seal(unhex(t, e.AAD), unhex(t, e.PT)); !bytes.Equal(got, unhex(t, e.CT)) {
				t.Errorf("KEM %#04x encryption %d: got %x", v.KEMID, i, got)
			}
		}
		for _, e := range v.Exports {
			mustEqual(t, "export", sender.export(unhex(t, e.ExporterContext), e.L), unhex(t, e.ExportedValue))
		}
	}
	if !seen[testKEMMLKEM768] || !seen[testKEMXWing] {
		t.Fatalf("the vectors do not cover both KEMs: %v", seen)
	}
}

func TestMLKEMTestEncapsulationIsFIPS203(t *testing.T) {
	var file mlkemAccumulatedFile
	loadVector(t, "primitives/mlkem768-accumulated.json", &file)
	if len(file.Accumulated) != 2 || file.Accumulated["100"] == "" || file.Accumulated["10000"] == "" {
		t.Fatalf("the accumulated values are %v, the test knows 100 and 10000", file.Accumulated)
	}
	// The 10,000 iterations take a few seconds, and minutes under the race
	// detector; CI runs them in a step of their own without it.
	iterations := []int{100}
	if !testing.Short() && !raceEnabled {
		iterations = append(iterations, 10000)
	}
	for _, n := range iterations {
		source, sink := sha3.NewSHAKE128(), sha3.NewSHAKE128()
		seed := make([]byte, mlkem.SeedSize)
		m := make([]byte, 32)
		invalid := make([]byte, mlkem.CiphertextSize768)
		for range n {
			mustRead(t, source, seed)
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				t.Fatal(err)
			}
			ek := dk.EncapsulationKey()
			_, _ = sink.Write(ek.Bytes())
			mustRead(t, source, m)
			sharedKey, ciphertext, err := mlkemtest.Encapsulate768(ek, m)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = sink.Write(ciphertext)
			_, _ = sink.Write(sharedKey)
			mustRead(t, source, invalid)
			rejected, err := dk.Decapsulate(invalid)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = sink.Write(rejected)
		}
		got := make([]byte, 32)
		mustRead(t, sink, got)
		want := file.Accumulated[map[int]string{100: "100", 10000: "10000"}[n]]
		if hex.EncodeToString(got) != want {
			t.Errorf("%d iterations: got %x, want %s", n, got, want)
		}
	}
}

func mustRead(t *testing.T, source io.Reader, out []byte) {
	t.Helper()
	if _, err := io.ReadFull(source, out); err != nil {
		t.Fatal(err)
	}
}

// checkChaChaVector checks a published vector whose AEAD is
// ChaCha20-Poly1305, which the test sender does not carry: its key schedule
// is checked value by value before (the shared secret, the key, the base
// nonce and the exporter secret), then each message's nonce is the base nonce
// with its sequence number, each ciphertext opens under crypto/hpke's
// recipient to its plaintext, and each export is the test schedule's and
// crypto/hpke's.
func checkChaChaVector(t *testing.T, v pqVector, schedule testSchedule, derived hpke.PrivateKey) {
	t.Helper()
	recipient, err := hpke.NewRecipient(unhex(t, v.Enc), derived, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), unhex(t, v.Info))
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range v.Encryptions {
		nonce := bytes.Clone(schedule.baseNonce)
		for j := 0; j < 8; j++ {
			nonce[len(nonce)-1-j] ^= byte(uint64(i) >> (8 * j))
		}
		mustEqual(t, "nonce", nonce, unhex(t, e.Nonce))
		opened, err := recipient.Open(unhex(t, e.AAD), unhex(t, e.CT))
		if err != nil || !bytes.Equal(opened, unhex(t, e.PT)) {
			t.Errorf("KEM %#04x encryption %d does not open to its plaintext", v.KEMID, i)
		}
	}
	for _, e := range v.Exports {
		want := unhex(t, e.ExportedValue)
		mustEqual(t, "export", labeledExpand(t, schedule.suiteID, schedule.exporterSecret, "sec", unhex(t, e.ExporterContext), e.L), want)
		exported, err := recipient.Export(string(unhex(t, e.ExporterContext)), e.L)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "crypto/hpke's export", exported, want)
	}
}

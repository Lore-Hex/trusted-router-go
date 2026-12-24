//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The fixed vectors of testdata/sealed-batches/ at the repository's root,
// copied from the gateway repository by scripts/sync-sealed-vectors (the
// gateway's tools/sealed_batch_formats.py wrote them from the design
// documents), and read here as they are: this package has to reproduce what a
// client makes and judge what it reads as they say. Every file is decoded
// strictly, so a field the tests do not know fails them; every list is
// checked case by case; and a file in the directory that the tests neither
// read nor name fails them too.
const vectorDir = "../../testdata/sealed-batches"

// knownVectorFiles are the files of the directory: those a test here reads,
// those the SDK checks in batches_vectors_test.go (the three step 4
// files, the gateway's Pool jobs, partial_read and replies_as_received), and
// those notRunVectorFiles names with the reason.
var knownVectorFiles = []string{
	"README.md",
	"answers.json",
	"deletion-marker.json",
	"epochs.json",
	"gateway/pool-job.json",
	"header-and-id.json",
	"job-file.json",
	"primitives/hpke-pq.json",
	"primitives/hpke-rfc9180.json",
	"primitives/mlkem768-accumulated.json",
	"receipt-refusal-detail.json",
	"sealing-document.json",
	"sealing.json",
	"spelling.json",
	"tool.json",
}

// notRunVectorFiles are the files of the directory that a client does not
// touch, each with the reason.
var notRunVectorFiles = map[string]string{
	"README.md":            "the vectors' documentation",
	"deletion-marker.json": `a stored object that only the gateway reads; a client is answered {"id":..,"deleted":true}`,
}

func TestVectorFilesAreAllRead(t *testing.T) {
	for name := range notRunVectorFiles {
		if !slices.Contains(knownVectorFiles, name) {
			t.Errorf("%s is named as not run and is not a vector file", name)
		}
	}
	var found []string
	err := filepath.WalkDir(vectorDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(vectorDir, path)
		if err != nil {
			return err
		}
		found = append(found, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(found)
	if !slices.Equal(found, knownVectorFiles) {
		t.Fatalf("the vector directory holds %q, and the tests read %q: a file the tests do not check is not checked", found, knownVectorFiles)
	}
}

// loadVector decodes one file strictly into v: an unknown field anywhere, or
// anything after the value, fails the test.
func loadVector(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		t.Fatalf("%s does not decode as the tests know it: %v", name, err)
	}
	if decoder.More() || decoder.Decode(new(any)) != io.EOF {
		t.Fatalf("%s has more than one value", name)
	}
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("not hex: %q", text)
	}
	return raw
}

func unb64(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil {
		t.Fatalf("not base64: %q", text)
	}
	return raw
}

func hash32(t *testing.T, text string) [HashSize]byte {
	t.Helper()
	var out [HashSize]byte
	raw := unhex(t, text)
	if len(raw) != HashSize {
		t.Fatalf("not a hash: %q", text)
	}
	copy(out[:], raw)
	return out
}

func epochID(t *testing.T, text string) EpochID {
	t.Helper()
	id, ok := ParseEpochID(text)
	if !ok {
		t.Fatalf("not an epoch id: %q", text)
	}
	return id
}

func sig64(t *testing.T, text string) [SignatureSize]byte {
	t.Helper()
	var out [SignatureSize]byte
	raw := unb64(t, text)
	if len(raw) != SignatureSize {
		t.Fatalf("not a signature: %q", text)
	}
	copy(out[:], raw)
	return out
}

func mustEqual(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// --- epochs.json ---------------------------------------------------------

type epochsFile struct {
	Set    string                 `json:"set"`
	About  string                 `json:"about"`
	Epochs map[string]epochVector `json:"epochs"`
}

type epochVector struct {
	SeedHex            string                      `json:"seed_hex"`
	Record             epochRecordVector           `json:"record"`
	RecordCanonicalHex string                      `json:"record_canonical_hex"`
	SaltHex            string                      `json:"salt_hex"`
	Suites             map[string]epochSuiteVector `json:"suites"`
	ResultSigning      resultSigningVector         `json:"result_signing"`
}

type epochRecordVector struct {
	Version             int64  `json:"version"`
	EpochID             string `json:"epoch_id"`
	CreatedAt           int64  `json:"created_at"`
	SealNotAfter        int64  `json:"seal_not_after"`
	OpenNotAfter        int64  `json:"open_not_after"`
	Rule                string `json:"rule"`
	GenesisDigest       string `json:"genesis_digest"`
	GenesisListIssuedAt int64  `json:"genesis_list_issued_at"`
}

type epochSuiteVector struct {
	DeriveIKMHex string `json:"derive_ikm_hex"`
	PrivateHex   string `json:"private_hex"`
	PublicB64    string `json:"public_b64"`
	ID           string `json:"id"`
}

type resultSigningVector struct {
	Alg       string `json:"alg"`
	SeedHex   string `json:"seed_hex"`
	PublicB64 string `json:"public_b64"`
}

// testEpoch is one epoch of epochs.json with its keys, as the tests use it.
type testEpoch struct {
	id         EpochID
	signing    ed25519.PrivateKey
	public     ed25519.PublicKey
	private    map[string]hpke.PrivateKey
	publicKeys map[string][]byte
	keyIDs     map[string]string
}

// sign is the epoch's SignFunc.
func (e testEpoch) sign(message []byte) ([]byte, error) {
	return ed25519.Sign(e.signing, message), nil
}

// loadEpochs reads epochs.json into keys: the signing key from its seed, and
// the HPKE private keys from the listed private keys. epochs_test.go checks
// that the listed keys are what step 1's derivation makes.
func loadEpochs(t *testing.T) map[string]testEpoch {
	t.Helper()
	var file epochsFile
	loadVector(t, "epochs.json", &file)
	out := map[string]testEpoch{}
	for name, v := range file.Epochs {
		e := testEpoch{
			id:         epochID(t, v.Record.EpochID),
			signing:    ed25519.NewKeyFromSeed(unhex(t, v.ResultSigning.SeedHex)),
			public:     ed25519.PublicKey(unb64(t, v.ResultSigning.PublicB64)),
			private:    map[string]hpke.PrivateKey{},
			publicKeys: map[string][]byte{},
			keyIDs:     map[string]string{},
		}
		for suiteName, s := range v.Suites {
			e.private[suiteName] = privateKeyOf(t, suiteName, unhex(t, s.PrivateHex))
			e.publicKeys[suiteName] = unb64(t, s.PublicB64)
			e.keyIDs[suiteName] = s.ID
		}
		out[name] = e
	}
	if len(out) != 2 {
		t.Fatalf("epochs.json holds %d epochs, the tests know two", len(out))
	}
	return out
}

// privateKeyOf reads a private key of a suite as the vectors list it: an
// X25519 key unclamped, an X-Wing key as its 32 bytes.
func privateKeyOf(t *testing.T, suiteName string, raw []byte) hpke.PrivateKey {
	t.Helper()
	s, ok := suiteNamed(suiteName)
	if !ok {
		t.Fatalf("unknown suite %q", suiteName)
	}
	key, err := s.kem.NewPrivateKey(raw)
	if err != nil {
		t.Fatalf("a private key of %s does not load: %v", suiteName, err)
	}
	return key
}

// --- the HPKE values of a sealed message -------------------------------

type senderRandomness struct {
	IKMEHex                   string `json:"ikm_e_hex"`
	EphemeralPrivateHex       string `json:"ephemeral_private_hex"`
	EphemeralPublicB64        string `json:"ephemeral_public_b64"`
	EphemeralX25519PrivateHex string `json:"ephemeral_x25519_private_hex"`
	MLKEMMHex                 string `json:"mlkem_m_hex"`
}

type keyScheduleVector struct {
	SharedSecretHex   string `json:"shared_secret_hex"`
	KeyHex            string `json:"key_hex"`
	BaseNonceHex      string `json:"base_nonce_hex"`
	ExporterSecretHex string `json:"exporter_secret_hex"`
}

type hpkeVector struct {
	EncB64 string `json:"enc_b64"`
	keyScheduleVector
}

// checkRandomness checks how a vector spells its randomness for a suite: for
// X25519 the ephemeral pair that DeriveKeyPair makes of ikm_e, and enc is its
// public key; for X-Wing m and the ephemeral X25519 key, which ikm_e is made
// of.
func checkRandomness(t *testing.T, suiteName string, r senderRandomness, enc []byte) []byte {
	t.Helper()
	ikmE := unhex(t, r.IKMEHex)
	switch suiteName {
	case SuiteX25519:
		if r.MLKEMMHex != "" || r.EphemeralX25519PrivateHex != "" {
			t.Errorf("X25519 randomness spells X-Wing's parts")
		}
		private := testDeriveX25519(t, ikmE)
		mustEqual(t, "the ephemeral private key", private, unhex(t, r.EphemeralPrivateHex))
		mustEqual(t, "the ephemeral public key is enc", enc, unb64(t, r.EphemeralPublicB64))
	case SuiteXWing:
		if r.EphemeralPrivateHex != "" || r.EphemeralPublicB64 != "" {
			t.Errorf("X-Wing randomness spells X25519's parts")
		}
		if len(ikmE) != 64 {
			t.Fatalf("X-Wing randomness is %d bytes", len(ikmE))
		}
		mustEqual(t, "m", ikmE[:32], unhex(t, r.MLKEMMHex))
		mustEqual(t, "the ephemeral X25519 key", ikmE[32:], unhex(t, r.EphemeralX25519PrivateHex))
	default:
		t.Fatalf("unknown suite %q", suiteName)
	}
	return ikmE
}

// checkSchedule checks a sealed message's key schedule against a vector's.
func checkSchedule(t *testing.T, what string, got testSchedule, want keyScheduleVector) {
	t.Helper()
	mustEqual(t, what+": shared secret", got.sharedSecret, unhex(t, want.SharedSecretHex))
	mustEqual(t, what+": key", got.key, unhex(t, want.KeyHex))
	mustEqual(t, what+": base nonce", got.baseNonce, unhex(t, want.BaseNonceHex))
	mustEqual(t, what+": exporter secret", got.exporterSecret, unhex(t, want.ExporterSecretHex))
}

// --- the reasons of the vectors -----------------------------------------

// reasonErrors maps each word a vector gives for a refusal to the error of
// this package that refuses at the same point. The words are the second
// implementation's names for its rules (README.md, "Conventions"). A word
// not here fails the test that meets it: a refusal this package has not been
// taught is not checked.
var reasonErrors = map[string][]error{
	"create_fields":       {ErrFields},
	"duplicate_field":     {ErrDuplicate},
	"invalid_request":     {ErrRequest},
	"not_one_spelling":    {ErrSpelling},
	"count_mismatch":      {ErrCount},
	"result_key_unusable": {ErrResultKeyUnusable},
	"not_utf8":            {ErrNotUTF8},
	"byte_order_mark":     {ErrByteOrderMark},
	"invalid_fields":      {ErrFields},
	"invalid_value":       {ErrValue},
	"too_large":           {ErrTooLarge},
	"receipt_signature":   {ErrSignature},
	"receipt_header_hash": {ErrHeaderHash},
	"receipt_batch_id":    {ErrBatchID},
	"refusal_batch_id":    {ErrBatchID},
	"refusal_signature":   {ErrSignature},
	"detail_signature":    {ErrSignature},
	"detail_open":         {ErrOpen},
	"detail_plaintext":    {ErrDetailPlaintext},
	// The client's checks (answers.json): the summary's and an answer's
	// one spelling refuse with what the strict reader says of the bytes.
	"summary_spelling":    {ErrSpelling, ErrValue, ErrTooLarge},
	"summary_batch_id":    {ErrBatchID},
	"summary_header_hash": {ErrHeaderHash},
	"summary_epoch":       {ErrEpoch},
	"summary_count":       {ErrCount},
	"summary_signature":   {ErrSignature},
	"summary_kept":        {ErrKept},
	"answer_spelling":     {ErrSpelling, ErrValue, ErrTooLarge},
	"answer_set":          {ErrAnswerSet},
	"answer_run":          {ErrRun},
	"answer_signature":    {ErrSignature},
	"answer_open":         {ErrOpen},
	// An enc of another length than the result suite's, refused before its
	// signature is checked and before anything is opened.
	"answer_enc_length": {ErrEncLength},
	"detail_enc_length": {ErrEncLength},
	// A handed-on receipt or a read that does not say sealed is true.
	"not_sealed": {ErrNotSealed},
}

// checkReason fails the test unless err refuses for the vector's reason.
func checkReason(t *testing.T, what string, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want refused (%s)", what, reason)
		return
	}
	want, ok := reasonErrors[reason]
	if !ok {
		t.Errorf("%s: the reason %q is not one the tests know", what, reason)
		return
	}
	for _, target := range want {
		if errors.Is(err, target) {
			return
		}
	}
	t.Errorf("%s: refused with %v, want the refusal of %s (%v)", what, err, reason, want)
}

// errorsIsAny reports whether err is one of targets.
func errorsIsAny(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

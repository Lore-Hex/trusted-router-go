//go:build go1.26

package sealedtrust

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

func TestAKeyThatPassesEveryCheck(t *testing.T) {
	b, e := newBench(t), newEvidence()
	answer := b.serve(e)
	key := b.passed(answer, e.now)
	first := at(e.document, "epochs", 0)
	chosen := at(first, "keys", 1) // The second key of the epoch has the first of the client's suites.
	if key.Suite != sealedfmt.SuiteXWing || key.ID != chosen["key_id"] || !bytes.Equal(key.PublicKey, chosen["public_key"].([]byte)) {
		t.Errorf("another key was taken: %+v", key)
	}
	if key.Epoch.ID != first["epoch_id"] || key.Epoch.SealNotAfter != first["seal_not_after"] || key.Epoch.OpenNotAfter != first["open_not_after"] ||
		!bytes.Equal(key.Epoch.ResultSigningKey, at(first, "result_signing_key")["public_key"].([]byte)) {
		t.Errorf("another epoch was taken: %+v", key.Epoch)
	}
	pair := e.signedList()
	envelope, err := readEnvelope(answer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.Evidence.Document, envelope.document) || key.Evidence.Token != envelope.token ||
		!bytes.Equal(key.Evidence.CustodyList, pair.list) || !bytes.Equal(key.Evidence.CustodyBundle, pair.bundle) {
		t.Error("the evidence is not what was sent")
	}
	if sealed, err := b.decideAt(key, e.now); sealed != 1 || err != nil {
		t.Errorf("sealed %d times: %v", sealed, err)
	}
	// The suites are the client's, in its order.
	other, err := b.Check(context.Background(), answer, time.Unix(e.now, 0), []string{"another-suite", sealedfmt.SuiteX25519, sealedfmt.SuiteXWing})
	if err != nil || other.Suite != sealedfmt.SuiteX25519 || other.ID != at(first, "keys", 0)["key_id"] {
		t.Errorf("another key was taken: %+v, %v", other, err)
	}
}

func replaced(old, new string) func([]byte) []byte {
	return func(raw []byte) []byte {
		if bytes.Count(raw, []byte(old)) != 1 {
			panic("the text to replace is not there once: " + old)
		}
		return bytes.Replace(raw, []byte(old), []byte(new), 1)
	}
}

func padded(to int) func([]byte) []byte {
	return func(raw []byte) []byte { return append(raw, bytes.Repeat([]byte{' '}, to-len(raw))...) }
}

func text(value string) func([]byte) []byte { return func([]byte) []byte { return []byte(value) } }

// inToken changes one of the token's three segments, after it was signed.
func inToken(part int, change func(string) string) edit {
	return func(e *evidence) {
		e.token = func(token string) string {
			parts := strings.Split(token, ".")
			parts[part] = change(parts[part])
			return strings.Join(parts, ".")
		}
	}
}

// keySet replaces the key that signed the token in the key set.
func keySet(change func(object)) edit {
	return func(e *evidence) { change(at(e.keys, 1)) }
}

func publicNumber(bits uint) string {
	n := new(big.Int).Lsh(big.NewInt(1), bits-1)
	return segment(n.SetBit(n, 0, 1).Bytes())
}

var otherDigest = imageDigest(9)

// eachRule breaks one rule at a time, and names the check and the reason that
// has to refuse. Everything else about the evidence holds.
var eachRule = []struct {
	name   string
	edit   edit
	step   int
	reason string
}{
	// 1. The answer's form.
	{"an answer that is not JSON", func(e *evidence) { e.raw = text("not JSON") }, 1, "invalid_envelope"},
	{"an answer that is not an object", func(e *evidence) { e.raw = text("[]") }, 1, "invalid_envelope"},
	{"an empty answer", func(e *evidence) { e.raw = text("") }, 1, "invalid_envelope"},
	{"more after the answer", func(e *evidence) { e.raw = func(raw []byte) []byte { return append(raw, '{', '}') } }, 1, "invalid_envelope"},
	{"an answer that is not UTF-8", func(e *evidence) { e.raw = replaced("gcp-cs-jwt", "gcp-cs-jwt\xff") }, 1, "invalid_envelope"},
	{"an answer over its limit", func(e *evidence) { e.raw = padded(1<<20 + 1) }, 1, "invalid_envelope"},
	{"a fourth member", func(e *evidence) { e.answer = func(a object) { a["more"] = 1 } }, 1, "invalid_envelope"},
	{"no att", func(e *evidence) { e.answer = func(a object) { delete(a, "att") } }, 1, "invalid_envelope"},
	{"a member under another name", func(e *evidence) { e.raw = replaced(`"att":`, `"Att":`) }, 1, "invalid_envelope"},
	{"a member twice", func(e *evidence) { e.raw = replaced(`{"att":`, `{"att":"a","att":`) }, 1, "invalid_envelope"},
	{"an empty att", func(e *evidence) { e.token = func(string) string { return "" } }, 1, "invalid_envelope"},
	{"an att that is not a string", func(e *evidence) { e.answer = func(a object) { a["att"] = 1 } }, 1, "invalid_envelope"},
	{"a document that is not base64", func(e *evidence) { e.answer = func(a object) { a["document"] = "e30" } }, 1, "invalid_envelope"},
	{"a document in another spelling of base64", func(e *evidence) { e.answer = func(a object) { a["document"] = "e31=" } }, 1, "invalid_envelope"},
	{"another kind of token", func(e *evidence) { e.answer = func(a object) { a["att_kind"] = "aws" } }, 1, "invalid_att_kind"},

	// 2. The key set and the token.
	{"no list of keys", func(e *evidence) { e.keys = nil }, 2, "attestation_keys_unavailable"},
	{"a token of two segments", func(e *evidence) {
		e.token = func(token string) string { return token[:strings.LastIndex(token, ".")] }
	}, 2, "invalid_token"},
	{"a token with an empty segment", inToken(1, func(string) string { return "" }), 2, "invalid_token"},
	{"a token that is not ASCII", inToken(2, func(s string) string { return s + "é" }), 2, "invalid_token"},
	{"a token over its limit", inToken(2, func(s string) string { return s + strings.Repeat("A", 64<<10) }), 2, "token_too_large"},
	{"a header that is not base64url", inToken(0, func(s string) string { return s + "=" }), 2, "invalid_token_header"},
	{"a header that is not an object", func(e *evidence) { e.headerText = text("[]") }, 2, "invalid_token_header"},
	{"a header member twice", func(e *evidence) { e.headerText = replaced(`{"alg":`, `{"alg":"none","alg":`) }, 2, "invalid_token_header"},
	{"a critical header", header([]any{"exp"}, "crit"), 2, "unsupported_critical_header"},
	{"another algorithm", header("HS256", "alg"), 2, "invalid_token_alg"},
	{"no algorithm", header(missing, "alg"), 2, "invalid_token_alg"},
	{"no kid", header(missing, "kid"), 2, "missing_kid"},
	{"an empty kid", header("", "kid"), 2, "missing_kid"},
	{"a kid that no key has", header("another", "kid"), 2, "unknown_kid"},
	{"the kid of another key", header("other", "kid"), 2, "invalid_signature"},
	{"a key without its number", keySet(func(key object) { delete(key, "n") }), 2, "invalid_jwk"},
	{"a key whose number is not base64url", keySet(func(key object) { key["n"] = key["n"].(string) + "=" }), 2, "invalid_jwk"},
	{"a key over its limit", keySet(func(key object) { key["n"] = publicNumber(16385) }), 2, "invalid_jwk"},
	{"a small key", func(e *evidence) {
		small, err := rsa.GenerateKey(rand.Reader, 2047)
		if err != nil {
			panic(err)
		}
		e.signer, e.keys[1] = small, jwk("current", &small.PublicKey)
	}, 2, "rsa_key_too_small"},
	{"a key of another kind", keySet(func(key object) { key["kty"] = "EC" }), 2, "invalid_signature"},
	{"a key without an exponent", keySet(func(key object) { delete(key, "e") }), 2, "invalid_signature"},
	{"a key with another exponent", keySet(func(key object) { key["e"] = segment([]byte{3}) }), 2, "invalid_signature"},
	{"a key with the exponent 1", keySet(func(key object) { key["e"] = segment([]byte{1}) }), 2, "invalid_signature"},
	{"a key with an even exponent", keySet(func(key object) { key["e"] = segment([]byte{1, 0, 0}) }), 2, "invalid_signature"},
	{"a key with a huge exponent", keySet(func(key object) { key["e"] = segment(bytes.Repeat([]byte{1}, 9)) }), 2, "invalid_signature"},
	{"something in the key set that is no key", func(e *evidence) { e.keys = append(e.keys, 1) }, 2, "invalid_signature"},
	{"a token signed with another key", func(e *evidence) { e.signer = otherIssuer() }, 2, "invalid_signature"},
	{"a signature that is not base64url", inToken(2, func(s string) string { return s + "!" }), 2, "invalid_signature"},
	{"a signature in another spelling of base64url", inToken(2, func(s string) string {
		// The last of 342 digits has four spare bits, which are 0.
		return s[:len(s)-1] + string(rune(s[len(s)-1]+1))
	}), 2, "invalid_signature"},
	{"claims changed after the signature", inToken(1, func(string) string { return segment([]byte(`{"iss":"` + TokenIssuer + `"}`)) }), 2, "invalid_signature"},
	{"claims that are not an object", func(e *evidence) { e.claimsText = text("1") }, 2, "invalid_token_payload"},
	{"a claim twice", func(e *evidence) { e.claimsText = replaced(`{"aud":`, `{"aud":"a","aud":`) }, 2, "invalid_token_payload"},
	{"a member twice inside a claim", func(e *evidence) { e.claimsText = replaced(`"instance_id":`, `"instance_id":"0","instance_id":`) }, 2, "invalid_token_payload"},
	{"another issuer", claim("https://accounts.google.com", "iss"), 2, "invalid_issuer"},
	{"another audience", claim("https://trustedrouter.com", "aud"), 2, "invalid_audience"},
	{"a second audience", claim([]any{tokenAudience, "other"}, "aud"), 2, "invalid_audience"},
	{"no audience", claim(missing, "aud"), 2, "invalid_audience"},
	{"an exp that is no number", claim("soon", "exp"), 2, "invalid_token_time"},
	{"an exp with a fraction", claim(1.5, "exp"), 2, "invalid_token_time"},
	{"no exp", claim(missing, "exp"), 2, "invalid_token_time"},
	{"no iat", claim(missing, "iat"), 2, "invalid_token_time"},
	{"a negative nbf", claim(-1, "nbf"), 2, "invalid_token_time"},
	{"a token that expires now", claim(testNow, "exp"), 2, "token_expired"},
	{"a token issued 61 seconds ahead", claim(testNow+61, "iat"), 2, "token_from_future"},
	{"a token issued 2 hours and a second ago", claim(testNow-7201, "iat"), 2, "token_too_old"},
	{"a token valid from 61 seconds ahead", claim(testNow+61, "nbf"), 2, "token_not_yet_valid"},
	{"two nonces", claim([]any{strings.Repeat("a", 64), strings.Repeat("b", 64)}, "eat_nonce"), 2, "invalid_nonce"},
	{"a nonce in upper case", claim(strings.Repeat("A", 64), "eat_nonce"), 2, "invalid_nonce"},
	{"a short nonce", claim(strings.Repeat("a", 62), "eat_nonce"), 2, "invalid_nonce"},
	{"another software", claim("GCE", "swname"), 2, "invalid_swname"},
	{"a machine that can be debugged", claim("enabled", "dbgstat"), 2, "debug_enabled"},
	{"no submods", claim([]any{}, "submods"), 2, "invalid_submods"},
	{"an image that is not stable", claim([]any{"LATEST", "USABLE"}, "submods", "confidential_space", "support_attributes"), 2, "missing_stable_attribute"},
	{"STABLE as a string of its own", claim("STABLE", "submods", "confidential_space", "support_attributes"), 2, "missing_stable_attribute"},
	{"hardware that is not confidential", claim("GCP_SHIELDED_VM", "hwmodel"), 2, "invalid_hardware"},
	{"another project", claim("1", "submods", "gce", "project_number"), 2, "invalid_project_number"},
	{"a project's number as a number", claim(int64(44325983244), "submods", "gce", "project_number"), 2, "invalid_project_number"},
	{"another service account", claim([]any{"someone@else.iam.gserviceaccount.com"}, "google_service_accounts"), 2, "invalid_service_account"},
	{"an image digest in upper case", claim("sha256:"+strings.Repeat("AB", 32), "submods", "container", "image_digest"), 2, "invalid_image_digest"},
	{"no image digest", claim(missing, "submods", "container", "image_digest"), 2, "invalid_image_digest"},
	{"no machine id", claim(missing, "submods", "gce", "instance_id"), 2, "missing_vm_identity"},
	{"an empty zone", claim("", "submods", "gce", "zone"), 2, "missing_vm_identity"},

	// 3. The binding and the document.
	{"a token bound to another document", claim(strings.Repeat("0", 64), "eat_nonce"), 3, "document_binding_mismatch"},
	{"a document changed by one space", func(e *evidence) {
		bound := changed(nil, encode(e.document))
		binding, err := sealedfmt.DocumentBinding(bound)
		if err != nil {
			panic(err)
		}
		e.claims["eat_nonce"] = hex.EncodeToString(binding[:])
		e.documentText = padded(len(bound) + 1)
	}, 3, "document_binding_mismatch"},
	{"a document that is not JSON", func(e *evidence) { e.documentText = text("{") }, 3, "invalid_document"},
	{"a document member twice", func(e *evidence) { e.documentText = replaced(`{"as_of":`, `{"as_of":1,"as_of":`) }, 3, "invalid_document"},
	{"an epoch member twice", func(e *evidence) { e.documentText = replaced(`"preferred":true`, `"preferred":false,"preferred":true`) }, 3, "invalid_document"},
	{"a document of version 2", inDocument(2, "v"), 3, "invalid_document"},
	{"a version that is a string", inDocument("1", "v"), 3, "invalid_document"},
	{"no as_of", inDocument(missing, "as_of"), 3, "invalid_document"},
	{"an as_of past 2^53", inDocument(int64(1<<53+1), "as_of"), 3, "invalid_document"},
	{"no custody list named", inDocument(missing, "custody_list"), 3, "invalid_document"},
	{"no time of the custody list", inDocument(missing, "custody_list", "issued_at"), 3, "invalid_document"},
	{"a custody list hash in upper case", inDocument(strings.Repeat("A", 64), "custody_list", "sha256"), 3, "invalid_document"},
	{"no epochs", inDocument(missing, "epochs"), 3, "invalid_document"},
	{"an epoch that is not an object", inDocument([]any{1}, "epochs"), 3, "invalid_document"},
	{"an epoch id in upper case", inDocument(strings.Repeat("A", 32), "epochs", 1, "epoch_id"), 3, "invalid_document"},
	{"an epoch id twice", func(e *evidence) {
		put(e.document, at(e.document, "epochs", 0)["epoch_id"], "epochs", 1, "epoch_id")
	}, 3, "invalid_document"},
	{"no created_at", inDocument(missing, "epochs", 1, "created_at"), 3, "invalid_document"},
	{"a seal window that ends as it starts", inDocument(testNow+5000, "epochs", 1, "created_at"), 3, "invalid_document"},
	{"a seal window that outlasts the opening", inDocument(testNow+5000, "epochs", 1, "open_not_after"), 3, "invalid_document"},
	{"a preferred that is a string", inDocument("true", "epochs", 1, "preferred"), 3, "invalid_document"},
	{"two preferred epochs", inDocument(true, "epochs", 1, "preferred"), 3, "invalid_document"},
	{"no rule", inDocument(missing, "epochs", 1, "rule"), 3, "invalid_document"},
	{"no genesis digest", inDocument(missing, "epochs", 1, "genesis_digest"), 3, "invalid_document"},
	{"no genesis time", inDocument(missing, "epochs", 1, "genesis_list_issued_at"), 3, "invalid_document"},
	{"an epoch without keys", inDocument([]any{}, "epochs", 1, "keys"), 3, "invalid_document"},
	{"a key that is not an object", inDocument([]any{1}, "epochs", 1, "keys"), 3, "invalid_document"},
	{"a short key id", inDocument("ab", "epochs", 1, "keys", 0, "key_id"), 3, "invalid_document"},
	{"a key without a suite", inDocument("", "epochs", 1, "keys", 0, "suite"), 3, "invalid_document"},
	{"a public key that is not base64", inDocument("A", "epochs", 1, "keys", 0, "public_key"), 3, "invalid_document"},
	{"a time that is written -0", func(e *evidence) {
		put(e.document, 0, "as_of")
		e.documentText = replaced(`"as_of":0`, `"as_of":-0`)
	}, 3, "invalid_document"},
	{"no result signing key", inDocument(missing, "epochs", 1, "result_signing_key"), 3, "invalid_document"},
	{"a result signing key of another kind", inDocument("RSA", "epochs", 1, "result_signing_key", "alg"), 3, "invalid_document"},
	{"a short result signing key", inDocument([]byte{1}, "epochs", 1, "result_signing_key", "public_key"), 3, "invalid_document"},
	{"a key id that names another key", inDocument(strings.Repeat("0", 32), "epochs", 0, "keys", 1, "key_id"), 3, "invalid_document"},
	{"a public key of another length", inDocument([]byte{1}, "epochs", 0, "keys", 1, "public_key"), 3, "invalid_document"},

	// 4. The list, its bundle and its times.
	{"a list signed by another workflow", func(e *evidence) {
		e.bundle = func([]byte) []byte { return sign(append(encode(e.list), ' '), e.logTime).bundle }
	}, 4, "custody_signature_invalid"},
	{"a bundle over its limit", func(e *evidence) { e.bundle = padded(64<<10 + 1) }, 4, "custody_list_unavailable"},
	{"a bundle that is not JSON", func(e *evidence) { e.bundle = text("bundle") }, 4, "invalid_custody_bundle"},
	{"a bundle member twice", func(e *evidence) { e.bundle = replaced(`{"mediaType":`, `{"mediaType":"","mediaType":`) }, 4, "invalid_custody_bundle"},
	{"an older kind of bundle", inBundle("application/vnd.dev.sigstore.bundle+json;version=0.3", "mediaType"), 4, "invalid_custody_bundle"},
	{"a bundle with an envelope", inBundle(nil, "dsseEnvelope"), 4, "invalid_custody_bundle"},
	{"a bundle with a bare key", inBundle(object{"publicKey": object{"hint": "a"}, "tlogEntries": []any{}}, "verificationMaterial"), 4, "invalid_custody_bundle"},
	{"a bundle with a chain", inBundle(nil, "verificationMaterial", "x509CertificateChain"), 4, "invalid_custody_bundle"},
	{"a bundle over another digest", inBundle("SHA2_512", "messageSignature", "messageDigest", "algorithm"), 4, "invalid_custody_bundle"},
	{"a bundle without a digest", inBundle(missing, "messageSignature", "messageDigest"), 4, "invalid_custody_bundle"},
	{"a bundle without a log entry", inBundle([]any{}, "verificationMaterial", "tlogEntries"), 4, "invalid_custody_bundle"},
	{"a bundle with two log entries", inBundle([]any{logEntry(testNow - 3570), logEntry(testNow - 3570)}, "verificationMaterial", "tlogEntries"), 4, "invalid_custody_bundle"},
	{"no signed promise of the log", inBundle(missing, "verificationMaterial", "tlogEntries", 0, "inclusionPromise"), 4, "invalid_custody_bundle"},
	{"no log time", inBundle(missing, "verificationMaterial", "tlogEntries", 0, "integratedTime"), 4, "invalid_custody_bundle"},
	{"the log time 0", inBundle("0", "verificationMaterial", "tlogEntries", 0, "integratedTime"), 4, "invalid_custody_bundle"},
	{"a log time after a space", inBundle(" 1801096430", "verificationMaterial", "tlogEntries", 0, "integratedTime"), 4, "invalid_custody_bundle"},
	{"a log time that is a boolean", inBundle(true, "verificationMaterial", "tlogEntries", 0, "integratedTime"), 4, "invalid_custody_bundle"},
	{"a log time past 2^53", inBundle("9007199254740993", "verificationMaterial", "tlogEntries", 0, "integratedTime"), 4, "invalid_custody_bundle"},
	{"another log time than was signed", inBundle("1801096431", "verificationMaterial", "tlogEntries", 0, "integratedTime"), 4, "custody_signature_invalid"},
	{"a list over its limit", func(e *evidence) { e.listText = padded(16<<10 + 1) }, 4, "custody_list_unavailable"},
	{"a list with a sixth member", inList(1, "more"), 4, "invalid_custody_list"},
	{"a list without a plane", inList(missing, "plane"), 4, "invalid_custody_list"},
	{"a list of another schema", inList("tr.other/1", "schema"), 4, "invalid_custody_list"},
	{"a list of another plane", inList("aws", "plane"), 4, "invalid_custody_list"},
	{"a list whose time is a string", inList("1801096400", "issued_at"), 4, "invalid_custody_list"},
	{"a list without an end", inList(missing, "expires_at"), 4, "invalid_custody_list"},
	{"a list that ends as it starts", inList(testNow-3600, "expires_at"), 4, "invalid_custody_list"},
	{"a list for 15 days and a second", inList(testNow-3600+15*86400+1, "expires_at"), 4, "invalid_custody_list"},
	{"an empty list", inList([]any{}, "image_digests"), 4, "invalid_custody_list"},
	{"a list of 65 images", inList(manyDigests(65), "image_digests"), 4, "invalid_custody_list"},
	{"an unsorted list", inList([]any{imageDigest(2), imageDigest(1)}, "image_digests"), 4, "invalid_custody_list"},
	{"an image twice", inList([]any{imageDigest(2), imageDigest(2)}, "image_digests"), 4, "invalid_custody_list"},
	{"something that is no digest", inList([]any{"sha256:2"}, "image_digests"), 4, "invalid_custody_list"},
	{"a list that expires now", inList(testNow, "expires_at"), 4, "custody_list_expired"},
	{"a list issued 301 seconds ahead of the clock", func(e *evidence) {
		e.list, e.logTime = listOf(testNow+301, imageDigest(2)), testNow+301
	}, 4, "custody_list_future_clock"},
	{"a list issued 301 seconds ahead of the log", func(e *evidence) { e.logTime = testNow - 3600 - 301 }, 4, "custody_list_future_log_time"},
	{"a list older than the document's", inDocument(testNow-3599, "custody_list", "issued_at"), 4, "custody_list_older_than_document"},
	{"other bytes than the document's at its time", inDocument(testNow-3600, "custody_list", "issued_at"), 4, "custody_list_hash_mismatch"},

	// 5. The image.
	{"an image that is not in the list", claim(otherDigest, "submods", "container", "image_digest"), 5, "image_digest_not_in_custody_list"},

	// 6. The epoch.
	{"no preferred epoch", inDocument(missing, "epochs", 0, "preferred"), 6, "no_preferred_epoch"},
	{"a seal window that ends in 60 seconds", inDocument(testNow+60, "epochs", 0, "seal_not_after"), 6, "seal_window"},
	{"keys of other suites only", func(e *evidence) {
		put(e.document, "another", "epochs", 0, "keys", 0, "suite")
		put(e.document, "yet-another", "epochs", 0, "keys", 1, "suite")
	}, 6, "no_usable_suite"},
}

func manyDigests(n int) []any {
	digests := make([]any, n)
	for i := range digests {
		digests[i] = imageDigest(i)
	}
	return digests
}

func TestEachRuleAlone(t *testing.T) {
	for _, test := range eachRule {
		t.Run(test.name, func(t *testing.T) {
			b, e := newBench(t), newEvidence()
			test.edit(e)
			_, err := b.checkAt(b.serve(e), e.now)
			refusal := wantRefusal(t, err, test.step, test.reason)
			// An answer that is not in its form is refused before any
			// evidence is fetched.
			if fetched := b.network.fetched(); (len(fetched) == 0) != (test.step == 1) {
				t.Errorf("check %d refused after the fetches %v", refusal.Step, fetched)
			}
			// A key that does not match its id is noticed as it is chosen,
			// after check 4. Every other refusal comes before the list is
			// accepted, or in the checks after it.
			if b.newest != nil && (test.step < 3 || test.step == 4) {
				t.Error("a list was accepted that did not pass check 4")
			}
		})
	}
}

// The other side of each boundary, and what the rules leave alone.
func TestAtTheEdgeOfEachRule(t *testing.T) {
	for _, test := range []struct {
		name string
		edit edit
	}{
		{"an answer of 1 MiB", func(e *evidence) { e.raw = padded(1 << 20) }},
		{"an audience in a list of one", claim([]any{tokenAudience}, "aud")},
		{"a nonce in a list of one", func(e *evidence) {
			binding, err := sealedfmt.DocumentBinding(encode(e.document))
			if err != nil {
				panic(err)
			}
			e.claims["eat_nonce"] = []any{hex.EncodeToString(binding[:])}
		}},
		{"a token that expires in a second", claim(testNow+1, "exp")},
		{"a token issued 60 seconds ahead", claim(testNow+60, "iat")},
		{"a token issued 2 hours ago", claim(testNow-7200, "iat")},
		{"a token valid from 60 seconds ahead", claim(testNow+60, "nbf")},
		{"a token without nbf", claim(missing, "nbf")},
		{"a machine with AMD SEV", claim("GCP_AMD_SEV", "hwmodel")},
		{"a machine with AMD SEV-ES", claim("GCP_AMD_SEV_ES", "hwmodel")},
		{"no zone", claim(missing, "submods", "gce", "zone")},
		{"a claim it does not know", claim("anything", "more")},
		{"a key of another kind beside the one named", func(e *evidence) { e.keys[0] = object{"kty": "EC", "kid": "other"} }},
		{"members of the document it does not know", func(e *evidence) {
			put(e.document, 1, "more")
			put(e.document, 1, "epochs", 0, "more")
			put(e.document, 1, "epochs", 0, "keys", 0, "more")
		}},
		{"a time that is 0", inDocument(0, "as_of")},
		{"an epoch that is not preferred", inDocument(false, "epochs", 1, "preferred")},
		{"a suite it does not know", inDocument("another", "epochs", 0, "keys", 0, "suite")},
		{"a key of a suite it does not know beside its own two", func(e *evidence) {
			epoch := at(e.document, "epochs", 0)
			epoch["keys"] = append(epoch["keys"].([]any), object{"key_id": hex.EncodeToString(make([]byte, 16)), "suite": "another", "public_key": []byte{1}})
		}},
		{"a list of 16 KiB in a bundle of 64 KiB", func(e *evidence) {
			e.listText, e.bundle = padded(16<<10), padded(64<<10)
		}},
		{"a log time as a number", inBundle(testNow-3570, "verificationMaterial", "tlogEntries", 0, "integratedTime")},
		{"a bundle with timestamps", inBundle(object{}, "verificationMaterial", "timestampVerificationData")},
		{"a list that expires in a second", inList(testNow+1, "expires_at")},
		{"a list for 15 days", inList(testNow-3600+15*86400, "expires_at")},
		{"a list of 64 images", inList(manyDigests(64), "image_digests")},
		{"a list issued 300 seconds ahead of the clock", func(e *evidence) {
			e.list, e.logTime = listOf(testNow+300, imageDigest(2)), testNow
		}},
		{"a list issued 300 seconds ahead of the log", func(e *evidence) { e.logTime = testNow - 3600 - 300 }},
		{"the document's own list", func(e *evidence) {
			pair := e.signedList()
			list, err := readCustodyList(pair.list)
			if err != nil {
				panic(err)
			}
			put(e.document, list.issuedAt, "custody_list", "issued_at")
			put(e.document, hex.EncodeToString(list.sha256[:]), "custody_list", "sha256")
		}},
		{"a seal window that ends in 61 seconds", inDocument(testNow+61, "epochs", 0, "seal_not_after")},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, e := newBench(t), newEvidence()
			test.edit(e)
			key := b.passed(b.serve(e), e.now)
			if sealed, err := b.decideAt(key, e.now); sealed != 1 || err != nil {
				t.Errorf("sealed %d times: %v", sealed, err)
			}
		})
	}
}

func TestTheClientsClockHasToBeATime(t *testing.T) {
	for _, now := range []int64{-1, 1<<53 + 1} {
		b, e := newBench(t), newEvidence()
		_, err := b.checkAt(b.serve(e), now)
		wantRefusal(t, err, 4, "invalid_clock")
	}
}

// The list is read only once its signature has verified, and its log time is
// the one that Sigstore verified.
func TestTheLogTimeIsTheVerifiedOne(t *testing.T) {
	b, e := newBench(t), newEvidence()
	b.source.set(rootSaying(e.logTime+1), rootSaying(e.logTime+1))
	_, err := b.checkAt(b.serve(e), e.now)
	wantRefusal(t, err, 4, "invalid_custody_bundle")

	b = newBench(t)
	b.source.set(rootSaying(e.logTime), rootSaying(e.logTime))
	b.passed(b.serve(e), e.now)
}

type rootSaying int64

func (r rootSaying) Verify([]byte, []byte, string, string) (int64, error) { return int64(r), nil }

// The rules are compiled in. This is their one spelling outside of the code.
func TestThePinnedNames(t *testing.T) {
	want := []string{
		"https://confidentialcomputing.googleapis.com",
		"https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com",
		"trustedrouter-sealing-key-v1",
		"44325983244",
		"quill-workload@quill-cloud-proxy.iam.gserviceaccount.com",
		"https://trust.trustedrouter.com/gcp/custody-accepted.json",
		"https://trust.trustedrouter.com/gcp/custody-accepted.json.bundle",
		"https://trust.quill.lorehex.co/gcp/custody-accepted.json",
		"https://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle",
		"https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main",
		"https://token.actions.githubusercontent.com",
	}
	got := []string{
		TokenIssuer, KeySetURL, tokenAudience, tokenProjectNumber, tokenServiceAccount,
		trustHosts[0] + listPath, trustHosts[0] + bundlePath, trustHosts[1] + listPath, trustHosts[1] + bundlePath,
		custodySigner, custodyIssuer,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

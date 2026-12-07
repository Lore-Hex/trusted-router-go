package trustedrouter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	receiptTestNow    = int64(1756224000)
	receiptTestIssuer = "https://api.trustedrouter.com"
)

func stringPointer(value string) *string     { return &value }
func boolPointer(value bool) *bool           { return &value }
func testB64URL(value []byte) string         { return base64.RawURLEncoding.EncodeToString(value) }
func testDigest(value []byte) string         { digest := sha256.Sum256(value); return testB64URL(digest[:]) }
func receiptErrorIs[T error](err error) bool { var target T; return errors.As(err, &target) }
func requireNoReceiptError(t *testing.T, err error) { // keep failure output uniform across fixture cases
	t.Helper()
	if err != nil {
		t.Fatalf("VerifyReceipt returned error: %v", err)
	}
}

func baseReceiptClaims(responseOf string, responsePreimage []byte) map[string]any {
	resp := map[string]any{
		"alg":  "sha256",
		"hash": testDigest(responsePreimage),
		"of":   responseOf,
	}
	if responseOf != "body" {
		resp["events"] = 1
	}
	return map[string]any{
		"rv":    1,
		"iss":   receiptTestIssuer,
		"iat":   receiptTestNow,
		"jti":   "chatcmpl-test",
		"gen":   "gen-test",
		"nonce": "nonce_test",
		"route": "chat.completions",
		"req": map[string]any{
			"alg": "sha256", "hash": testDigest([]byte("request")), "of": "body",
		},
		"resp": resp,
		"model": map[string]any{
			"requested": "trustedrouter/auto",
			"selected":  "model",
			"provider":  "provider",
			"endpoint":  "model@provider/prepaid",
		},
		"upstream": map[string]any{
			"tier":                    "tee-verified",
			"policy":                  "chutes-tdx-nvidia-e2e-v1",
			"verified_at":             receiptTestNow - 60,
			"verification_expires_at": receiptTestNow + 60,
		},
		"att_sha256": testDigest([]byte("attestation")),
	}
}

type signedTestReceipt struct {
	receipt   any
	protected string
	payload   string
	signature string
	publicKey ed25519.PublicKey
}

func signTestReceipt(
	t *testing.T,
	claims map[string]any,
	flattened bool,
	headerUpdates map[string]any,
	signingOverride ed25519.PrivateKey,
) signedTestReceipt {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return signTestReceiptWithKey(t, claims, flattened, headerUpdates, privateKey, signingOverride)
}

func signTestReceiptWithKey(
	t *testing.T,
	claims map[string]any,
	flattened bool,
	headerUpdates map[string]any,
	privateKey ed25519.PrivateKey,
	signingOverride ed25519.PrivateKey,
) signedTestReceipt {
	t.Helper()
	publicKey := privateKey.Public().(ed25519.PublicKey)
	header := map[string]any{
		"alg": "EdDSA",
		"typ": receiptType,
		"kid": testDigest(publicKey),
		"jwk": map[string]any{
			"kty": "OKP", "crv": "Ed25519", "x": testB64URL(publicKey),
		},
	}
	if flattened {
		header["att"] = "fake.jwt.token"
		header["att_kind"] = "gcp-cs-jwt"
	}
	for key, value := range headerUpdates {
		if value == nil {
			delete(header, key)
		} else {
			header[key] = value
		}
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	protected := testB64URL(headerBytes)
	payload := testB64URL(payloadBytes)
	signer := privateKey
	if signingOverride != nil {
		signer = signingOverride
	}
	signature := testB64URL(ed25519.Sign(signer, []byte(protected+"."+payload)))
	result := signedTestReceipt{
		protected: protected,
		payload:   payload,
		signature: signature,
		publicKey: publicKey,
	}
	if flattened {
		result.receipt = map[string]any{
			"protected": protected, "payload": payload, "signature": signature,
		}
	} else {
		result.receipt = protected + "." + payload + "." + signature
	}
	return result
}

func receiptEvent(t *testing.T, receipt any) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"id": "chatcmpl-test", "object": "chat.completion.chunk", "choices": []any{},
		"inference_receipt": receipt,
	})
	if err != nil {
		t.Fatalf("marshal receipt event: %v", err)
	}
	return append(append([]byte("data: "), payload...), []byte("\n\n")...)
}

func makeStreamReceipt(t *testing.T, eventsClaim int) (map[string]any, []byte) {
	t.Helper()
	payload := []byte(`{"choices":[{"delta":{"content":"hello"}}]}`)
	claims := baseReceiptClaims("sse-data-v1", append(append([]byte(nil), payload...), '\n'))
	delete(claims, "att_sha256")
	claims["resp"].(map[string]any)["events"] = eventsClaim
	signed := signTestReceipt(t, claims, true, nil, nil)
	receipt := signed.receipt.(map[string]any)
	stream := append(append(append([]byte("data: "), payload...), []byte("\n\n")...), receiptEvent(t, receipt)...)
	stream = append(stream, []byte("data: [DONE]\n\n")...)
	return receipt, stream
}

func stubReceiptAttestation(t *testing.T) {
	t.Helper()
	oldPolicy := receiptPolicyFromTrustRelease
	oldVerify := receiptVerifyReceiptKeyAttestation
	receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
		return AttestationPolicy{ExpectedImageDigest: "sha256:test"}, nil
	}
	receiptVerifyReceiptKeyAttestation = func(context.Context, []byte, VerifyReceiptKeyAttestationOptions) error {
		return nil
	}
	t.Cleanup(func() {
		receiptPolicyFromTrustRelease = oldPolicy
		receiptVerifyReceiptKeyAttestation = oldVerify
	})
}

func TestReceiptFrozenFixtures(t *testing.T) {
	stubReceiptAttestation(t)
	root := filepath.Join("internal", "receipts", "testdata", "fixtures")
	for _, name := range []string{"compact-body", "chat-stream", "responses-stream"} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(root, name)
			var metadata struct {
				ExpectedNonce      string  `json:"expected_nonce"`
				RequireAttestation bool    `json:"require_attestation"`
				Now                float64 `json:"now"`
			}
			metadataBytes, err := os.ReadFile(filepath.Join(directory, "metadata.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
				t.Fatal(err)
			}
			receipt, err := os.ReadFile(filepath.Join(directory, "receipt.jws"))
			if err != nil {
				t.Fatal(err)
			}
			requestBody, err := os.ReadFile(filepath.Join(directory, "request.body"))
			if err != nil {
				t.Fatal(err)
			}
			opts := VerifyReceiptOptions{
				RequestBody:        requestBody,
				ExpectedNonce:      &metadata.ExpectedNonce,
				Now:                &metadata.Now,
				RequireAttestation: &metadata.RequireAttestation,
			}
			if name == "compact-body" {
				opts.ResponseBody, err = os.ReadFile(filepath.Join(directory, "response.body"))
			} else {
				opts.ResponseStream, err = os.ReadFile(filepath.Join(directory, "response.sse"))
			}
			if err != nil {
				t.Fatal(err)
			}
			verified, err := VerifyReceipt(receipt, receiptTestIssuer, opts)
			requireNoReceiptError(t, err)
			if verified.RV != 1 {
				t.Fatalf("RV = %d, want 1", verified.RV)
			}
		})
	}
}

func TestReceiptBindingsAreRequiredByDefaultAndCanBeDisabled(t *testing.T) {
	signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
	now := float64(receiptTestNow)
	withoutAttestation := boolPointer(false)

	_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
		Now:                &now,
		RequireAttestation: withoutAttestation,
	})
	if !receiptErrorIs[*MissingBindingError](err) || !receiptErrorIs[*ReceiptClaimsError](err) ||
		!strings.Contains(err.Error(), "missing request_body and response_body or response_stream") {
		t.Fatalf("got %T (%v), want MissingBindingError naming both missing bindings", err, err)
	}

	verified, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
		Now:                &now,
		RequireAttestation: withoutAttestation,
		RequireBindings:    boolPointer(false),
	})
	requireNoReceiptError(t, err)
	if verified.Issuer != receiptTestIssuer {
		t.Fatalf("Issuer = %q, want %q", verified.Issuer, receiptTestIssuer)
	}
}

func TestReceiptPartialBindingsFailClosedByDefault(t *testing.T) {
	signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
	now := float64(receiptTestNow)
	withoutAttestation := boolPointer(false)

	_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
		RequestBody:        []byte("request"),
		Now:                &now,
		RequireAttestation: withoutAttestation,
	})
	if !receiptErrorIs[*MissingBindingError](err) || !strings.Contains(err.Error(), "missing response_body or response_stream") {
		t.Fatalf("got %T (%v), want MissingBindingError naming response binding", err, err)
	}

	_, err = VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
		ResponseBody:       []byte("response"),
		Now:                &now,
		RequireAttestation: withoutAttestation,
	})
	if !receiptErrorIs[*MissingBindingError](err) || !strings.Contains(err.Error(), "missing request_body") {
		t.Fatalf("got %T (%v), want MissingBindingError naming request binding", err, err)
	}
}

func TestReceiptIssuerPinningAndNormalization(t *testing.T) {
	now := float64(receiptTestNow)
	options := VerifyReceiptOptions{
		Now:                &now,
		RequireAttestation: boolPointer(false),
		RequireBindings:    boolPointer(false),
	}

	signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
	verified, err := VerifyReceipt(signed.receipt, receiptTestIssuer, options)
	requireNoReceiptError(t, err)
	if verified.Issuer != receiptTestIssuer {
		t.Fatalf("Issuer = %q, want %q", verified.Issuer, receiptTestIssuer)
	}
	_, err = VerifyReceipt(signed.receipt, "https://other.example", options)
	if !receiptErrorIs[*ReceiptIssuerError](err) || !receiptErrorIs[*ReceiptClaimsError](err) || !strings.Contains(err.Error(), "iss claim check failed: expected") {
		t.Fatalf("got %T (%v), want typed issuer mismatch", err, err)
	}

	for _, testCase := range []struct {
		name           string
		receiptIssuer  string
		expectedIssuer string
	}{
		{name: "host and scheme case with slash", receiptIssuer: "https://API.TrustedRouter.COM/", expectedIssuer: "HTTPS://api.trustedrouter.com"},
		{name: "non-default port", receiptIssuer: "https://API.TrustedRouter.COM:8443/", expectedIssuer: "https://api.trustedrouter.com:8443"},
		{name: "default port stripped", receiptIssuer: "https://API.TrustedRouter.COM:443/", expectedIssuer: receiptTestIssuer},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			claims := baseReceiptClaims("body", []byte("response"))
			claims["iss"] = testCase.receiptIssuer
			receipt := signTestReceipt(t, claims, false, nil, nil)
			got, verifyErr := VerifyReceipt(receipt.receipt, testCase.expectedIssuer, options)
			requireNoReceiptError(t, verifyErr)
			if got.Issuer != testCase.receiptIssuer {
				t.Fatalf("Issuer = %q, want original signed value %q", got.Issuer, testCase.receiptIssuer)
			}
		})
	}

	claims := baseReceiptClaims("body", []byte("response"))
	claims["iss"] = receiptTestIssuer + ":8443"
	wrongPort := signTestReceipt(t, claims, false, nil, nil)
	_, err = VerifyReceipt(wrongPort.receipt, receiptTestIssuer, options)
	if !receiptErrorIs[*ReceiptIssuerError](err) || !strings.Contains(err.Error(), "iss claim check failed: expected") {
		t.Fatalf("got %T (%v), want issuer port mismatch", err, err)
	}

	claims["iss"] = "http://api.trustedrouter.com"
	httpIssuer := signTestReceipt(t, claims, false, nil, nil)
	_, err = VerifyReceipt(httpIssuer.receipt, receiptTestIssuer, options)
	if !receiptErrorIs[*ReceiptIssuerError](err) || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("got %T (%v), want HTTPS-only ReceiptIssuerError", err, err)
	}
}

func TestReceiptIssuerIsNeverUsedToFetchVerificationMaterial(t *testing.T) {
	const hostileIssuer = "https://evil.example"
	fixture := newAttestationFixture(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	commitment := sha256.Sum256(append([]byte(receiptKeyCommitmentDomain), publicKey...))
	document := fixture.mint(t, fixture.claims(map[string]any{
		"eat_nonce":       realisticReceiptKeyEatNonce(hex.EncodeToString(commitment[:])),
		"tls_cert_sha256": nil,
	}))
	claims := baseReceiptClaims("body", []byte("response"))
	claims["iss"] = hostileIssuer
	delete(claims, "att_sha256")
	signed := signTestReceiptWithKey(t, claims, true, map[string]any{"att": string(document)}, privateKey, nil)

	oldPolicy := receiptPolicyFromTrustRelease
	oldVerify := receiptVerifyReceiptKeyAttestation
	oldTransport := http.DefaultTransport
	receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
		return fixture.policy, nil
	}
	receiptVerifyReceiptKeyAttestation = VerifyReceiptKeyAttestation
	requestedURLs := make([]string, 0, 1)
	http.DefaultTransport = attestationRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		requestedURLs = append(requestedURLs, request.URL.String())
		if request.URL.Hostname() == "evil.example" {
			t.Fatalf("receipt issuer was dereferenced for verification material: %s", request.URL)
		}
		if request.URL.String() != GCPJWKSURI {
			return nil, fmt.Errorf("unexpected verification-material URL %s", request.URL)
		}
		encoded, marshalErr := json.Marshal(fixture.jwks)
		if marshalErr != nil {
			return nil, marshalErr
		}
		return attestationTestResponse(http.StatusOK, string(encoded)), nil
	})
	t.Cleanup(func() {
		receiptPolicyFromTrustRelease = oldPolicy
		receiptVerifyReceiptKeyAttestation = oldVerify
		http.DefaultTransport = oldTransport
	})

	now := float64(receiptTestNow)
	verified, err := VerifyReceipt(signed.receipt, hostileIssuer, VerifyReceiptOptions{
		Now:             &now,
		RequireBindings: boolPointer(false),
	})
	requireNoReceiptError(t, err)
	if verified.Issuer != hostileIssuer {
		t.Fatalf("Issuer = %q, want %q", verified.Issuer, hostileIssuer)
	}
	if len(requestedURLs) != 1 || requestedURLs[0] != GCPJWKSURI {
		t.Fatalf("verification material URLs = %#v, want only %q", requestedURLs, GCPJWKSURI)
	}
}

func TestReceiptTamperMatrix(t *testing.T) {
	falseValue := false
	now := float64(receiptTestNow)
	baseOptions := VerifyReceiptOptions{Now: &now, RequireAttestation: &falseValue, RequireBindings: &falseValue}

	t.Run("flipped payload byte", func(t *testing.T) {
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
		payload, _ := base64.RawURLEncoding.DecodeString(signed.payload)
		payload[len(payload)-2] ^= 1
		tampered := signed.protected + "." + testB64URL(payload) + "." + signed.signature
		_, err := VerifyReceipt(tampered, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptSignatureError](err) {
			t.Fatalf("got %T (%v), want ReceiptSignatureError", err, err)
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		_, wrongSigner, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, wrongSigner)
		_, err = VerifyReceipt(signed.receipt, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptSignatureError](err) {
			t.Fatalf("got %T (%v), want ReceiptSignatureError", err, err)
		}
	})

	t.Run("edited claim with stale signature", func(t *testing.T) {
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
		payload, _ := base64.RawURLEncoding.DecodeString(signed.payload)
		edited := bytes.Replace(payload, []byte(`"selected":"model"`), []byte(`"selected":"other"`), 1)
		tampered := signed.protected + "." + testB64URL(edited) + "." + signed.signature
		_, err := VerifyReceipt(tampered, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptSignatureError](err) {
			t.Fatalf("got %T (%v), want ReceiptSignatureError", err, err)
		}
	})

	t.Run("wrong kid", func(t *testing.T) {
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, map[string]any{"kid": testDigest([]byte("wrong"))}, nil)
		_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptHeaderError](err) {
			t.Fatalf("got %T (%v), want ReceiptHeaderError", err, err)
		}
	})

	t.Run("stream byte flip", func(t *testing.T) {
		stubReceiptAttestation(t)
		receipt, stream := makeStreamReceipt(t, 1)
		stream = bytes.Replace(stream, []byte("hello"), []byte("jello"), 1)
		_, err := VerifyReceipt(receipt, receiptTestIssuer, VerifyReceiptOptions{RequestBody: []byte("request"), Now: &now, ResponseStream: stream})
		if !receiptErrorIs[*ReceiptHashError](err) {
			t.Fatalf("got %T (%v), want ReceiptHashError", err, err)
		}
	})

	t.Run("receipt not last", func(t *testing.T) {
		stubReceiptAttestation(t)
		receipt, stream := makeStreamReceipt(t, 1)
		extra := []byte("data: {\"choices\":[]}\n\n")
		stream = bytes.Replace(stream, []byte("data: [DONE]"), append(extra, []byte("data: [DONE]")...), 1)
		_, err := VerifyReceipt(receipt, receiptTestIssuer, VerifyReceiptOptions{RequestBody: []byte("request"), Now: &now, ResponseStream: stream})
		if !receiptErrorIs[*ReceiptHashError](err) || !strings.Contains(err.Error(), "not the last") {
			t.Fatalf("got %T (%v), want last-position ReceiptHashError", err, err)
		}
	})

	t.Run("events off by one", func(t *testing.T) {
		stubReceiptAttestation(t)
		receipt, stream := makeStreamReceipt(t, 2)
		_, err := VerifyReceipt(receipt, receiptTestIssuer, VerifyReceiptOptions{RequestBody: []byte("request"), Now: &now, ResponseStream: stream})
		if !receiptErrorIs[*ReceiptHashError](err) || !strings.Contains(err.Error(), "events check") {
			t.Fatalf("got %T (%v), want events ReceiptHashError", err, err)
		}
	})

	t.Run("future iat over 60 seconds", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		claims["iat"] = receiptTestNow + 61
		signed := signTestReceipt(t, claims, false, nil, nil)
		_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptTimeError](err) {
			t.Fatalf("got %T (%v), want ReceiptTimeError", err, err)
		}
	})

	t.Run("expired tee-verified window", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		claims["upstream"].(map[string]any)["verification_expires_at"] = receiptTestNow
		signed := signTestReceipt(t, claims, false, nil, nil)
		_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptUpstreamError](err) {
			t.Fatalf("got %T (%v), want ReceiptUpstreamError", err, err)
		}
	})

	t.Run("nonce mismatch", func(t *testing.T) {
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
		options := baseOptions
		options.ExpectedNonce = stringPointer("different")
		_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, options)
		if !receiptErrorIs[*ReceiptNonceError](err) {
			t.Fatalf("got %T (%v), want ReceiptNonceError", err, err)
		}
	})

	t.Run("unsupported attestation kind", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		delete(claims, "att_sha256")
		signed := signTestReceipt(t, claims, true, map[string]any{"att_kind": "aws-nitro-cose"}, nil)
		_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*UnsupportedAttestationError](err) {
			t.Fatalf("got %T (%v), want UnsupportedAttestationError", err, err)
		}
	})

	t.Run("missing attestation defaults to required", func(t *testing.T) {
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
		_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{Now: &now, RequireBindings: &falseValue})
		if !receiptErrorIs[*MissingAttestationError](err) {
			t.Fatalf("got %T (%v), want MissingAttestationError", err, err)
		}
	})

	t.Run("duplicate nested JSON member", func(t *testing.T) {
		signed := signTestReceipt(t, baseReceiptClaims("body", []byte("response")), false, nil, nil)
		payload, _ := base64.RawURLEncoding.DecodeString(signed.payload)
		duplicate := bytes.Replace(payload, []byte(`"provider":"provider"`), []byte(`"provider":"provider","provider":"provider"`), 1)
		if bytes.Equal(payload, duplicate) {
			t.Fatal("test payload did not contain provider member")
		}
		encoded := testB64URL(duplicate)
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		// Rebuild a matching public header so the duplicate check, not a stale
		// signature, is what rejects the receipt.
		publicKey := privateKey.Public().(ed25519.PublicKey)
		header := fmt.Sprintf(`{"alg":"EdDSA","typ":%q,"kid":%q,"jwk":{"kty":"OKP","crv":"Ed25519","x":%q}}`, receiptType, testDigest(publicKey), testB64URL(publicKey))
		protected := testB64URL([]byte(header))
		signature := testB64URL(ed25519.Sign(privateKey, []byte(protected+"."+encoded)))
		_, err = VerifyReceipt(protected+"."+encoded+"."+signature, receiptTestIssuer, baseOptions)
		if !receiptErrorIs[*ReceiptStructureError](err) {
			t.Fatalf("got %T (%v), want ReceiptStructureError", err, err)
		}
	})
}

func TestReceiptStreamingFramingFailures(t *testing.T) {
	stubReceiptAttestation(t)
	now := float64(receiptTestNow)
	receipt, stream := makeStreamReceipt(t, 1)
	cases := map[string][]byte{
		"multi-line data": bytes.Replace(stream, []byte("data: {\"choices\""), []byte("data: first\ndata: {\"choices\""), 1),
		"unknown field":   bytes.Replace(stream, []byte("data: {\"choices\""), []byte("id: 1\ndata: {\"choices\""), 1),
		"missing done":    bytes.TrimSuffix(stream, []byte("data: [DONE]\n\n")),
		"data after done": append(append([]byte(nil), stream...), []byte("data: {}\n\n")...),
	}
	for name, candidate := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyReceipt(receipt, receiptTestIssuer, VerifyReceiptOptions{RequestBody: []byte("request"), Now: &now, ResponseStream: candidate})
			if !receiptErrorIs[*ReceiptHashError](err) {
				t.Fatalf("got %T (%v), want ReceiptHashError", err, err)
			}
		})
	}
}

func TestReceiptGCPAttestationPassesKeyCommitment(t *testing.T) {
	claims := baseReceiptClaims("body", []byte("response"))
	delete(claims, "att_sha256")
	signed := signTestReceipt(t, claims, true, nil, nil)
	oldPolicy := receiptPolicyFromTrustRelease
	oldVerify := receiptVerifyReceiptKeyAttestation
	receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
		return AttestationPolicy{ExpectedImageDigest: "sha256:test"}, nil
	}
	var seenCommitment string
	receiptVerifyReceiptKeyAttestation = func(_ context.Context, document []byte, opts VerifyReceiptKeyAttestationOptions) error {
		if string(document) != "fake.jwt.token" {
			t.Fatalf("attestation document = %q", document)
		}
		seenCommitment = opts.KeyCommitmentHex
		return nil
	}
	t.Cleanup(func() {
		receiptPolicyFromTrustRelease = oldPolicy
		receiptVerifyReceiptKeyAttestation = oldVerify
	})
	now := float64(receiptTestNow)
	verified, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{Now: &now, RequireBindings: boolPointer(false)})
	requireNoReceiptError(t, err)
	commitment := sha256.Sum256(append([]byte(receiptKeyCommitmentDomain), signed.publicKey...))
	if seenCommitment != hex.EncodeToString(commitment[:]) {
		t.Fatalf("key commitment = %q, want %q", seenCommitment, hex.EncodeToString(commitment[:]))
	}
	if verified.AttestationStatus != ReceiptAttestationVerified {
		t.Fatalf("attestation status = %q", verified.AttestationStatus)
	}
}

func TestReceiptKeyBindingRequiresLabelledEatNonceWithoutLiveChannel(t *testing.T) {
	cases := []struct {
		name      string
		buildList func(commitmentHex string) []string
	}{
		{
			name:      "realistic_last",
			buildList: realisticReceiptKeyEatNonce,
		},
		{
			name: "labelled_first",
			buildList: func(commitmentHex string) []string {
				return []string{"rkv1" + commitmentHex, strings.Repeat("a", 64), strings.Repeat("b", 64), commitmentHex}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newAttestationFixture(t)
			claims := baseReceiptClaims("body", []byte("response"))
			delete(claims, "att_sha256")
			signed := signTestReceipt(t, claims, true, nil, nil)
			commitment := sha256.Sum256(append([]byte(receiptKeyCommitmentDomain), signed.publicKey...))
			commitmentHex := hex.EncodeToString(commitment[:])
			attestationClaims := fixture.claims(map[string]any{
				"eat_nonce":       tc.buildList(commitmentHex),
				"tls_cert_sha256": nil,
			})

			oldPolicy := receiptPolicyFromTrustRelease
			oldVerify := receiptVerifyReceiptKeyAttestation
			receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
				return fixture.policy, nil
			}
			receiptVerifyReceiptKeyAttestation = func(_ context.Context, document []byte, opts VerifyReceiptKeyAttestationOptions) error {
				if string(document) != "fake.jwt.token" {
					t.Fatalf("attestation document = %q", document)
				}
				_, err := checkAttestationClaimsForBinding(attestationClaims, opts.Policy, opts.KeyCommitmentHex, nil, nil, attestationBindingReceiptKey)
				return err
			}
			t.Cleanup(func() {
				receiptPolicyFromTrustRelease = oldPolicy
				receiptVerifyReceiptKeyAttestation = oldVerify
			})

			now := float64(receiptTestNow)
			verified, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{Now: &now, RequireBindings: boolPointer(false)})
			requireNoReceiptError(t, err)
			if verified.AttestationStatus != ReceiptAttestationVerified {
				t.Fatalf("attestation status = %q", verified.AttestationStatus)
			}

			_, err = checkAttestationClaims(attestationClaims, fixture.policy, commitmentHex, nil, nil)
			if err == nil || !strings.Contains(err.Error(), "TLS cert") {
				t.Fatalf("live-channel check error = %v, want TLS cert binding failure", err)
			}
		})
	}
}

func TestReceiptKeyBindingRejectsWrongCommitment(t *testing.T) {
	fixture := newAttestationFixture(t)
	claims := baseReceiptClaims("body", []byte("response"))
	delete(claims, "att_sha256")
	signed := signTestReceipt(t, claims, true, nil, nil)
	attestationClaims := fixture.claims(map[string]any{
		"eat_nonce":       realisticReceiptKeyEatNonce(strings.Repeat("c", 64)),
		"tls_cert_sha256": nil,
	})

	oldPolicy := receiptPolicyFromTrustRelease
	oldVerify := receiptVerifyReceiptKeyAttestation
	receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
		return fixture.policy, nil
	}
	receiptVerifyReceiptKeyAttestation = func(_ context.Context, _ []byte, opts VerifyReceiptKeyAttestationOptions) error {
		_, err := checkAttestationClaimsForBinding(attestationClaims, opts.Policy, opts.KeyCommitmentHex, nil, nil, attestationBindingReceiptKey)
		return err
	}
	t.Cleanup(func() {
		receiptPolicyFromTrustRelease = oldPolicy
		receiptVerifyReceiptKeyAttestation = oldVerify
	})

	now := float64(receiptTestNow)
	_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{Now: &now, RequireBindings: boolPointer(false)})
	if !receiptErrorIs[*ReceiptAttestationError](err) || !strings.Contains(err.Error(), "labelled receipt-key entry not present in JWT eat_nonce") {
		t.Fatalf("got %T (%v), want labelled-entry ReceiptAttestationError", err, err)
	}
}

func TestVerifyReceiptRequiresLabelledReceiptKeyAttestation(t *testing.T) {
	fixture := newAttestationFixture(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// The commitment is spelled out as it is on the wire, not taken from the
	// constant under test: SHA-256 over the domain text, one zero byte and
	// the raw public key.
	commitment := sha256.Sum256(append([]byte("inference-receipt-key-v1\x00"), publicKey...))
	commitmentHex := hex.EncodeToString(commitment[:])

	labelledDoc := fixture.mint(t, fixture.claims(map[string]any{
		"eat_nonce":       realisticReceiptKeyEatNonce(commitmentHex),
		"tls_cert_sha256": nil,
	}))
	bareOnlyDoc := fixture.mint(t, fixture.claims(map[string]any{
		"eat_nonce":       []string{strings.Repeat("a", 64), strings.Repeat("b", 64), commitmentHex},
		"tls_cert_sha256": nil,
	}))

	oldPolicy := receiptPolicyFromTrustRelease
	oldVerify := receiptVerifyReceiptKeyAttestation
	receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
		return fixture.policy, nil
	}
	receiptVerifyReceiptKeyAttestation = func(ctx context.Context, document []byte, opts VerifyReceiptKeyAttestationOptions) error {
		opts.JWKS = fixture.jwks
		return VerifyReceiptKeyAttestation(ctx, document, opts)
	}
	t.Cleanup(func() {
		receiptPolicyFromTrustRelease = oldPolicy
		receiptVerifyReceiptKeyAttestation = oldVerify
	})

	now := float64(receiptTestNow)

	t.Run("flattened_labelled_entry_verifies", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		delete(claims, "att_sha256")
		signed := signTestReceiptWithKey(t, claims, true, map[string]any{"att": string(labelledDoc)}, privateKey, nil)
		verified, verifyErr := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
			RequestBody:  []byte("request"),
			ResponseBody: []byte("response"),
			Now:          &now,
		})
		requireNoReceiptError(t, verifyErr)
		if verified.AttestationStatus != ReceiptAttestationVerified {
			t.Fatalf("attestation status = %q, want %q", verified.AttestationStatus, ReceiptAttestationVerified)
		}
	})

	t.Run("flattened_bare_hex_only_rejected", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		delete(claims, "att_sha256")
		signed := signTestReceiptWithKey(t, claims, true, map[string]any{"att": string(bareOnlyDoc)}, privateKey, nil)
		_, verifyErr := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
			RequestBody:  []byte("request"),
			ResponseBody: []byte("response"),
			Now:          &now,
		})
		var attErr *AttestationVerificationError
		if !receiptErrorIs[*ReceiptAttestationError](verifyErr) || !errors.As(verifyErr, &attErr) ||
			!strings.Contains(verifyErr.Error(), "labelled receipt-key entry not present in JWT eat_nonce") {
			t.Fatalf("got %T (%v), want ReceiptAttestationError wrapping labelled-entry message", verifyErr, verifyErr)
		}
	})

	t.Run("compact_labelled_entry_verifies", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		claims["att_sha256"] = testDigest(labelledDoc)
		signed := signTestReceiptWithKey(t, claims, false, nil, privateKey, nil)
		verified, verifyErr := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
			RequestBody:  []byte("request"),
			ResponseBody: []byte("response"),
			Attestation:  labelledDoc,
			Now:          &now,
		})
		requireNoReceiptError(t, verifyErr)
		if verified.AttestationStatus != ReceiptAttestationVerified {
			t.Fatalf("attestation status = %q, want %q", verified.AttestationStatus, ReceiptAttestationVerified)
		}
	})

	t.Run("compact_bare_hex_only_rejected", func(t *testing.T) {
		claims := baseReceiptClaims("body", []byte("response"))
		claims["att_sha256"] = testDigest(bareOnlyDoc)
		signed := signTestReceiptWithKey(t, claims, false, nil, privateKey, nil)
		_, verifyErr := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
			RequestBody:  []byte("request"),
			ResponseBody: []byte("response"),
			Attestation:  bareOnlyDoc,
			Now:          &now,
		})
		var attErr *AttestationVerificationError
		if !receiptErrorIs[*ReceiptAttestationError](verifyErr) || !errors.As(verifyErr, &attErr) ||
			!strings.Contains(verifyErr.Error(), "labelled receipt-key entry not present in JWT eat_nonce") {
			t.Fatalf("got %T (%v), want ReceiptAttestationError wrapping labelled-entry message", verifyErr, verifyErr)
		}
	})
}

func TestCompactReceiptVerifiesSuppliedPinnedAttestation(t *testing.T) {
	document := []byte("attestation")
	oldPolicy := receiptPolicyFromTrustRelease
	oldVerify := receiptVerifyReceiptKeyAttestation
	receiptPolicyFromTrustRelease = func(context.Context, PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
		return AttestationPolicy{ExpectedImageDigest: "sha256:test"}, nil
	}
	receiptVerifyReceiptKeyAttestation = func(_ context.Context, got []byte, _ VerifyReceiptKeyAttestationOptions) error {
		if !bytes.Equal(got, document) {
			t.Fatalf("attestation document = %q, want %q", got, document)
		}
		return nil
	}
	t.Cleanup(func() {
		receiptPolicyFromTrustRelease = oldPolicy
		receiptVerifyReceiptKeyAttestation = oldVerify
	})

	claims := baseReceiptClaims("body", []byte("response"))
	claims["att_sha256"] = testDigest(document)
	signed := signTestReceipt(t, claims, false, nil, nil)
	now := float64(receiptTestNow)

	verified, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{Now: &now, Attestation: document, RequireBindings: boolPointer(false)})
	requireNoReceiptError(t, err)
	if verified.AttestationStatus != ReceiptAttestationVerified {
		t.Fatalf("attestation status = %q", verified.AttestationStatus)
	}

	changed := append([]byte(nil), document...)
	changed[len(changed)-1] ^= 1
	_, err = VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{Now: &now, Attestation: changed, RequireBindings: boolPointer(false)})
	if !receiptErrorIs[*ReceiptAttestationError](err) || !strings.Contains(err.Error(), "att_sha256 check failed") {
		t.Fatalf("got %T (%v), want att_sha256 ReceiptAttestationError", err, err)
	}
}

func TestFlattenedReceiptRejectsMismatchedSuppliedAttestation(t *testing.T) {
	stubReceiptAttestation(t)
	claims := baseReceiptClaims("body", []byte("response"))
	delete(claims, "att_sha256")
	signed := signTestReceipt(t, claims, true, nil, nil)
	now := float64(receiptTestNow)

	_, err := VerifyReceipt(signed.receipt, receiptTestIssuer, VerifyReceiptOptions{
		Now:             &now,
		Attestation:     []byte("fake.jwt.tokenx"),
		RequireBindings: boolPointer(false),
	})
	if !receiptErrorIs[*ReceiptAttestationError](err) || !strings.Contains(err.Error(), "does not match the flattened receipt's embedded attestation") {
		t.Fatalf("got %T (%v), want embedded-attestation mismatch", err, err)
	}
}

func TestReceiptCapturePreservesExactWireBytesAndVerifies(t *testing.T) {
	stubReceiptAttestation(t)
	receipt, stream := makeStreamReceipt(t, 1)
	_ = receipt
	source := &fixedChunkReader{chunks: [][]byte{stream[:17], stream[17:83], stream[83:]}}
	capture := NewReceiptCapture(source)
	read, err := io.ReadAll(capture)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read, stream) || !bytes.Equal(capture.CapturedBytes(), stream) {
		t.Fatal("capture did not preserve exact wire bytes")
	}
	if capture.Receipt() == nil {
		t.Fatal("capture did not discover receipt")
	}
	now := float64(receiptTestNow)
	verified, err := capture.Verify(receiptTestIssuer, VerifyReceiptOptions{RequestBody: []byte("request"), Now: &now})
	requireNoReceiptError(t, err)
	if verified.JTI != "chatcmpl-test" {
		t.Fatalf("JTI = %q", verified.JTI)
	}
}

type fixedChunkReader struct {
	chunks [][]byte
}

func (r *fixedChunkReader) Read(buffer []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	chunk := r.chunks[0]
	n := copy(buffer, chunk)
	if n == len(chunk) {
		r.chunks = r.chunks[1:]
	} else {
		r.chunks[0] = chunk[n:]
	}
	return n, nil
}

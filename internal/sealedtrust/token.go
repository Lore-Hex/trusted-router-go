//go:build go1.26

package sealedtrust

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
)

// Who may have minted a sealing key's token: the production Confidential
// Space workload. Compiled in, not an option.
const (
	// TokenIssuer is the issuer of Confidential Space's tokens.
	TokenIssuer = "https://confidentialcomputing.googleapis.com" //nolint:gosec // G101: a public name, not a credential.
	// KeySetURL is where Google publishes the keys that sign them.
	KeySetURL = "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"

	tokenAudience       = "trustedrouter-sealing-key-v1"
	tokenProjectNumber  = "44325983244"
	tokenServiceAccount = "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"
)

const (
	maxTokenBytes  = 64 << 10
	maxKeySetBytes = 256 << 10
	minRSAKeyBits  = 2048
	maxRSAKeyBits  = 16384

	maxTokenSkewSeconds = 60
	maxTokenAgeSeconds  = 2 * 3600
)

var (
	keySetForm      = rule{2, "attestation_keys_unavailable"}
	tokenHeaderForm = rule{2, "invalid_token_header"}
	tokenClaimsForm = rule{2, "invalid_token_payload"}
	tokenTimeForm   = rule{2, "invalid_token_time"}
)

// readKeySet reads Google's key set: a JSON object with a list of keys.
func readKeySet(raw []byte) ([]json.RawMessage, error) {
	object, err := keySetForm.object(raw, maxKeySetBytes, "the attestation key set")
	if err != nil {
		return nil, err
	}
	keys, ok := asList(object["keys"])
	if !ok {
		return nil, keySetForm.refuse("the attestation key set has no keys list")
	}
	return keys, nil
}

// tokenClaims is what a verified token says.
type tokenClaims struct {
	imageDigest string
	nonce       [sha256.Size]byte
	times       tokenTimes
}

// tokenTimes are a token's times in seconds since the epoch. notBefore is 0
// for a token without one, which the rule on it always passes.
type tokenTimes struct {
	issuedAt, expiresAt, notBefore int64
}

// check applies check 2's rules on a token's times at now.
func (t tokenTimes) check(now int64) error {
	switch {
	case t.expiresAt <= now:
		return refuse(2, "token_expired", "the token's exp is not in the future")
	case t.issuedAt > now+maxTokenSkewSeconds:
		return refuse(2, "token_from_future", "the token's iat is more than 60s ahead")
	case now-t.issuedAt > maxTokenAgeSeconds:
		return refuse(2, "token_too_old", "the token's iat is older than 2 hours")
	case t.notBefore > now+maxTokenSkewSeconds:
		return refuse(2, "token_not_yet_valid", "the token's nbf is more than 60s ahead")
	}
	return nil
}

// checkToken is check 2: the signature first, by the key of Google's key set
// that the header names and never by one from the token, then every claim at
// its documented place.
func checkToken(token string, keys []json.RawMessage, now int64) (tokenClaims, error) {
	for i := 0; i < len(token); i++ {
		if token[i] >= 0x80 {
			return tokenClaims{}, refuse(2, "invalid_token", "the token is not ASCII")
		}
	}
	if len(token) > maxTokenBytes {
		return tokenClaims{}, refuse(2, "token_too_large", fmt.Sprintf("the token exceeds %d bytes", maxTokenBytes))
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || slices.Contains(parts, "") {
		return tokenClaims{}, refuse(2, "invalid_token", "a compact JWT has 3 non-empty segments")
	}
	key, err := tokenKey(parts[0], keys)
	if err != nil {
		return tokenClaims{}, err
	}
	signature, err := decodeSegment(parts[2], "invalid_signature")
	if err != nil {
		return tokenClaims{}, err
	}
	signed := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, signed[:], signature) != nil {
		return tokenClaims{}, refuse(2, "invalid_signature", "the token's RS256 signature does not verify")
	}
	payload, err := decodeSegment(parts[1], tokenClaimsForm.reason)
	if err != nil {
		return tokenClaims{}, err
	}
	claims, err := tokenClaimsForm.object(payload, maxTokenBytes, "the token's claims")
	if err != nil {
		return tokenClaims{}, err
	}
	return readClaims(claims, now)
}

// decodeSegment reads base64url without padding, in its one canonical
// spelling.
func decodeSegment(segment, reason string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	// The decoder skips line breaks and drops spare bits. The canonical
	// spelling has neither.
	if err != nil || segment == "" || base64.RawURLEncoding.EncodeToString(raw) != segment {
		return nil, refuse(2, reason, "not canonical base64url")
	}
	return raw, nil
}

// tokenKey reads the token's header and finds the key it names in the key
// set.
func tokenKey(segment string, keys []json.RawMessage) (*rsa.PublicKey, error) {
	raw, err := decodeSegment(segment, tokenHeaderForm.reason)
	if err != nil {
		return nil, err
	}
	header, err := tokenHeaderForm.object(raw, maxTokenBytes, "the token header")
	if err != nil {
		return nil, err
	}
	if _, ok := header["crit"]; ok {
		return nil, refuse(2, "unsupported_critical_header", "a critical JWT header is refused")
	}
	if !isText(header["alg"], "RS256") {
		return nil, refuse(2, "invalid_token_alg", "the token's alg must be RS256")
	}
	kid, _ := asText(header["kid"])
	if kid == "" {
		return nil, refuse(2, "missing_kid", "the token header must name a kid")
	}
	return keyNamed(kid, keys)
}

// keyNamed reads the RSA key of the key set that kid names.
func keyNamed(kid string, keys []json.RawMessage) (*rsa.PublicKey, error) {
	var named members
	onlyKeys := true
	for _, raw := range keys {
		key, ok := asObject(raw)
		onlyKeys = onlyKeys && ok
		if named == nil && ok && isText(key["kid"], kid) {
			named = key
		}
	}
	if named == nil {
		return nil, refuse(2, "unknown_kid", "the token names a key that is not in the key set")
	}
	n, err := keyNumber(named["n"], "invalid_jwk")
	if err != nil {
		return nil, err
	}
	switch bits := n.BitLen(); {
	case bits < minRSAKeyBits:
		return nil, refuse(2, "rsa_key_too_small", fmt.Sprintf("an RSA key of %d bits", bits))
	case bits > maxRSAKeyBits:
		return nil, refuse(2, "invalid_jwk", fmt.Sprintf("an RSA key of %d bits", bits))
	}
	// What no signature can verify by is refused as a signature that does
	// not: a key set with something else than keys, a key of another kind,
	// or an exponent that RSA does not have.
	e, err := keyNumber(named["e"], "invalid_signature")
	if err != nil {
		return nil, err
	}
	if !onlyKeys || !isText(named["kty"], "RSA") || !e.IsInt64() || e.Int64() < 3 || e.Int64() > math.MaxInt32 || e.Bit(0) == 0 {
		return nil, refuse(2, "invalid_signature", "the key set has no RSA key to verify the token with")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func keyNumber(raw json.RawMessage, reason string) (*big.Int, error) {
	value, ok := asText(raw)
	if !ok {
		return nil, refuse(2, reason, "a number of the RSA key")
	}
	digits, err := decodeSegment(value, reason)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(digits), nil
}

// readClaims checks what a token with a good signature says.
func readClaims(claims members, now int64) (tokenClaims, error) {
	if !isText(claims["iss"], TokenIssuer) {
		return tokenClaims{}, refuse(2, "invalid_issuer", "an unexpected token issuer")
	}
	if audience, ok := oneText(claims["aud"]); !ok || audience != tokenAudience {
		return tokenClaims{}, refuse(2, "invalid_audience", "the audience must be "+tokenAudience)
	}
	times, err := readTokenTimes(claims)
	if err != nil {
		return tokenClaims{}, err
	}
	if err := times.check(now); err != nil {
		return tokenClaims{}, err
	}
	out := tokenClaims{times: times}
	nonce, _ := oneText(claims["eat_nonce"])
	if !lowerHex(nonce, 2*len(out.nonce)) {
		return tokenClaims{}, refuse(2, "invalid_nonce", "eat_nonce must be one string of 64 lowercase hex")
	}
	if _, err := hex.Decode(out.nonce[:], []byte(nonce)); err != nil {
		return tokenClaims{}, refuse(2, "invalid_nonce", "eat_nonce must be one string of 64 lowercase hex")
	}
	if !isText(claims["swname"], "CONFIDENTIAL_SPACE") {
		return tokenClaims{}, refuse(2, "invalid_swname", "swname must be CONFIDENTIAL_SPACE")
	}
	if !isText(claims["dbgstat"], "disabled-since-boot") {
		return tokenClaims{}, refuse(2, "debug_enabled", "dbgstat must be disabled-since-boot")
	}
	out.imageDigest, err = readWorkload(claims)
	return out, err
}

func readTokenTimes(claims members) (tokenTimes, error) {
	var times tokenTimes
	var err error
	if times.expiresAt, err = tokenTimeForm.integer(claims["exp"], "exp"); err != nil {
		return times, err
	}
	if times.issuedAt, err = tokenTimeForm.integer(claims["iat"], "iat"); err != nil {
		return times, err
	}
	if raw, ok := claims["nbf"]; ok {
		times.notBefore, err = tokenTimeForm.integer(raw, "nbf")
	}
	return times, err
}

// readWorkload checks the claims on the machine and the workload, and returns
// the image digest.
func readWorkload(claims members) (string, error) {
	submods, ok := asObject(claims["submods"])
	if !ok {
		return "", refuse(2, "invalid_submods", "submods must be an object")
	}
	space, _ := asObject(submods["confidential_space"])
	if !holdsText(space["support_attributes"], "STABLE") {
		return "", refuse(2, "missing_stable_attribute", "support_attributes must contain STABLE")
	}
	switch hardware, _ := asText(claims["hwmodel"]); hardware {
	case "GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX":
	default:
		return "", refuse(2, "invalid_hardware", "hwmodel is not a confidential hardware model")
	}
	machine, _ := asObject(submods["gce"])
	if !isText(machine["project_number"], tokenProjectNumber) {
		return "", refuse(2, "invalid_project_number", "submods.gce.project_number")
	}
	if !holdsText(claims["google_service_accounts"], tokenServiceAccount) {
		return "", refuse(2, "invalid_service_account", "google_service_accounts")
	}
	container, _ := asObject(submods["container"])
	digest, err := rule{2, "invalid_image_digest"}.imageDigest(container["image_digest"], "submods.container.image_digest")
	if err != nil {
		return "", err
	}
	identity := rule{2, "missing_vm_identity"}
	if _, err := identity.text(machine["instance_id"], "submods.gce.instance_id"); err != nil {
		return "", err
	}
	if zone, ok := machine["zone"]; ok {
		if _, err := identity.text(zone, "submods.gce.zone"); err != nil {
			return "", err
		}
	}
	return digest, nil
}

// oneText reads a claim that is one string, or a list of exactly one.
func oneText(raw json.RawMessage) (string, bool) {
	if list, ok := asList(raw); ok {
		if len(list) != 1 {
			return "", false
		}
		raw = list[0]
	}
	return asText(raw)
}

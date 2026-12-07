package trustedrouter

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// GCPIssuer is the issuer used by Google's Confidential Space attestation JWTs.
const GCPIssuer = "https://confidentialcomputing.googleapis.com"

// GCPJWKSURI is Google's public JWKS for the Confidential Space signer.
const GCPJWKSURI = "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"

// ExporterLabel is the RFC 9266 tls-exporter channel-binding label committed by G6.
const ExporterLabel = "EXPORTER-Channel-Binding"

// ExporterLength is the byte length of the G6 TLS exporter channel binding.
const ExporterLength = 32

const defaultAttestationAudience = "quill-cloud"

// receiptKeyNonceLabel prefixes the receipt-key commitment entry in a GCP
// Confidential Space token's eat_nonce claim. It separates receipt-key
// attestations from live-attestation challenge tokens issued for the same
// audience. A caller's challenge cannot produce an entry with this prefix
// because the gateway always encodes caller-supplied challenge bytes as
// lowercase hexadecimal, which never contains the letters r, k, or v.
const receiptKeyNonceLabel = "rkv1"

type attestationBindingMode uint8

const (
	attestationBindingLiveChannel attestationBindingMode = iota
	attestationBindingReceiptKey
)

// AttestationVerificationError reports a failed attestation trust check.
type AttestationVerificationError struct {
	// Message is the Python-compatible verification failure text.
	Message string
	// Err is the wrapped low-level error, when one exists.
	Err error
}

// Error returns the attestation verification failure message.
func (e *AttestationVerificationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// Unwrap returns the wrapped low-level error, when one exists.
func (e *AttestationVerificationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// AttestationPolicy pins the attested workload values that must match.
type AttestationPolicy struct {
	// AzureSNP requires a direct AMD-signed report; a vendor JWT is not accepted.
	AzureSNP *AzureSNPPolicy `json:"azure_snp,omitempty"`
	// GCPAudience is the required JWT audience. Empty defaults to "quill-cloud".
	GCPAudience string `json:"gcp_audience"`
	// ExpectedCertSHA256 pins the TLS leaf certificate SHA-256 committed by the JWT.
	ExpectedCertSHA256 string `json:"expected_cert_sha256,omitempty"`
	// ExpectedImageDigest pins the workload container image digest.
	ExpectedImageDigest string `json:"expected_image_digest,omitempty"`
	// ExpectedImageDigests permits a published transition set during staged rollouts.
	ExpectedImageDigests []string `json:"expected_image_digests,omitempty"`
	// ExpectedImageReference pins the workload container image reference.
	ExpectedImageReference string `json:"expected_image_reference,omitempty"`
	// ExpectedImageReferences permits published image tags during staged rollouts.
	ExpectedImageReferences []string `json:"expected_image_references,omitempty"`
	// AllowDebug permits a debug Confidential Space image for local development only.
	AllowDebug bool `json:"allow_debug,omitempty"`
}

// PinsImageIdentity reports whether the policy constrains *which* workload image
// is acceptable.
//
// Both image checks in VerifyGatewayAttestation are guarded on a non-empty
// accepted set, so a policy that pins neither a digest nor a reference accepts
// any genuinely-attested Confidential Space workload — it proves "some CSP VM"
// rather than "the gateway build we published". Policy construction and
// verification both refuse that state rather than silently downgrading the
// guarantee.
func (p AttestationPolicy) PinsImageIdentity() bool {
	return len(p.ExpectedImageDigests) > 0 ||
		p.ExpectedImageDigest != "" ||
		len(p.ExpectedImageReferences) > 0 ||
		p.ExpectedImageReference != ""
}

// GatewayAttestation is a verified gateway attestation result.
type GatewayAttestation struct {
	// CertSHA256 is the SHA-256 of the gateway TLS leaf cert committed by the JWT.
	CertSHA256 string `json:"cert_sha256"`
	// ImageDigest is the attested workload container image digest.
	ImageDigest string `json:"image_digest"`
	// ImageReference is the attested workload container image reference.
	ImageReference string `json:"image_reference"`
	// Nonce is the caller nonce matched in the JWT, when one was supplied.
	Nonce *string `json:"nonce"`
	// ExpiresAt is the JWT exp claim, when present.
	ExpiresAt *int `json:"expires_at"`
	// Issuer is the JWT issuer, when present.
	Issuer *string `json:"issuer"`
	// Audience is the policy audience that matched the JWT.
	Audience string `json:"audience"`
	// RawClaims contains the verified JWT claims.
	RawClaims map[string]any `json:"raw_claims"`
}

// AsMap returns the compact Python as_dict-compatible attestation summary.
func (g GatewayAttestation) AsMap() map[string]any {
	return map[string]any{
		"cert_sha256":     g.CertSHA256,
		"image_digest":    g.ImageDigest,
		"image_reference": g.ImageReference,
		"nonce":           optionalString(g.Nonce),
		"expires_at":      optionalInt(g.ExpiresAt),
		"issuer":          optionalString(g.Issuer),
		"audience":        g.Audience,
	}
}

// TrustReleaseTLS contains TLS metadata from the public trust release.
type TrustReleaseTLS struct {
	// Mode is the advertised TLS mode.
	Mode string `json:"mode,omitempty"`
	// Hostname is the gateway TLS hostname.
	Hostname string `json:"hostname,omitempty"`
	// Extra preserves response fields not represented by this type.
	Extra map[string]any `json:"-"`
}

// UnmarshalJSON decodes TLS metadata and preserves unknown fields in Extra.
func (t *TrustReleaseTLS) UnmarshalJSON(data []byte) error {
	type alias TrustReleaseTLS
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*t = TrustReleaseTLS(out)
	t.Extra = extraFields(data, "mode", "hostname")
	return nil
}

// TrustReleaseDataPolicy contains prompt/data handling commitments from the trust release.
type TrustReleaseDataPolicy struct {
	// PromptOutputStorage describes the advertised prompt and output storage policy.
	PromptOutputStorage bool `json:"prompt_output_storage"`
	// ControlPlanePromptAccess describes control-plane access to prompts.
	ControlPlanePromptAccess bool `json:"control_plane_prompt_access"`
	// Extra preserves response fields not represented by this type.
	Extra map[string]any `json:"-"`
}

// UnmarshalJSON decodes data-policy metadata and preserves unknown fields in Extra.
func (p *TrustReleaseDataPolicy) UnmarshalJSON(data []byte) error {
	type alias TrustReleaseDataPolicy
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*p = TrustReleaseDataPolicy(out)
	p.Extra = extraFields(data, "prompt_output_storage", "control_plane_prompt_access")
	return nil
}

// TrustRelease is the parsed public TrustedRouter trust-release document.
type TrustRelease struct {
	// Platform identifies the confidential-computing platform.
	Platform string `json:"platform,omitempty"`
	// SourceRepo is the primary source repository URL.
	SourceRepo string `json:"source_repo,omitempty"`
	// SourceRepositories lists the source repositories used by the release.
	SourceRepositories map[string]string `json:"source_repositories,omitempty"`
	// SourceCommit identifies the source revision used to build the release.
	SourceCommit string `json:"source_commit,omitempty"`
	// ImageReference is the published container image reference.
	ImageReference string `json:"image_reference,omitempty"`
	// AcceptedImageReferences lists container references accepted during a rollout.
	AcceptedImageReferences []string `json:"accepted_image_references,omitempty"`
	// ImageDigest is the published container image digest.
	ImageDigest string `json:"image_digest,omitempty"`
	// AcceptedImageDigests lists container digests accepted during a rollout.
	AcceptedImageDigests []string `json:"accepted_image_digests,omitempty"`
	// AttestationIssuer is the expected attestation JWT issuer.
	AttestationIssuer string `json:"attestation_issuer,omitempty"`
	// AttestationAudience is the expected attestation JWT audience.
	AttestationAudience string `json:"attestation_audience,omitempty"`
	// APIBaseURL is the inference API base URL advertised by the release.
	APIBaseURL string `json:"api_base_url,omitempty"`
	// TLS describes the release TLS configuration.
	TLS *TrustReleaseTLS `json:"tls,omitempty"`
	// DataPolicy describes the release data-handling policy.
	DataPolicy *TrustReleaseDataPolicy `json:"data_policy,omitempty"`
	// Extra preserves response fields not represented by this type.
	Extra map[string]any `json:"-"`
}

// UnmarshalJSON decodes a trust release and preserves unknown fields in Extra.
func (t *TrustRelease) UnmarshalJSON(data []byte) error {
	type alias TrustRelease
	var out alias
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*t = TrustRelease(out)
	t.Extra = extraFields(data, "platform", "source_repo", "source_repositories", "source_commit", "image_reference", "accepted_image_references", "image_digest", "accepted_image_digests", "attestation_issuer", "attestation_audience", "api_base_url", "tls", "data_policy")
	return nil
}

// PolicyFromTrustReleaseOptions configures PolicyFromTrustRelease.
type PolicyFromTrustReleaseOptions struct {
	// Release is an already-fetched trust release. Nil fetches TrustReleaseURL.
	Release *TrustRelease
	// Audience overrides the default "quill-cloud" attestation audience.
	Audience string
	// CertSHA256 optionally pins the gateway TLS leaf cert SHA-256.
	CertSHA256 string
	// TrustReleaseURL is fetched when Release is nil. Empty uses DefaultTrustReleaseURL.
	TrustReleaseURL string
	// HTTPClient is the HTTP client used when Release is nil. The SDK shallow-clones
	// a supplied client, disables redirects, and removes its Cookie Jar for this
	// credential-free metadata request. A custom RoundTripper remains caller-owned
	// and can still mutate the request after the SDK's final header scrub.
	HTTPClient *http.Client
}

// PolicyFromTrustRelease builds an attestation policy from the public trust release.
func PolicyFromTrustRelease(ctx context.Context, opts PolicyFromTrustReleaseOptions) (AttestationPolicy, error) {
	release := opts.Release
	if release == nil {
		var err error
		release, err = fetchTrustRelease(ctx, opts.TrustReleaseURL, opts.HTTPClient, true)
		if err != nil {
			return AttestationPolicy{}, err
		}
	}
	audience := opts.Audience
	if audience == "" {
		audience = defaultAttestationAudience
	}
	acceptedImageDigests := append([]string(nil), release.AcceptedImageDigests...)
	if len(acceptedImageDigests) == 0 && release.ImageDigest != "" {
		acceptedImageDigests = []string{release.ImageDigest}
	}
	acceptedImageReferences := append([]string(nil), release.AcceptedImageReferences...)
	if len(acceptedImageReferences) == 0 && release.ImageReference != "" {
		acceptedImageReferences = []string{release.ImageReference}
	}
	policy := AttestationPolicy{
		GCPAudience:             audience,
		ExpectedCertSHA256:      opts.CertSHA256,
		ExpectedImageDigest:     release.ImageDigest,
		ExpectedImageDigests:    acceptedImageDigests,
		ExpectedImageReference:  release.ImageReference,
		ExpectedImageReferences: acceptedImageReferences,
	}
	if !policy.PinsImageIdentity() {
		// A truncated body, an error page that happens to parse as JSON, or a
		// schema change all land here. Returning the policy anyway would leave
		// the caller believing it verified a specific build while both image
		// checks silently no-op, so refuse where the degraded input is visible.
		return AttestationPolicy{}, &AttestationVerificationError{
			Message: "trust release pins no image identity (none of image_digest, " +
				"accepted_image_digests, image_reference, accepted_image_references); " +
				"refusing to build a policy that would accept any Confidential Space workload",
		}
	}
	return policy, nil
}

// VerifyGatewayAttestationOptions configures VerifyGatewayAttestation.
type VerifyGatewayAttestationOptions struct {
	// Policy is the attestation policy to enforce.
	Policy AttestationPolicy
	// NonceHex is the caller nonce expected in the JWT nonce list. Empty means no nonce check.
	NonceHex string
	// TLSCertDER is the live TLS leaf cert in DER form. When set, its SHA-256 must match the JWT.
	TLSCertDER []byte
	// TLSExporter is the RFC 9266 exporter derived on the SAME TLS connection that fetched the document.
	// When set, its hex must be bound in the JWT nonce list and NonceHex must be a fresh,
	// distinct value that is also bound; this closes the G6 single-slot relay attack.
	TLSExporter []byte
	// JWKS is a pre-fetched JWKS. Nil fetches JWKSURL.
	JWKS map[string]any
	// JWKSURL is fetched when JWKS is nil. Empty uses GCPJWKSURI.
	JWKSURL string
	// HTTPClient is the HTTP client used when JWKS is nil. The SDK shallow-clones
	// a supplied client, disables redirects, and removes its Cookie Jar for this
	// credential-free metadata request. A custom RoundTripper remains caller-owned
	// and can still mutate the request after the SDK's final header scrub.
	HTTPClient *http.Client
}

// VerifyReceiptKeyAttestationOptions configures VerifyReceiptKeyAttestation.
type VerifyReceiptKeyAttestationOptions struct {
	// Policy is the attestation policy to enforce.
	Policy AttestationPolicy
	// KeyCommitmentHex is sha256("inference-receipt-key-v1" || 0x00 || raw_pubkey),
	// encoded as exactly 64 lowercase hexadecimal characters. The token's
	// top-level eat_nonce JSON array must contain a direct string entry equal to
	// "rkv1" + KeyCommitmentHex.
	KeyCommitmentHex string
	// JWKS is a pre-fetched JWKS. Nil fetches JWKSURL.
	JWKS map[string]any
	// JWKSURL is fetched when JWKS is nil. Empty uses GCPJWKSURI.
	JWKSURL string
	// HTTPClient is the HTTP client used when JWKS is nil. It is handled with
	// the same credential-free metadata safeguards as gateway verification.
	HTTPClient *http.Client
}

// Attestation fetches the gateway attestation JWT as raw bytes.
func (c *Client) Attestation(ctx context.Context) ([]byte, error) {
	resp, err := c.absoluteRequest(ctx, http.MethodGet, attestationURL(c.baseURL))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		payload, ok := parseJSONPayload(body)
		if !ok {
			return nil, classifyError(resp.StatusCode, truncateString(string(body), 240), nil, resp.Header)
		}
		return nil, classifyError(resp.StatusCode, errorMessage(payload), payload, resp.Header)
	}
	return body, nil
}

// TrustRelease fetches and parses the public trust release.
func (c *Client) TrustRelease(ctx context.Context, trustURL string) (*TrustRelease, error) {
	if trustURL == "" {
		trustURL = DefaultTrustReleaseURL
	}
	resp, err := c.absoluteRequest(ctx, http.MethodGet, trustURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.
	var out TrustRelease
	if err := decodeResponse(ctx, resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FetchTrustRelease fetches and parses the public trust release with an
// SDK-owned client that has no Cookie Jar and never follows redirects. It does
// not use or inherit mutable state from http.DefaultClient.
func FetchTrustRelease(ctx context.Context, trustURL string) (*TrustRelease, error) {
	return fetchTrustRelease(ctx, trustURL, nil, true)
}

// VerifyGatewayAttestation verifies a GCP Confidential Space attestation JWT.
func VerifyGatewayAttestation(ctx context.Context, document []byte, opts VerifyGatewayAttestationOptions) (*GatewayAttestation, error) {
	if opts.Policy.AzureSNP != nil {
		return verifyAzureSNP(ctx, document, opts)
	}
	payload, err := verifiedAttestationJWTClaims(ctx, document, opts.JWKS, opts.JWKSURL, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	return checkAttestationClaimsForBinding(payload, opts.Policy, opts.NonceHex, opts.TLSCertDER, opts.TLSExporter, attestationBindingLiveChannel)
}

// VerifyReceiptKeyAttestation verifies a GCP Confidential Space attestation
// that binds a durable receipt-signing key. It performs the same JWT signature,
// issuer, audience, validity, debug, hardware, and image-policy checks as
// VerifyGatewayAttestation, but deliberately performs no live TLS certificate,
// exporter, or caller-nonce checks. KeyCommitmentHex must be 64 lowercase hex
// characters, and the token's top-level eat_nonce JSON array must contain a
// direct string entry exactly equal to "rkv1" + KeyCommitmentHex; bare hex
// entries are not accepted.
func VerifyReceiptKeyAttestation(ctx context.Context, document []byte, opts VerifyReceiptKeyAttestationOptions) error {
	if opts.Policy.AzureSNP != nil {
		return attestationErr("raw AMD session evidence is not receipt-key evidence", nil)
	}
	payload, err := verifiedAttestationJWTClaims(ctx, document, opts.JWKS, opts.JWKSURL, opts.HTTPClient)
	if err != nil {
		return err
	}
	_, err = checkAttestationClaimsForBinding(payload, opts.Policy, opts.KeyCommitmentHex, nil, nil, attestationBindingReceiptKey)
	return err
}

func verifiedAttestationJWTClaims(ctx context.Context, document []byte, jwks map[string]any, jwksURL string, httpClient *http.Client) (map[string]any, error) {
	header, payload, signingInput, signature, err := jwtSplit(document)
	if err != nil {
		return nil, err
	}
	if jwks == nil {
		jwks, err = fetchJWKS(ctx, jwksURL, httpClient)
		if err != nil {
			return nil, err
		}
	}
	if err := verifyRS256(jwks, header, signingInput, signature); err != nil {
		return nil, err
	}
	return payload, nil
}

func attestationURL(baseURL string) string {
	root := strings.TrimRight(baseURL, "/")
	root = strings.TrimSuffix(root, "/v1")
	return root + "/attestation"
}

func fetchTrustRelease(ctx context.Context, trustURL string, httpClient *http.Client, defaultTimeout bool) (*TrustRelease, error) {
	if trustURL == "" {
		trustURL = DefaultTrustReleaseURL
	}
	requestCtx, cancel := contextWithDefaultTimeout(ctx, 30*time.Second, defaultTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, trustURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("user-agent", userAgent())
	// Keep this as the final SDK operation before handing the request to the
	// transport. A caller-supplied RoundTripper can mutate requests after this
	// boundary; callers that inject one are responsible for its behavior.
	stripCredentialHeaders(req.Header)
	metadataClient := cloneCredentialFreeHTTPClient(httpClient)
	resp, err := metadataClient.Do(req)
	if err != nil {
		if ctxErr := requestCtx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, transportRetryError(err)
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.
	var out TrustRelease
	if err := decodeResponse(requestCtx, resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func fetchJWKS(ctx context.Context, jwksURL string, httpClient *http.Client) (map[string]any, error) {
	if jwksURL == "" {
		jwksURL = GCPJWKSURI
	}
	requestCtx, cancel := contextWithDefaultTimeout(ctx, 10*time.Second, true)
	defer cancel()

	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, attestationErr("Invalid JWKS URL", err)
	}
	req.Header.Set("user-agent", userAgent())
	// Keep this as the final SDK operation before handing the request to the
	// transport. A caller-supplied RoundTripper can mutate requests after this
	// boundary; callers that inject one are responsible for its behavior.
	stripCredentialHeaders(req.Header)
	metadataClient := cloneCredentialFreeHTTPClient(httpClient)
	resp, err := metadataClient.Do(req)
	if err != nil {
		if ctxErr := requestCtx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, attestationErr(fmt.Sprintf("JWKS fetch returned HTTP %d", resp.StatusCode), nil)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, attestationErr("cannot read JWKS response", err)
	}
	out, err := decodeJSONObject(body)
	if err != nil {
		return nil, attestationErr("JWKS response is not JSON", err)
	}
	if _, ok := jwksKeys(out); !ok {
		return nil, attestationErr(fmt.Sprintf("GCP JWKS at %s returned unexpected shape", jwksURL), nil)
	}
	return out, nil
}

func contextWithDefaultTimeout(ctx context.Context, timeout time.Duration, enabled bool) (context.Context, context.CancelFunc) {
	if !enabled {
		return ctx, func() {}
	}
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func jwtSplit(token []byte) (map[string]any, map[string]any, []byte, []byte, error) {
	text := strings.TrimSpace(string(token))
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return nil, nil, nil, nil, attestationErr(fmt.Sprintf("expected 3 JWT segments, got %d", len(parts)), nil)
	}
	hB64, pB64, sB64 := parts[0], parts[1], parts[2]
	headerBytes, err := b64urlDecode(hB64)
	if err != nil {
		return nil, nil, nil, nil, attestationErr(fmt.Sprintf("invalid JWT encoding: %s", err), err)
	}
	payloadBytes, err := b64urlDecode(pB64)
	if err != nil {
		return nil, nil, nil, nil, attestationErr(fmt.Sprintf("invalid JWT encoding: %s", err), err)
	}
	signature, err := b64urlDecode(sB64)
	if err != nil {
		return nil, nil, nil, nil, attestationErr(fmt.Sprintf("invalid JWT encoding: %s", err), err)
	}
	header, err := decodeJSONObject(headerBytes)
	if err != nil {
		return nil, nil, nil, nil, attestationErr(fmt.Sprintf("invalid JWT encoding: %s", err), err)
	}
	payload, err := decodeJSONObject(payloadBytes)
	if err != nil {
		return nil, nil, nil, nil, attestationErr(fmt.Sprintf("invalid JWT encoding: %s", err), err)
	}
	signingInput := []byte(hB64 + "." + pB64)
	return header, payload, signingInput, signature, nil
}

func b64urlDecode(segment string) ([]byte, error) {
	padding := (4 - len(segment)%4) % 4
	// base64.URLEncoding is intentionally strict here: fail closed rather than matching the reference's lenient decoder.
	return base64.URLEncoding.DecodeString(segment + strings.Repeat("=", padding))
}

func decodeJSONObject(data []byte) (map[string]any, error) {
	value, err := decodeReceiptJSON(data, "attestation JSON")
	if err != nil {
		return nil, err
	}
	out, ok := value.(map[string]any)
	if !ok || out == nil {
		return nil, attestationErr("attestation JSON must be an object", nil)
	}
	return out, nil
}

func verifyRS256(jwks map[string]any, header map[string]any, signingInput []byte, signature []byte) error {
	if header["alg"] != "RS256" {
		return attestationErr(fmt.Sprintf("unsupported JWT alg %s; expected RS256", pyRepr(header["alg"])), nil)
	}
	kid, kidOK := header["kid"].(string)
	if !kidOK || kid == "" {
		return attestationErr("JWT kid must be a non-empty string", nil)
	}
	keys, ok := jwksKeys(jwks)
	if !ok {
		return attestationErr(fmt.Sprintf("GCP JWKS at %s returned unexpected shape", GCPJWKSURI), nil)
	}
	var matching map[string]any
	for _, key := range keys {
		if key["kid"] == kid {
			matching = key
			break
		}
	}
	if matching == nil {
		return attestationErr(fmt.Sprintf("no JWK with kid=%s in JWKS — gateway key may have rotated", pyRepr(kid)), nil)
	}
	if matching["kty"] != "RSA" {
		return attestationErr("expected RSA key in JWKS", nil)
	}
	nString, nOK := matching["n"].(string)
	eString, eOK := matching["e"].(string)
	if !nOK || !eOK {
		return attestationErr("malformed JWK: missing RSA parameter", nil)
	}
	nBytes, err := b64urlDecode(nString)
	if err != nil {
		return attestationErr(fmt.Sprintf("malformed JWK: %s", err), err)
	}
	eBytes, err := b64urlDecode(eString)
	if err != nil {
		return attestationErr(fmt.Sprintf("malformed JWK: %s", err), err)
	}
	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() || eBig.Sign() <= 0 {
		return attestationErr("malformed JWK: invalid exponent", nil)
	}
	publicKey := rsa.PublicKey{N: n, E: int(eBig.Int64())}
	digest := sha256.Sum256(signingInput)
	if err := rsa.VerifyPKCS1v15(&publicKey, crypto.SHA256, digest[:], signature); err != nil {
		return attestationErr("JWT signature verification failed", err)
	}
	return nil
}

func jwksKeys(jwks map[string]any) ([]map[string]any, bool) {
	raw, ok := jwks["keys"]
	if !ok {
		return nil, false
	}
	switch keys := raw.(type) {
	case []map[string]any:
		return keys, true
	case []any:
		out := make([]map[string]any, 0, len(keys))
		for _, key := range keys {
			m, ok := key.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	default:
		return nil, false
	}
}

func checkAttestationClaims(claims map[string]any, policy AttestationPolicy, nonceHex string, tlsCertDER []byte, tlsExporter []byte) (*GatewayAttestation, error) {
	return checkAttestationClaimsForBinding(claims, policy, nonceHex, tlsCertDER, tlsExporter, attestationBindingLiveChannel)
}

func checkAttestationClaimsForBinding(claims map[string]any, policy AttestationPolicy, nonceHex string, tlsCertDER []byte, tlsExporter []byte, bindingMode attestationBindingMode) (*GatewayAttestation, error) {
	if bindingMode != attestationBindingLiveChannel && bindingMode != attestationBindingReceiptKey {
		return nil, attestationErr(fmt.Sprintf("unsupported attestation binding mode %d", bindingMode), nil)
	}
	now := time.Now().Unix()
	expValue, expOK := intClaim(claims["exp"])
	if !expOK {
		return nil, attestationErr("JWT is missing a valid expiration", nil)
	}
	if expValue <= now {
		return nil, attestationErr(fmt.Sprintf("JWT expired at %d (now=%d)", expValue, now), nil)
	}

	iss, _ := claims["iss"].(string)
	if iss != GCPIssuer {
		return nil, attestationErr(fmt.Sprintf("unexpected issuer %s; expected %s", pyRepr(claims["iss"]), GCPIssuer), nil)
	}

	debugStatus, _ := claims["dbgstat"].(string)
	if !policy.AllowDebug && !strings.EqualFold(debugStatus, "disabled-since-boot") {
		return nil, attestationErr("debug Confidential Space workload must report disabled-since-boot", nil)
	}
	softwareName, _ := claims["swname"].(string)
	if softwareName != "CONFIDENTIAL_SPACE" {
		return nil, attestationErr("attested workload is not running Confidential Space", nil)
	}
	secureBoot, _ := claims["secboot"].(bool)
	if !secureBoot {
		return nil, attestationErr("attested workload does not report Secure Boot", nil)
	}
	hardware, _ := claims["hwmodel"].(string)
	if hardware != "GCP_AMD_SEV" && hardware != "GCP_AMD_SEV_ES" && hardware != "GCP_INTEL_TDX" {
		return nil, attestationErr(fmt.Sprintf("unsupported confidential hardware model %s", pyRepr(hardware)), nil)
	}

	audience := policy.GCPAudience
	if audience == "" {
		audience = defaultAttestationAudience
	}
	audList := audienceList(claims["aud"])
	if !containsString(audList, audience) {
		return nil, attestationErr(fmt.Sprintf("audience %s not in JWT aud %s", pyRepr(audience), pyRepr(audList)), nil)
	}

	if !policy.PinsImageIdentity() {
		// Defence in depth for hand-constructed policies: both image checks
		// below are guarded on a non-empty accepted set, so reaching them with
		// nothing pinned would accept any attested workload.
		return nil, attestationErr(
			"attestation policy pins no image identity; refusing to verify against a "+
				"policy that cannot distinguish the gateway from any other workload", nil)
	}

	submods, _ := claims["submods"].(map[string]any)
	container, _ := submods["container"].(map[string]any)
	imageDigest, _ := container["image_digest"].(string)
	imageReference, _ := container["image_reference"].(string)

	acceptedImageDigests := policy.ExpectedImageDigests
	if len(acceptedImageDigests) == 0 && policy.ExpectedImageDigest != "" {
		acceptedImageDigests = []string{policy.ExpectedImageDigest}
	}
	if len(acceptedImageDigests) > 0 && !containsSafeString(acceptedImageDigests, imageDigest) {
		policyDisplay := pyRepr(acceptedImageDigests)
		if len(acceptedImageDigests) == 1 {
			policyDisplay = pyRepr(acceptedImageDigests[0])
		}
		return nil, attestationErr(fmt.Sprintf("image_digest mismatch: workload=%s, policy=%s", pyRepr(imageDigest), policyDisplay), nil)
	}
	acceptedImageReferences := policy.ExpectedImageReferences
	if len(acceptedImageReferences) == 0 && policy.ExpectedImageReference != "" {
		acceptedImageReferences = []string{policy.ExpectedImageReference}
	}
	if len(acceptedImageReferences) > 0 && !containsSafeString(acceptedImageReferences, imageReference) {
		policyDisplay := pyRepr(acceptedImageReferences)
		if len(acceptedImageReferences) == 1 {
			policyDisplay = pyRepr(acceptedImageReferences[0])
		}
		return nil, attestationErr(fmt.Sprintf("image_reference mismatch: workload=%s, policy=%s", pyRepr(imageReference), policyDisplay), nil)
	}

	var nonces []string
	var nonceMatch *string
	if bindingMode == attestationBindingReceiptKey {
		if !isLowercaseHex64(nonceHex) {
			return nil, attestationErr("receipt-key commitment must be 64 lowercase hex characters", nil)
		}
		receiptNonces, ok := receiptKeyNonceList(claims["eat_nonce"])
		expected := receiptKeyNonceLabel + nonceHex
		if !ok || !containsSafeString(receiptNonces, expected) {
			return nil, attestationErr("labelled receipt-key entry not present in JWT eat_nonce", nil)
		}
		nonce := nonceHex
		nonceMatch = &nonce
	} else {
		nonces = nonceList(claims)
		if len(tlsExporter) > 0 && nonceHex == "" {
			return nil, attestationErr("fresh nonce required with exporter binding", nil)
		}
		if nonceHex != "" {
			if !containsString(nonces, nonceHex) {
				return nil, attestationErr(fmt.Sprintf("nonce %s not present in JWT nonces %s", pyRepr(nonceHex), pyRepr(nonces)), nil)
			}
			nonce := nonceHex
			nonceMatch = &nonce
		}
		if len(tlsExporter) > 0 {
			exporterHex := fmt.Sprintf("%x", tlsExporter)
			if !containsString(nonces, exporterHex) {
				return nil, attestationErr(fmt.Sprintf("TLS exporter %s not present in JWT nonces %s", pyRepr(exporterHex), pyRepr(nonces)), nil)
			}
			// G6/RFC 9266 relay closure: the caller nonce must consume the enclave's
			// one external nonce slot independently from the TLS exporter commitment.
			if safeEq(nonceHex, exporterHex) {
				return nil, attestationErr("fresh nonce must be distinct from TLS exporter for G6 relay closure", nil)
			}
		}
	}

	certSHA := ""
	if bindingMode == attestationBindingLiveChannel {
		certSHA, _ = claims["tls_cert_sha256"].(string)
		if certSHA == "" {
			certSHA, _ = claims["workload_tls_cert_sha256"].(string)
		}
		if certSHA == "" {
			certSHA = findCertInNonces(nonces, tlsCertDER)
		}
		if len(certSHA) != 64 {
			return nil, attestationErr("JWT does not commit to a TLS cert SHA-256 — cannot bind connection", nil)
		}
		certSHA = strings.ToLower(certSHA)

		if tlsCertDER != nil {
			actual := sha256Hex(tlsCertDER)
			if !safeEq(actual, certSHA) {
				return nil, attestationErr(fmt.Sprintf("TLS cert mismatch: connection=%s, JWT=%s", pyRepr(actual), pyRepr(certSHA)), nil)
			}
		}
		if policy.ExpectedCertSHA256 != "" && !safeEq(certSHA, strings.ToLower(policy.ExpectedCertSHA256)) {
			return nil, attestationErr("JWT-committed cert SHA-256 doesn't match policy pin", nil)
		}
	}

	var expPtr *int
	if expOK {
		exp := int(expValue)
		expPtr = &exp
	}
	var issuerPtr *string
	if iss != "" {
		issuer := iss
		issuerPtr = &issuer
	}
	return &GatewayAttestation{
		CertSHA256:     certSHA,
		ImageDigest:    imageDigest,
		ImageReference: imageReference,
		Nonce:          nonceMatch,
		ExpiresAt:      expPtr,
		Issuer:         issuerPtr,
		Audience:       audience,
		RawClaims:      claims,
	}, nil
}

func intClaim(value any) (int64, bool) {
	switch v := value.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, true
		}
		f, err := v.Float64()
		if err == nil && validInt64Float(f) {
			return int64(f), true
		}
	case float64:
		if validInt64Float(v) {
			return int64(v), true
		}
	case int:
		return int64(v), true
	case int64:
		return v, true
	case int32:
		return int64(v), true
	}
	return 0, false
}

func validInt64Float(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= -0x1p63 && value < 0x1p63 && math.Trunc(value) == value
}

func audienceList(value any) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func nonceList(claims map[string]any) []string {
	if nonces := stringListClaim(claims["eat_nonce"]); len(nonces) > 0 {
		return nonces
	}
	return stringListClaim(claims["nonces"])
}

func stringListClaim(value any) []string {
	switch v := value.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func receiptKeyNonceList(value any) ([]string, bool) {
	switch v := value.(type) {
	case []string:
		return append([]string(nil), v...), true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func isLowercaseHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func findCertInNonces(nonces []string, tlsCertDER []byte) string {
	if tlsCertDER == nil {
		return ""
	}
	actual := sha256Hex(tlsCertDER)
	for _, nonce := range nonces {
		if hmac.Equal([]byte(strings.ToLower(nonce)), []byte(actual)) {
			return strings.ToLower(nonce)
		}
	}
	return ""
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])
}

func safeEq(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

func containsSafeString(values []string, target string) bool {
	if target == "" {
		return false
	}
	for _, value := range values {
		if safeEq(value, target) {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func attestationErr(message string, err error) *AttestationVerificationError {
	return &AttestationVerificationError{Message: message, Err: err}
}

func pyRepr(value any) string {
	switch v := value.(type) {
	case nil:
		return "None"
	case string:
		return "'" + strings.ReplaceAll(v, "'", "\\'") + "'"
	case json.Number:
		return v.String()
	case []string:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, pyRepr(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, pyRepr(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case fmt.Stringer:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func optionalString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func optionalInt(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

# trusted-router-go

Go SDK for TrustedRouter. It provides OpenAI-compatible chat and responses
surfaces on `https://api.trustedrouter.com/v1`, Anthropic-style messages,
Fusion orchestration, control-plane helpers on `https://trustedrouter.com/v1`,
OAuth delegated-key helpers, and gateway attestation verification.

The package also exposes the same stable routing/privacy aliases and five
atomic orchestration builders as the other official SDKs: Synth, Advisor,
Selector, MapReduce, and Subagent.

Requires Go 1.23 or later; sealed batches need Go 1.26 or later. Raw AMD hardware verification uses Google's go-sev-guest library.

- Repository: https://github.com/Lore-Hex/trusted-router-go
- Homepage: https://trustedrouter.com
- Documentation: https://pkg.go.dev/github.com/Lore-Hex/trusted-router-go
- License: Apache-2.0
- Topics: Go, TrustedRouter, OpenAI, Anthropic, LLM, privacy, attestation

## Install

```sh
go get github.com/Lore-Hex/trusted-router-go
```

## Quickstart

```go
package main

import (
	"context"
	"fmt"
	"os"

	trustedrouter "github.com/Lore-Hex/trusted-router-go"
)

func main() {
	ctx := context.Background()
	client, err := trustedrouter.NewClient(trustedrouter.Options{
		APIKey: os.Getenv("TRUSTEDROUTER_API_KEY"),
	})
	if err != nil {
		panic(err)
	}

	resp, err := client.ChatCompletions(ctx, trustedrouter.ChatRequest{
		Model: trustedrouter.AutoModel,
		Messages: []map[string]any{
			{"role": "user", "content": "Say hello in one sentence."},
		},
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(*resp.Choices[0].Message.Content)
}
```

## Privacy and orchestration

Privacy and US provider-jurisdiction requirements are typed provider
preferences and remain hard constraints even when a model is explicit. Use
`EUModel` for the EU-focused routing pool:

```go
provider := trustedrouter.ConfidentialProvider()
request := trustedrouter.ChatRequest{
	Model:    "z-ai/glm-5.2",
	Messages: []map[string]any{{"role": "user", "content": "Review this contract."}},
	Provider: &provider,
}
```

Use `FusionTool`, `AdvisorTool`, `SelectorTool`, `MapReduceTool`, or
`SubagentTool` to build custom orchestration. Stable named models and privacy
aliases are exported from `constants.go`.

Streaming text:

```go
for text, err := range client.ChatCompletionsText(ctx, trustedrouter.ChatRequest{
	Model: trustedrouter.FastModel,
	Messages: []map[string]any{
		{"role": "user", "content": "Write a short haiku."},
	},
}) {
	if err != nil {
		panic(err)
	}
	fmt.Print(text)
}
```

Fusion:

```go
strategy := trustedrouter.SelectionStrategySynthesizeNonRefusals
resp, err := client.Fusion(ctx, trustedrouter.FusionRequest{
	Messages: []map[string]any{
		{"role": "user", "content": "Compare SQLite and Postgres for a small SaaS."},
	},
	AnalysisModels:     trustedrouter.FusionFreedomPanel,
	FallbackJudges:     trustedrouter.FusionFreedomFallbackJudges,
	SelectionStrategy:  &strategy,
})
```

Messages:

```go
maxTokens := 512
msg, err := client.Messages(ctx, trustedrouter.MessagesRequest{
	Model: "anthropic/claude-sonnet-4",
	Messages: []map[string]any{
		{"role": "user", "content": "Summarize this SDK."},
	},
	MaxTokens: &maxTokens,
})
```

## Routing And Models

Core constants:

- `DefaultAPIBaseURL`, `DefaultControlBaseURL`, `DefaultTrustReleaseURL`, `DefaultStatusURL`
- `AutoModel`, `FastModel`, `FusionModel`, `AdvisorModel`
- `FusionFreedomPanel`, `FusionFreedomFallbackJudges`, `FusionFreedomFallbackFinals`

Inference methods use `DefaultAPIBaseURL` by default. Regional failover is on
by default and re-requests `api.trustedrouter.com`, which is a global load
balancer; per-region API hostnames are not used. Pass `BaseURL` for a
custom/self-hosted inference endpoint.

Control-plane methods (`Models`, `Providers`, `Regions`, `Credits`, auth,
OAuth key exchange, broadcast destinations, billing checkout, and activity)
use `DefaultControlBaseURL` and do not participate in regional inference
failover. Pass `ControlBaseURL` to override that plane.

## Errors

HTTP failures return typed errors that unwrap to `*trustedrouter.Error`:

```go
var rate *trustedrouter.RateLimitError
if errors.As(err, &rate) {
	fmt.Println("retry after", rate.RetryAfter)
}

var trErr *trustedrouter.Error
if errors.As(err, &trErr) {
	fmt.Println(trErr.StatusCode, trErr.Payload)
}
```

## Timeouts

`Options.Timeout` defaults to `DefaultRequestTimeout` per attempt. Set a
pointer to `0` to disable SDK timeouts. `CallOptions.Timeout` overrides a
single call. Non-streaming retries get a fresh per-attempt timeout. Streaming
calls use the timeout to open response headers, then as the idle gap between
chunks, not as a total stream lifetime. `Fusion` defaults to
`DefaultFusionTimeout` unless you override it.

## Domain Failover

`DefaultAPIBaseURL` is one name on one DNS provider, and the domain sits above
every cloud behind it. A zone that stops answering, a registrar lock, or a
resolver handing out a stale record takes the API down no matter how many
regions are healthy.

`AliasAPIBaseURLs` — `api.allyrouter.com` and `api.uptimerouter.com` — are exact
aliases of the primary, on separate domains served by separate DNS providers,
resolving to the same attested enclaves. The client walks them in order after
the primary, so a healthy deployment never touches them. Nothing to configure;
it is on by default.

Failover changes host only on connection failures and on `502`, `503`, or
`504`. A `500` means a server received and processed the request. You are not
charged twice for it — authorization is idempotent per `Idempotency-Key` and
settlement happens once — but the work would run a second time, so the answer
could differ and TrustedRouter pays the provider again. A 500 is retried on the
same host.

Aliases are used only for the default base URL. A custom `Options.BaseURL` — a
private deployment, a test server, a regional pin — is never rewritten. Set
`Options.RegionalFailover` to a pointer to `false` to keep every attempt on a
single host.

## OAuth Loopback

```go
loopback, err := trustedrouter.StartOAuthLoopback(trustedrouter.OAuthLoopbackOptions{})
if err != nil {
	panic(err)
}
defer loopback.Close()

auth, err := client.CreateOAuthAuthorization(trustedrouter.CreateOAuthAuthorizationOptions{
	CallbackURL: loopback.CallbackURL(),
	KeyLabel:    "desktop app",
})
if err != nil {
	panic(err)
}
fmt.Println("open:", auth.URL)

callback, err := loopback.Wait(ctx)
if err != nil {
	panic(err)
}
token, err := client.ExchangeOAuthKey(ctx, trustedrouter.OAuthKeyExchangeRequest{
	Code:                callback.Code,
	CodeVerifier:        auth.CodeVerifier,
	CodeChallengeMethod: auth.CodeChallengeMethod,
})
```

## Attestation Verification

For private inference, configure the client with a non-debug GCP image digest
that you independently trust. For example, pass
`GatewayPolicy: &trustedrouter.AttestationPolicy{ExpectedImageDigest: digest}`
to `NewClient`, where `digest` is the full `sha256:` digest. The ordinary chat
and streaming methods then verify each new TLS connection **before** sending
the bearer token or request. Retries verify again. A GCP policy accepts only
GCP evidence. An upstream privacy filter
does not replace this gateway check, or vice versa. Inspecting a separate
attestation, as below, does not verify a subsequent HTTP connection.

For Azure, choose `GatewayPolicy: &trustedrouter.AttestationPolicy{AzureSNP: &pins}`,
where `pins` is an `AzureSNPPolicy` with the independently approved AMD product
line, UVM launch measurement, regional CCE policy hash (`HOST_DATA`), and
reported and launch TCB floors. Do not take those values from the server you
are checking. This mode requires the gateway's `amd-snp-v1` response and
checks an AMD VCEK-signed report, its endorsement and current revocation list,
the caller's random nonce, leaf certificate and TLS exporter before sending the
request. The SDK fetches endorsement material from AMD's KDS without gateway
credentials. A Microsoft token, VLEK without its endorsement, unavailable
KDS, and old gateways without raw evidence are refused; there is no JWT
fallback. This attests the gateway workload, not an upstream GPU.

```go
doc, err := client.Attestation(ctx)
if err != nil {
	panic(err)
}
policy, err := trustedrouter.PolicyFromTrustRelease(ctx, trustedrouter.PolicyFromTrustReleaseOptions{})
if err != nil {
	panic(err)
}

// tlsCertDER must be the DER bytes of the live gateway TLS leaf certificate.
att, err := trustedrouter.VerifyGatewayAttestation(ctx, doc, trustedrouter.VerifyGatewayAttestationOptions{
	Policy:     policy,
	TLSCertDER: tlsCertDER,
})
if err != nil {
	var verifyErr *trustedrouter.AttestationVerificationError
	if errors.As(err, &verifyErr) {
		panic(verifyErr)
	}
	panic(err)
}
fmt.Println(att.AsMap())
```

Standalone trust-release and JWKS retrieval is credential-free: the SDK uses a
fresh private client when none is supplied, never consults `http.DefaultClient`,
does not follow redirects, and ignores a supplied client's cookie jar. Supplied
clients are shallow-cloned and are not mutated. A custom `RoundTripper` is an
explicit caller-owned trust boundary: it runs after the SDK's final credential
header scrub and can still alter the outgoing request.

The `trustedrouter attest --verify` CLI command performs the TLS certificate
fetch and full verification flow.

## Receipt Verification

`VerifyReceipt` pins the signed issuer and, by default, requires the exact
request and response bytes so a valid signature cannot be mistaken for proof
about different traffic:

```go
claims, err := trustedrouter.VerifyReceipt(
	receiptJWS,
	"https://api.trustedrouter.com",
	trustedrouter.VerifyReceiptOptions{
		RequestBody:   serializedRequest,
		ResponseBody:  responseBytes,
		ExpectedNonce: &requestNonce,
	},
)
```

Flattened receipts embed their signing-key attestation. Compact receipts carry
only an `att_sha256` claim, so pass the exact separately fetched document in
`VerifyReceiptOptions.Attestation`. For deliberate signature-only inspection,
set `RequireBindings` to a pointer to `false`. If a compact receipt's pinned
attestation document is unavailable, separately set `RequireAttestation` to a
pointer to `false`; both escape hatches must be explicit.

The `/receipt-attestation` endpoint serves the document for the instance that
answers that fetch. When verifying a compact receipt, retry the fetch until
SHA-256 of the returned bytes matches the receipt's `att_sha256` claim, then
pass those unchanged bytes to `VerifyReceipt`.

## Managed encrypted batches (preview)

This preview covers managed chat completions. Sealed Pool jobs are outside
the preview. The example shows the intended workflow. This build still
refuses to seal new requests because live custody verification is incomplete.

`client.Batches()` is the batch API, sealed by default. A **sealed** batch is
encrypted on this machine, request by request, to a key that exists only
inside attested gateway enclaves; each answer comes back sealed to a result
key that this client made and never sends, and signed by the key's epoch. The
SDK checks the receipt, the final summary and every answer before it shows
anything. An **unsealed** batch (`CreateUnsealed`) is encrypted at rest using
the cloud key service. A batch says which it is in its `sealed` field.
`provider_native` marks an unsealed batch that was uploaded to a model
provider as a file for the provider's batch price, which is never done with a
sealed one.

```go
job, err := client.Batches().Create(ctx, trustedrouter.SealedBatchRequest{
	Endpoint: "/v1/chat/completions",
	Model:    "openai/gpt-4o-mini",
	Requests: []trustedrouter.BatchRequest{
		{CustomID: "a", Body: map[string]any{"messages": []map[string]any{{"role": "user", "content": "Say hello."}}}},
	},
	// The job file holds the result key: keep it where your secrets live.
	JobFile: "orders-2026-12.sealed.json",
})
var sealedErr *trustedrouter.SealedBatchError
if errors.As(err, &sealedErr) {
	// Kind and Outcome say what is known: in this preview, that the sealing
	// key could not be checked, so nothing was sealed.
	fmt.Println(sealedErr.Kind, sealedErr.Outcome, sealedErr.Message)
} else if err == nil {
	// job.Wait(ctx, 24*time.Hour) reads the job until it has ended.
	status, err := job.Refresh(ctx, nil)
	if err == nil && status.Ended {
		for result, err := range job.Results(ctx, nil) {
			if err != nil {
				panic(err)
			}
			fmt.Println(result.CustomID, string(result.Response))
		}
	}
}
```

**The job file is the job.** `Create` writes it, and the sealed body beside it
(`orders-2026-12.sealed.body`), before it sends anything; `Batches.Open` loads
it later, in any process, without the network. It holds the result key's
private seed in the clear: whoever has the file can read the answers, and
without it nobody can. The SDK never prints the seed and never puts it into an
error. On Linux and macOS both files are readable by their owner only (mode
0600); Windows does not keep that mode, so there keep them in a folder only
you can read. A result key kept elsewhere, such as a hardware key, can be
given with `NewExternalResultKey`; the job file then names it instead.

A create whose outcome is not known is sent again from the stored body, byte
for byte; the SDK never seals the same requests a second time by itself.
`Resend` sends the stored body again from a later process, and
`SealedBatchRequest.Replaces` seals the requests again only on your word,
knowing that a second batch may then run and be charged beside the first.
Keep each job and its companion in a private directory. On Linux, macOS
and BSD systems the SDK locks that directory briefly during updates.
A concurrent update can return `job_file_busy`. On other systems use one
writer process per directory. If another writer changes the companion
during cleanup and the SDK cannot restore it without overwriting a newer
file, look for the retained companion under `.sealed-*` beside the job.
A job already marked accepted cannot be replaced. Private models require
a verified connection for sealed and unsealed creates.

**Save finished results before the deadline.** `Results` checks the summary
and every answer before yielding results in request order. The 28-day read
window starts at `ended_at` in the signed final summary. At or after the
cutoff, the gateway returns `410 batch_expired` while the summary is present.
Once the summary is gone, neither status nor results are guaranteed. Each
stored object becomes eligible for removal 30 days after its own write.
Removal time can vary. The preview serves complete results only and has no
owner deletion operation.

**If you receive `410 sealing_key_lost`**, keep the job file and any saved
body private. As the owner, contact support with the batch ID to request
a refund of all charges for the lost job. Do not send the files. If the
loss is confirmed and you still need results, submit a new batch with a
new job file. The SDK does not resubmit automatically after this error.

**If a charged item has an error answer**, the owner can request a refund
for that item by giving support the batch ID and the item index.

The SDK seals with the X-Wing suite (ML-KEM-768 with X25519) when the gateway
offers it, and with X25519 otherwise; a batch sealed with X25519 loses the
protection against a later quantum computer, and nothing else.

Sealed batches are a preview, and need Go 1.26 or later (`crypto/hpke`); with
an older Go every sealed call returns `ErrSealedBatchesUnavailable`. This
build cannot yet check the sealing key's custody list (its fetch from the
trust hosts and its Sigstore verification are not built), so `Create` refuses
to seal and says so, before anything is fetched, written or sent. Until the
gateway takes sealed batches, it answers a sealed create as an unknown field,
which `Create` reports plainly. Unsealed batches work today, with every Go:

```go
batch, err := client.Batches().CreateUnsealed(ctx, trustedrouter.UnsealedBatchRequest{
	Endpoint: "/v1/chat/completions",
	Model:    "openai/gpt-4o-mini",
	Requests: []trustedrouter.BatchRequest{
		{CustomID: "a", Body: map[string]any{"messages": []map[string]any{{"role": "user", "content": "Say hello."}}}},
	},
})
```

## CLI

Install the binary and run commands:

```sh
go install github.com/Lore-Hex/trusted-router-go/cmd/trustedrouter@latest
TRUSTEDROUTER_API_KEY=sk-tr-v1-... trustedrouter chat "hello"
trustedrouter --control-base-url https://trustedrouter.com/v1 providers
trustedrouter trust
trustedrouter attest --verify
```

`TR_API_KEY` is accepted as the same fallback env var as the Python SDK.

## Parity

See [PARITY.md](https://github.com/Lore-Hex/trusted-router-go/blob/main/PARITY.md) for symbol-by-symbol parity with the sibling SDKs:

- `trusted-router-py`
- `trusted-router-js`
- `trusted-router-swift`

Licensed under Apache-2.0. See [LICENSE](./LICENSE).

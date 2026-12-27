# trusted-router-go

Go SDK for TrustedRouter. It provides OpenAI-compatible chat and responses
surfaces on `https://api.trustedrouter.com/v1`, Anthropic-style messages,
Fusion orchestration, control-plane helpers on `https://trustedrouter.com/v1`,
OAuth delegated-key helpers, and gateway attestation verification.

The package also exposes the same stable routing/privacy aliases and five
atomic orchestration builders as the other official SDKs: Synth, Advisor,
Selector, MapReduce, and Subagent.

Requires Go 1.23 or later; sealed batches need Go 1.26 or later, and creating one also needs the module `github.com/Lore-Hex/trusted-router-go/sealed` (see [Managed encrypted batches](#managed-encrypted-batches)). Raw AMD hardware verification uses Google's go-sev-guest library.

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

`Options.Timeout` defaults to `DefaultRequestTimeout` (two minutes) per attempt.
Set a pointer to `0` to disable SDK timeouts. `CallOptions.Timeout` overrides a
single call. Non-streaming retries get a fresh per-attempt timeout. Streaming
calls use the timeout to open response headers, then as the idle gap between
chunks, not as a total stream lifetime. `Fusion` looks only at the call's own
timeout and defaults to `DefaultFusionTimeout`.

`Messages` and `Responses` are not streamed: nothing arrives before the answer is
complete, and the gateway allows an answer an hour. So without a timeout of yours
they may take `DefaultAnswerTimeout`, one hour per attempt. `ChatCompletions` and
`Fusion` read a stream for you, so a long answer needs no longer timeout there.

A `Timeout` on an `HTTPClient` that you pass in ends each attempt that goes over it,
whatever the SDK allows; the context that you pass to a call limits all its attempts
together. With a `GatewayPolicy`, inference goes over a connection of the SDK's own and
not over your `HTTPClient`.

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

## Managed encrypted batches

Sealed batches are end-to-end encrypted. The SDK encrypts each request on your
machine. The gateway's attested enclave sends it, encrypted, to a confidential
provider, and each answer comes back encrypted to a key that only you hold.

Encrypted batches cover the gateway's four batch endpoints: `/v1/chat/completions`,
`/v1/responses`, `/v1/messages` and `/v1/embeddings`. The first three also take
[sealed Pool orders](#sealed-pool-orders). For now the gateway refuses a sealed
create for an orchestration model, such as Fusion. An item whose body asks for
such a model or tool, or for web search, fails and is not charged (in a Pool
order, the gateway refuses the whole batch).

While the gateway does not take sealed batches from your account, `Create` says
so: a `SealedBatchError` with the outcome `SealedOutcomeNotTaken` on the first
attempt of the call that seals the body, and `SealedOutcomeUncertain` on any
later attempt and for a stored body, which another instance may have taken
before.

Creating a sealed batch needs Go 1.26 or later (`crypto/hpke`), and a second
module, which verifies the Sigstore signature of the list that a sealing key is
checked against. Import it once, for its effect, in the program that seals, as
you would a database driver:

```sh
go get github.com/Lore-Hex/trusted-router-go/sealed
```

```text
import _ "github.com/Lore-Hex/trusted-router-go/sealed"
```

Without that import `Create` refuses to seal, before anything is fetched,
written or sent, and says which import is missing. Everything else works
without it: reading, waiting for and sending again a sealed job that exists,
and unsealed batches. It is a module of its own because Sigstore's library
needs a newer Go than this one does, and brings many modules that a program
without sealed batches should not have to build.

`client.Batches()` is the batch API, sealed by default. Every batch says how it
is protected, in its `sealed` field:

- `sealed: true`: created sealed; its answers are sealed to the customer. Each
  request is encrypted on your machine to the gateway's sealing key. The checks
  below establish that when the key's attestation token was minted, an enclave
  running an image on the signed custody list held the key's private half. Each
  answer comes back signed by the key's epoch and encrypted to a result key: one
  the SDK makes on your machine, or one you pass in as `ResultKey` and keep
  elsewhere. Its public half goes to the gateway in the batch's header; its
  private half is never sent. The SDK checks results before it shows them.
- `sealed: false`: an unsealed batch (`CreateUnsealed`), encrypted at rest using
  the cloud key service.
- `provider_native: true`: an unsealed batch that was uploaded to a model
  provider as a file to get the provider's batch price. Never set on a sealed
  batch.

**By default, each sealed request goes to a confidential provider.** It runs the
model on verified hardware and keeps nothing. The
[model list](https://trustedrouter.com/models?filter=confidential) shows which
models have one. If none of them can run a request's model, that request's answer
is an error, and nothing is charged for it. For now, Privatemode gets no sealed
request, and NEAR AI gets none for GLM 5.3 Flash.

To allow other providers, set `provider.min_privacy` in the request's body:
`"provider": map[string]any{"min_privacy": "zdr"}` allows any that keeps
nothing, and `"open"` in its place allows any at all. If a request goes to a
provider that is not confidential, that provider sees the request and its
answer, and TrustedRouter may be able to see them through its account with
that provider. An embeddings request may set no other provider preference, and
a sealed Pool order takes none.

```go
job, err := client.Batches().Create(ctx, trustedrouter.SealedBatchRequest{
	Endpoint: "/v1/chat/completions",
	Model:    "meta-llama/llama-3.3-70b-instruct",
	Requests: []trustedrouter.BatchRequest{
		{CustomID: "a", Body: map[string]any{"messages": []map[string]any{{"role": "user", "content": "Say hello."}}}},
	},
	// The job file holds the result key: keep it where your secrets live.
	JobFile: "orders-2026-12.sealed.json",
})
var sealedErr *trustedrouter.SealedBatchError
if errors.As(err, &sealedErr) {
	// Kind and Outcome say what is known. With the kind sealing_key nothing
	// was sealed: Step and Reason name the check of the sealing key.
	fmt.Println(sealedErr.Kind, sealedErr.Outcome, sealedErr.Message)
} else if err == nil {
	// Up to 25 hours for the job, and time to poll.
	if _, err := job.Wait(ctx, 26*time.Hour); err != nil {
		panic(err)
	}
	for result, err := range job.Results(ctx, nil) {
		if err != nil {
			panic(err)
		}
		fmt.Println(result.CustomID, string(result.Response), string(result.Error))
	}
}
```

**The job file is the job.** `Create` writes it, and the sealed body beside it
(`orders-2026-12.sealed.body`), before it sends the batch (only the sealing key
and the evidence for it are fetched earlier); `Batches.Open` loads it later, in
any process, without the network. It holds the result key's private seed in the
clear: whoever has the file can read the answers, and without it nobody can. It
also lists your custom ids in plain text, unless you set `OmitCustomIDs`. The
SDK never prints the seed and never puts it into an error. On Linux and macOS
both files are readable by their owner only (mode 0600); Windows does not keep
that mode, so there keep them in a folder only you can read. If a process ends
while it writes or changes them, or a temporary file cannot be removed, one can
stay beside the two. `.orders-2026-12.sealed.json.<hex>.tmp` can hold all that
the job file holds, the seed too: when you remove a job file to be rid of its
seed, look for such a file as well. A result key kept elsewhere, such as a
hardware key, can be given with `NewExternalResultKey`; the job file then names
it instead.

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

**What is signed, and what is not.** A job counts as accepted once something
that the key's epoch signed for it has verified: its receipt, as a rule, and
where none arrived its final summary or an answer. Before `Results` yields
anything, the summary and the whole set of answers have passed checks 1 to 3:
the signed summary is the one of this batch, there is exactly one answer to
each request, and each answer's signature binds it to its place in this batch.
Opening is check 4 and is made answer by answer, so an answer that does not
open ends the loop after those before it. Where `Results` refuses the set, a
summary or an answer that did verify still counts, and the job file says that
the job was accepted.

While a job runs, the `Status` and the `RequestCounts` that `Refresh` returns
are the gateway's word: they are not signed, and you get them also where the
receipt that came with them did not verify (`ReceiptReason` says why). Once the
job has ended, `Status` is the checked summary's. `RequestCounts` is not signed
then either; `Summary` has the signed counts. An error names the code of an
answer or the status of a batch only when the SDK knows it. Where its `Reason` is
the code of the answer, any other code is `unknown_code`; any other status is
"unknown".

**Save finished results before the deadline.** `Results` yields the answers in
request order. The read window is 28 days, or 25 for a Pool order, and starts at
`ended_at` in the signed final summary. At or after the cutoff, the gateway
returns `410 batch_expired` while the summary is present. Once the summary is
gone, neither status nor results are guaranteed. Each stored object becomes
eligible for removal 30 days after its own write. Removal time can vary. The
gateway serves complete results only and has no owner deletion operation.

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

With a Go older than 1.26 every sealed call returns
`ErrSealedBatchesUnavailable`.

### Sealed Pool orders

With `Pool` terms, a sealed batch is an end-to-end encrypted order in
TrustedRouter's Pool: it waits for capacity at your price, and runs on
confidential providers only. The
[Pool page](https://trustedrouter.com/docs/pool#sealed-pool) has all the terms,
and says what a Pool batch may contain. For a request that it may not contain,
the gateway refuses the whole batch. If the signed detail can be opened, the
error has the outcome `SealedOutcomeRejected` and the request's `Index`. A
result key kept elsewhere has to be passed again for that when `Resend` sends a
stored body.

```go
job, err := client.Batches().Create(ctx, trustedrouter.SealedBatchRequest{
	Endpoint: "/v1/chat/completions", // or /v1/responses, or /v1/messages
	Model:    "professional",         // the grade: advanced, professional or efficient
	Pool:     &trustedrouter.BatchPoolTerms{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel"},
	Requests: []trustedrouter.BatchRequest{{CustomID: "a", Body: map[string]any{
		"messages": []map[string]any{{"role": "user", "content": "hi"}}, "max_tokens": 512}}},
	JobFile: "summary.sealed.json",
})
if err != nil {
	panic(err)
}
ended, err := job.Wait(ctx, 30*time.Hour) // it runs for at most 4 + 25 hours
if err != nil {
	panic(err)
}
fmt.Println(ended.Status, ended.Summary.Usage.CostMicrodollars)
for result, err := range job.Results(ctx, nil) { // each has a Response or an Error
	if err != nil {
		panic(err)
	}
	fmt.Println(result.CustomID, string(result.Response), string(result.Error))
}
```

For now the gateway takes these terms. The SDK sends them as you give them, and
none that you leave empty:

- `MaxPrice` is a percentage from `"0.01%"` to `"10000%"`, with at most two
  decimal places.
- `FinishWithin` is from 60 seconds to three days (`"90s"` or `"3d"`, say), and
  not `"instant"`. It counts from when the order is placed, which can be up to
  an hour after the create.
- `OnDeadline` has to be given, as `"cancel"`. Left empty, it means `"spot"`,
  which a sealed order cannot have. At the deadline the gateway asks for the
  order to be cancelled, and nothing runs at the ordinary price. What was
  matched before the order closed can still run and be charged.
- `MinPrivacy` is `"confidential"`, or left empty.

`Create` refuses terms without a valid form (no `MaxPrice`, say) before anything
is sealed or sent, with the kind `SealedErrorRequest`. A term that the gateway
does not take ends it with the outcome `SealedOutcomeStopped`, and the error's
`Param` names it (`pool.on_deadline`, say). The terms are part of what was
sealed: to change one, create a new batch with a new job file.

When the `Reason` is `sealed_pool_unavailable` and the `Param` is `pool`, the
gateway instance that answered takes no sealed Pool orders from your account
now. If the job file already has an acceptance, `Create` and `Resend` return the
job instead, as they do when the model or a term is refused. If the SDK knows
that the body may have been sent before, the outcome is
`SealedOutcomeUncertain`: the earlier sending may have been accepted, so `Open`
and `Refresh` the job first, once no other call is working on its job file.
(When the `Reason` is `bad_request`, `pool` is about the form of the block.)

The results come all together, once the job has ended. With an active API key,
and unless the sealing key or an answer was lost or the time for reading is
over, `Wait` returns whichever way the order ends, and `Results` has a signed
answer for every request:

- `completed`: every request has its answer, which can still be an error.
- `expired`: when the job was ended, at least one request had no kept answer.
  Each of these gets the error `batch_item_not_run`. A request that was never
  matched is not charged. In rare cases a request ran and was charged, and its
  answer was lost: a charge can then be given back (below).
- `failed`: the gateway recorded a refusal, and every request gets the code of
  that refusal: `pool_insufficient_balance` if it was for too little credit,
  `key_window_limit_exceeded` if it was for a daily, weekly or monthly limit of
  the key, `key_limit_exceeded` if it was for the key's total limit, and
  `pool_key_capped` if Pool could not hold orders against the key's limits at
  that time. `Create` checks none of these. The daily, weekly and monthly limits
  are checked before the total one, so you get their code even if the hold
  (below) is above what is left of both. If the gateway first records that the
  time to place the order is over (one hour from the create, or `FinishWithin`
  if that is shorter), the job ends as `expired`. None of this costs anything.

An order runs for at most `FinishWithin` and 25 hours, counted from the create.
The summary normally comes right after the order's end, and later if the gateway
was interrupted. When `Wait` runs out of time, call it again on the same job.

To try again, seal only the requests that you still need, as a new batch with a
new job file. What was charged already can be charged again.

The worst case at your `MaxPrice` is held from your credits when the order is
placed. You are charged for the tokens that ran, at the price of the round that
ran them, and the rest of the hold is released when the order is final. A
request can run a second time, when the gateway was interrupted before it
recorded the first answer: nothing is charged for that first run. The summary's
`CostMicrodollars` is what the job had recorded as settled. In the rare case that
the confirmation of a settlement never reached the job, you were charged more
than it says.

Disabling the API key does not cancel an order, but `Refresh`, `Wait` and
`Results` can then fail.

[What stays visible](https://trustedrouter.com/docs/batch#sealed-batches) to
TrustedRouter is as for every sealed batch. Besides that, the exchange, which
matches the orders, sees the grade, your `MaxPrice` and `FinishWithin`, and for
each request the length of its body in bytes and its output cap. It never sees
the requests. For now, Privatemode gets none.

Save the results early. Reading ends 25 days after `ended_at`, and `ended_at`
can lie before you could first read them.

Within a year after the create, the workspace's owner can ask support to give a
charge back as credit, which comes once the order is final. If a request that
was charged has an error as its answer, send the batch ID and the `Index` of
every request whose answer is an error. Pool does not charge each request by
itself, so the amount is agreed with you. If the results could not be read in
the time for reading, because the sealing key was lost, an answer is gone for
good, or the results came only when that time was over, the batch ID is enough,
and the whole charge is given back. One read that broke off does not show that
an answer is gone. Never send the job file, a key or any content.

### What `Create` checks before it seals

`Create` gets the sealing key from the API host and checks it before it seals
anything:

1. The answer of `GET /sealing-key`, read as it arrives: at most 2 MiB as sent
   and 1 MiB once decoded. The `GET` asks only for the codings this check reads
   (identity, gzip or deflate). A status other than 200 is refused with its
   number alone.
2. The attestation token, with Google's key set, fetched from Google.
3. The token's binding of the key document: its nonce is the binding of the
   document's exact bytes.
4. A custody list. Both trust hosts (`trust.trustedrouter.com` and its mirror
   `trust.quill.lorehex.co`) are asked for their list and its Sigstore bundle.
   At least one host's list must verify against that same host's bundle, and
   the newest list that verifies and is within its times is used. Every list
   that verifies and meets the rules that no reading of the clock changes is
   kept for the decision below.
5. The list authorizes the image that the token attests.
6. The epoch's seal window, with a minute to spare.

Together, checks 3 and 5 establish that when the token was minted, an enclave
running an image on the list held the key's private half.

`Create` prepares what can wait before the `GET`: it makes the batch's seal ID
and the result key (or takes the one you pass in) and serializes the requests.
Once the checks pass, it decides once more, at a fresh reading of the clock, and
encapsulates to the epoch's key in the same hold of a lock, with nothing that
can wait in between. The token and the list must still be within their times.
The list must still be the newest of those the check kept that are within their
times then (a list issued more than 5 minutes ahead of the check's clock can be
within its times by the decision), and the newest this process has accepted; the
Sigstore root that verified it must still be the one in use. The seal window
must still have its minute to spare. Once the encapsulation returns, the clock
is read again and the same rules are applied once more. If a rule fails, the SDK
discards the encapsulation. A refusal at either decision that fresh evidence can
change makes the SDK repeat the key step once, from the `GET`. Conflicting
custody lists with the same issue time end the call immediately, as do a key
that cannot be sealed to and the end of your context. When the decision stands,
the SDK releases the lock, seals the requests and writes the files. It makes no
further checks of the evidence for that seal.

What a process saw of the custody lists holds for all of its clients for as long
as it runs: it never goes back to an older list.

The Sigstore root comes from Sigstore's own update repository, by the rules of
The Update Framework, starting from the framework's root that the second module
builds in. A refresh is due 12 hours after one that succeeded, or 10 minutes
after one that failed, and runs at the next check once it is due; it has 30
seconds in all. One that your context ended stays due. Until a refresh succeeds,
the root packaged with the module is used. Nothing of it is kept on disk. When a
list does not verify under a root that may be outdated, the refusal says so.

Google's key set, the trust hosts' lists and bundles and the update of the
Sigstore root are fetched over a transport of the SDK's own, never through
`Options.HTTPClient`. It follows no redirect, takes no proxy from the
environment, sends no credential or cookie, and opens a new connection for each
fetch. A fetch has 10 seconds in all, from the name lookup to the end of the
body, and its connection ends with it. It trusts the certificate authorities of
the operating system, and never those that `SSL_CERT_FILE` or `SSL_CERT_DIR`
name: on macOS and Windows a program built with Go 1.27 or later, which would
take them from there, refuses at check 2 while either is set.

The `GET /sealing-key` goes through `Options.HTTPClient`, as the client's other
calls do, and through the proxy which that client uses. The SDK gives it no
credential: not your API key, no cookie, no `Authorization`,
`Proxy-Authorization` or `X-Api-Key` from your default headers, and not the user
and password of a base URL that has them. It leaves out
`X-TrustedRouter-Workspace`, `Idempotency-Key` and `X-TR-Client` too, and sets
`User-Agent` and `Accept-Encoding` itself. Your other default headers go with
the request. A `RoundTripper` that you supply runs after the SDK and can still
change it.

The context you pass to `Create` ends every wait of the SDK's own. The SDK also
hands it to a transport that you supply, with the request; that transport, and
the response body it returns, have to heed it.

When a check does not pass, or cannot be made, `Create` returns a
`SealedBatchError` of the kind `SealedErrorSealingKey`, whose `Step` and
`Reason` name the check. It has then sealed nothing, leaves no file behind and
has sent no batch.

### Unsealed batches

Unsealed batches work with every Go. They are encrypted at rest using the cloud
key service, and their answers are not sealed to you:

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

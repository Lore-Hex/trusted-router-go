# Changelog

## 0.9.3

- `Messages` and `Responses` wait up to an hour for their answer. They gave up after
  two minutes, though the gateway allows an answer an hour, and nothing of it arrives
  before it is complete. The limit is for each attempt. An `Options.Timeout` or
  `CallOptions.Timeout` that you give counts as before, and so does the `Timeout` of
  an `HTTPClient` that you pass in, for the calls that go over it: with a
  `GatewayPolicy`, inference never did. Every other call keeps its limit;
  `ChatCompletions` and `Fusion` read a stream, so a long answer never needed more
  there. The new `DefaultAnswerTimeout` is the hour.

## 0.9.2

- The README calls sealed batches and sealed Pool orders end-to-end encrypted. In a
  sealed batch created from 2026-12-27T00:00:00Z on, a request goes to a confidential
  provider unless its body names a lower privacy level; the README says how. The
  gateway does this, so it holds for every version of this SDK.
- The README's example of a sealed batch names a model that has a confidential
  provider.

## 0.9.1

- Encrypted (sealed) batches and sealed Pool orders are no longer a preview.
- The errors for a create that the gateway does not take (`Reason`
  `sealed_batches_not_taken`) say that it takes no sealed batches "from this
  account". They said "yet".
- The README says which code a sealed Pool order gets that is refused for a daily,
  weekly or monthly limit of the key: `key_window_limit_exceeded`.

## 0.9.0

- Sealed Pool orders are part of the preview: `Create` with `Pool` terms, on
  `/v1/chat/completions`, `/v1/responses` and `/v1/messages`, with a grade as the
  model. For now a sealed order takes a `FinishWithin` from 60 seconds to three
  days, `OnDeadline` `"cancel"`, which has to be given, and confidential
  providers only. Its results can be read for 25 days after `ended_at`, those of
  the other sealed batches for 28. The README says how such an order ends, what
  it costs and what stays visible. When the gateway does not take the model or a
  term, the error names it in the new `Param` and says what it may be. When the
  gateway takes no sealed Pool orders from the account now, that is no word on an
  earlier sending of the same body, and the error says so.
- The errors that report `410 batch_expired` for a Pool order say that reading
  ends 25 days after `ended_at`. They said 28, which is right for the other
  sealed batches.
- An error of a sealed batch names only the codes and the statuses that the SDK
  knows, because nobody signs them. Where its `Reason` is the code of an answer,
  any other code is `unknown_code`; any other status is "unknown".
- The shared vectors have two Pool jobs that the gateway's own code made.

## 0.8.0

- Support the `verified` privacy floor with data collection denied. The existing `confidential` spelling remains available.

- Batches, sealed by default (a preview): `client.Batches()` creates, reads
  and waits for batches. `Create` seals every request on this machine to the
  gateway's attested sealing key, writes the sealed job file and the sealed body
  before the batch is sent, and never seals the same requests again by itself. A
  job counts as accepted once its receipt, its final summary or an answer has
  verified, each of which the key's epoch signs. `Results` checks the summary,
  that the set of answers is whole, and every answer's signature before it
  yields one, and opens each in its turn; a summary or an answer that verified
  counts as acceptance also where it refuses the set. The status and the counts
  of a job that is running are not signed. `Resend`, `Open`, `Refresh` and
  `Wait` carry a job on from its file; a refusal, a validation error and an
  unknown-field answer are each reported plainly. Sealed batches need Go 1.26
  or later (`crypto/hpke`); with an older Go every sealed call returns
  `ErrSealedBatchesUnavailable`. `CreateUnsealed` and `RetrieveUnsealed` are
  today's unsealed batches, with every Go. `PartialResults`, `Delete` and
  `DeleteUnsealed` are kept for compatibility only: the preview serves complete
  results only, and the gateway has no route that deletes a batch.
- `Create` makes all six checks of the sealing key before it seals: the
  answer's form and limits, the attestation token with Google's key set, the
  token's binding of the key document, the signed custody list (both trust hosts
  are asked, and each host's list is verified with that host's own Sigstore
  bundle), the attested image on that list, and the epoch's seal window. It
  decides once more at a fresh reading of the clock, in one hold of a lock with
  the encapsulation, and a process never goes back to an older list than one it
  accepted. The evidence from Google, the trust hosts and Sigstore is fetched
  over a transport of the SDK's own: https only, no redirect, no proxy and no
  certificate authority from the environment, 10 seconds per fetch, and no
  credential. The key itself is fetched through the client's own HTTP client,
  to which the SDK gives no credential for it. Unless every check passes nothing
  is sealed, written or sent.
- The new module `github.com/Lore-Hex/trusted-router-go/sealed` verifies the
  Sigstore bundle of the custody list. A program that creates sealed batches
  imports it for its effect, as it would a database driver; without it `Create`
  refuses at check 4 (`sigstore_missing`) before anything is fetched. It needs
  Go 1.26 and brings Sigstore's library, which this module does not.
- The sealed batch formats are a port of the gateway's own, checked against
  the shared vectors, which `scripts/sync-sealed-vectors` copies from a
  commit of the gateway repository and records. CI runs them on Go 1.26.

## 0.7.0

- Add opt-in Azure SEV-SNP verification on the TLS connection used for
  inference. Callers supply the reviewed regional policy, launch measurement
  and firmware floors. A missing or invalid raw report fails closed before
  credentials or prompts are sent; this does not attest the provider's GPU.

## 0.6.0

- Private inference now requires a non-debug image-pinned gateway policy. On GCP,
  the chat request uses the TLS connection whose exporter was attested; failed
  verification sends neither credentials nor prompts. Other planes fail closed.

## 0.5.0 — 2026-09-20

- Offline signed inference receipt verification: `VerifyReceipt` accepts a
  compact or flattened JWS and fails closed with typed errors — structure
  (duplicate JSON members rejected at the token level), header, Ed25519
  signature via `crypto/ed25519` (no new dependencies), `rv`/`iat`, nonce,
  tee-verified claims, and both captured-stream hash domains.
  `ReceiptCapture` preserves exact wire bytes from a streaming response. GCP
  attestation chains verify through the existing verifier with the
  receipt-key commitment checked by set membership; other kinds return a
  typed unsupported error rather than skipping. The enclave-generated parity
  fixtures are byte-identical across all six SDKs.
- Receipt-key attestation binding mode: compact receipts verify fully when
  the caller supplies the attestation document pinned by `att_sha256` (the
  `Attestation` option); the live-gateway path is unchanged.
- **Receipt verification fails closed by default**: request and response
  bindings are required unless explicitly disabled, the issuer must be pinned
  to a canonical HTTPS origin, and the receipt's `iss` is never followed.
- Boundary audit: unchecked type assertions and nil dereferences on decoded
  JSON now return a typed `ResponseShapeError` instead of panicking. The
  `/auth/keys` exchange requires only `key` and passes unknown fields
  through; `/auth/userinfo` accepts the legacy null subject, so
  `UserInfoData.Sub` is now `*string`. Header handling goes through
  `net/http.Header` canonical access with repeated values preserved.
- Consumer DX: the module ZIP drops development files (87 → 33 files) with a
  listing gate; every exported symbol is documented; all README examples
  compile as `Example*` tests (one pointer example was wrong and is fixed);
  the `trustedrouter` CLI is covered by 42 cases.
- Internal: golangci-lint v2 (errcheck, staticcheck, forcetypeassert,
  errorlint, bodyclose, noctx, nilerr, unconvert, gosec), a shared cross-SDK
  auth wire fixture, and a fails-without-fix mutation gate in CI.

## 0.4.0 — 2026-08-22

- Added the `/v1/client-events` beacon channel (client telemetry contract v1
  §4, §5, §6.2–§6.4), completing the telemetry work begun in 0.3.0. A
  telemetry reporter batches sampled request events and exact per-minute
  counters and posts them with its own HTTP client — never the caller's and
  never the inference transport. Buffers are bounded and drop the oldest
  success first; counter keys fold (error class, then endpoint, then an
  existing key) rather than growing without limit; batches are trimmed to the
  byte cap. The server's response governs the client: a volume-reducing
  policy is honoured, 400/401/403/404/410 disables the reporter for the
  process, 413 drops the batch, and backoff runs 60s to 10min honouring
  `Retry-After`. New sample-rate option (default 0.01) and a bounded final
  flush on close.
- The opt-out precedence from 0.3.0 governs both channels unchanged, prompt
  and completion content is never recorded, and telemetry can never fail a
  request.

## 0.3.0 — 2026-08-21

- Send the `x-tr-client` client-observed reliability telemetry header (contract v1, header channel only). Content-free by construction — closed enums and bounded integers — never sent to custom base URLs or on control-plane calls, and disabled by `Telemetry: false` (new `Options.Telemetry *bool`), `TRUSTEDROUTER_TELEMETRY=0`, or `DO_NOT_TRACK=1`. Opting out does not change the User-Agent.
- **User-Agent format changed** (visible on the wire). The trailing OS token is gone: the header is now `trusted-router-go/SEMVER go/RUNTIME` (for example `trusted-router-go/0.3.0 go/go1.23.4`) where it was `trusted-router-go/SEMVER go/RUNTIME GOOS` (`trusted-router-go/0.2.0 go/go1.23.4 darwin`). The old shape did not parse under the telemetry contract's §3.1 grammar, which the enclave derives the SDK identity from; anything matching on the old shape needs updating. A runtime token outside the §5.1 grammar is omitted rather than sent.
- Harden the `x-tr-client` channel after the cross-SDK independent review round: proxy failures classify as `proxy_error` ahead of the DNS/refused checks, so a broken local proxy never counts against TrustedRouter's availability; TLS handshake timeouts classify as `connect_timeout`; `ErrSchemeMismatch` and http2 stream resets are classified instead of reported as `unknown`; classification walks a bounded six-link error chain instead of `errors.Is`/`errors.As`, so a caller-injected error with a cyclic `Unwrap` can no longer hang the engine; every recorder callback is recover-guarded, so a hostile error value from an injected `http.Client` costs a telemetry record, never the request; telemetry names hosts from its own fixed list rather than the mutable `AliasAPIBaseURLs`; attempt numbers stay honest across a dropped record; the header name is reserved on every path (caller-supplied values are stripped, including on opt-out, custom bases, and control-plane calls); an out-of-vocabulary previous outcome maps to `po=none;pc=none`; recorder state is bounded.
- Fail over to the alias domains. New `AliasAPIBaseURLs` (`api.allyrouter.com`, `api.uptimerouter.com`) are exact aliases of the primary on separate domains and DNS providers; the client walks them after `DefaultAPIBaseURL` on connection failures and on 502/503/504, while a 500 is retried on the same host. Previously the candidate list held one entry and the request loop never advanced. Aliases apply only to the default base URL; a custom `Options.BaseURL` is never rewritten.
- Honor the gateway's `x-should-retry` label, so a 5xx the gateway marks as not-to-be-re-sent is not re-sent; parse `retry-after-ms` (wins over `Retry-After` when both are present). `Options.RegionalFailover` now governs only where a retry goes: a pinned client (`RegionalFailover: false`) still retries on its own host, where it previously stopped retrying 502/503/504 and transport failures altogether.
- Stream opens gain the buffered path's full retry semantics — candidate walk, `x-should-retry`, `Retry-After`, and pinned in-place retries — instead of the old separate loop. Internally the package was restructured along the cross-SDK layer stack (one engine loop in `transport.go`); no public API or import path changed.
- Retry only when replay is safe. A transport error may occur after a server accepted the body, and a retryable response (429, 5xx, or an `x-should-retry: true` label) means one may have processed it, so a retry or host move in either case now requires a replay-safe method (GET, HEAD, OPTIONS, TRACE) or an idempotency key. The high-level endpoints mint one key per logical call and keep retrying with it; a `Request`/`RawRequest` with any other method and no `CallOptions.IdempotencyKey` is no longer re-sent after a transport error or a retryable response. Generated keys stay unique even if `rand.Reader` fails.
- Bound `Retry-After` with the new `MaxRetryAfterSeconds` (60 s), matching the other SDKs. `strconv.ParseFloat` accepts `inf` and hex floats and the float-to-`time.Duration` conversion saturates, so `Retry-After: inf` produced a 292-year timer with no error to notice.
- Attestation fails closed on a policy that pins no image identity. New `AttestationPolicy.PinsImageIdentity()`; both `PolicyFromTrustRelease` and `VerifyGatewayAttestation` now refuse such a policy, where an empty accepted set previously skipped both image checks. Accept the published rollout pins: `TrustRelease.AcceptedImageReferences`/`AcceptedImageDigests` and `AttestationPolicy.ExpectedImageReferences`/`ExpectedImageDigests` permit a published transition set during staged rollouts.
- Never follow redirects. API requests hand the 3xx back to the retry engine instead of replaying prompt bodies and SDK headers to a `Location` on another origin; a supplied `http.Client` is shallow-cloned with only `CheckRedirect` overridden, never mutated. Standalone trust-release, JWKS, and OAuth metadata retrieval is credential-free: a fresh private client when none is supplied, never `http.DefaultClient`, no redirects, the supplied cookie jar ignored, credential-shaped default headers stripped. An empty `APIKey` override really suppresses `Authorization` (notably for OAuth). A custom `RoundTripper` remains an explicit caller-owned boundary that runs after the SDK's final header scrub.
- SSE streams fail loudly. Chat and Responses streams that end before `[DONE]` or their terminal event now yield `SSE stream ended before a terminal event`, and a malformed JSON data frame yields `invalid SSE JSON` instead of being skipped. Chat streams additionally reject a non-object data frame (`chat SSE data must be a JSON object`), which 0.2.0 silently skipped, and surface an in-stream `error` payload as an error. Responses streams keep delivering non-object JSON frames as `{"event", "data"}`, as before.
- `CollectCompletion` reconstructs every indexed choice from streamed chunks — previously it read only `Choices[0]` — and preserves the streamed message-, choice-, and completion-level extra fields (reasoning, logprobs, and other provider metadata), tool calls by index, and usage in the rebuilt `ChatCompletion`.
- Bound and harden the transport-error message. The typed SDK error is now capped at 2048 bytes in total (prefix included) and cuts on a rune boundary, so one pathological transport error value cannot balloon or mangle it. Flattening a caller-injected error value can also no longer take the process down: rendering still goes through fmt with the same `%s` verb as before — so an error's own `fmt.Formatter` keeps rendering, and redacting, exactly as it did — and a recover guard now covers the one shape fmt re-panics on, an `Error()` that panics with a value whose `Error()` panics in turn, which reaches the SDK unwrapped on the mid-stream body path. A plainly panicking `Error()` was already survivable through fmt and still renders fmt's `%!s(PANIC=...)` marker, now bounded.
- Add `SECURITY.md` (GitHub private vulnerability reporting, acknowledgement within 72 hours, no email intake) and `CODEOWNERS`. Pull requests are now gated by the cross-SDK conformance harness in addition to gofmt, go vet, `go mod tidy -diff`, `go test -race`, and staticcheck.

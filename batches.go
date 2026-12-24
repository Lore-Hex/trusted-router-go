package trustedrouter

// batches.go is the BATCH API: sealed batches by default, unsealed on request
// (a preview). The types and the calls are the same with every Go; sealing
// needs Go 1.26's crypto/hpke, so the sealed calls are carried out in
// batches_sealed.go, which only Go 1.26 and later build, and a build with an
// older Go refuses them with ErrSealedBatchesUnavailable
// (batches_unavailable.go). The unsealed calls are plain HTTP and work with
// every Go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"strings"
	"time"
)

// The batch API's routes, at the API host's root (not under /v1).
const (
	batchesPath    = "/api/beta/batches"
	sealingKeyPath = "/sealing-key"
)

// DefaultSealedCreateTimeout bounds how long Create and Resend send a create
// whose outcome is not known again, the same bytes, before they give up and
// report it as uncertain.
const DefaultSealedCreateTimeout = 300 * time.Second

// DefaultSealedReadTimeout bounds retries of read operations.
const DefaultSealedReadTimeout = 60 * time.Second

// The states of a sealed job file.
const (
	// SealedStateSealed: the create was sealed and its job file written; no
	// answer that the epoch signed for this batch has verified yet.
	SealedStateSealed = "sealed"
	// SealedStateAccepted: something that the epoch signed for this batch
	// has verified (its receipt, its final summary or an answer).
	SealedStateAccepted = "accepted"
	// SealedStateRefused: an instance that holds the sealing key refused the
	// body under its signature, and a read of the batch by its id found
	// nothing that the epoch signed. It is not the last word: the batch may
	// exist all the same, and a later read that finds it makes the job
	// accepted.
	SealedStateRefused = "refused"
)

// ErrSealedBatchesUnavailable is returned by every sealed batch call in a
// build with a Go older than 1.26, which has no crypto/hpke to seal with.
// Unsealed batches (Batches.CreateUnsealed) work with every Go.
var ErrSealedBatchesUnavailable = errors.New("trustedrouter: sealed batches need Go 1.26 or later (crypto/hpke); this build cannot seal or open them. CreateUnsealed makes an unsealed batch")

// Batches is the batch API: sealed by default (a preview), unsealed with
// CreateUnsealed. The preview covers the gateway's four batch endpoints, and
// sealed Pool orders (SealedBatchRequest.Pool) on all of them but
// /v1/embeddings.
//
// A sealed batch is encrypted on this machine, request by request, to the
// gateway's sealing key. The checks that Create makes before it seals establish
// that when the key's attestation token was minted, an enclave running an image
// on the signed custody list held the key's private half. Each answer comes
// back sealed to a result key that this client made and never sends, and signed
// by the key's epoch. The SDK checks results before it shows them; the status
// and the counts of a job that is running are not signed. An unsealed batch is
// encrypted at rest using the cloud key service. A batch says which it is in
// its sealed field.
// The provider_native field marks an unsealed batch uploaded to a model
// provider as a file for the provider's batch price. A sealed batch is
// never uploaded this way.
//
// A program that creates sealed batches imports a second module for its
// effect, as it would a database driver:
//
//	import _ "github.com/Lore-Hex/trusted-router-go/sealed"
//
// It verifies the Sigstore signature of the custody list. Without it Create
// refuses to seal and says so, before anything is fetched, written or sent;
// every other call works. While the gateway does not take sealed creates from
// the account, it answers one as an unknown field, which Create reports
// plainly.
type Batches struct {
	client  *Client
	runtime *sealedRuntime
}

// Batches returns the client's batch API.
func (c *Client) Batches() *Batches {
	return &Batches{client: c}
}

// BatchRequest is one request of a batch, the item of today's create:
// {"custom_id":..,"body":{..}}. Body is marshaled as JSON and has to be a JSON
// object.
type BatchRequest struct {
	// CustomID names the request; its answer carries it back.
	CustomID string `json:"custom_id"`
	// Body is the request's body for the batch's endpoint.
	Body any `json:"body"`
}

// BatchPoolTerms are the terms of a Pool batch, an order in TrustedRouter's
// Pool. They are sent as they are given. For now the gateway takes less for a
// sealed order than for an unsealed one: each field says what.
type BatchPoolTerms struct {
	// MaxPrice is the price limit, for example "50%".
	MaxPrice string `json:"max_price"`
	// FinishWithin is the order's lifetime, for example "2d" or "instant".
	// For a sealed order it is from 60 seconds to three days, and not
	// "instant".
	FinishWithin string `json:"finish_within"`
	// OnDeadline is what happens at the deadline; empty means "spot". A sealed
	// order cannot have that: its OnDeadline has to be given, as "cancel".
	OnDeadline string `json:"on_deadline,omitempty"`
	// MinPrivacy is the least privacy accepted; empty means "confidential". A
	// sealed order takes nothing else.
	MinPrivacy string `json:"min_privacy,omitempty"`
}

// SealedBatchRequest is a new sealed batch for Batches.Create.
type SealedBatchRequest struct {
	// Endpoint is the endpoint every request goes to, for example
	// "/v1/chat/completions".
	Endpoint string
	// Model is the model of every request.
	Model string
	// Requests are the requests, sealed one after another in this order.
	Requests []BatchRequest
	// JobFile is where the sealed job file is written, before anything is
	// sent; the sealed body goes beside it (its name with .body for .json).
	// Neither may exist yet. The job file holds the result key's private
	// seed in the clear: keep it where your secrets live.
	JobFile string
	// Pool makes the batch an order in the Pool; nil for a managed batch. The
	// Model of an order is a grade ("professional", say), and its Endpoint is
	// any of the four but "/v1/embeddings". BatchPoolTerms says which terms a
	// sealed order can have. Terms without a valid form are refused before
	// anything is sealed or sent. A term that the gateway does not take ends
	// Create with the outcome SealedOutcomeStopped, and Param names it.
	Pool *BatchPoolTerms
	// OmitCustomIDs leaves the list of custom ids, the one piece of request
	// content the job file holds, out of it.
	OmitCustomIDs bool
	// ResultKey is a result key whose private half the caller keeps
	// elsewhere; nil makes a new one whose seed the job file keeps.
	ResultKey *ExternalResultKey
	// Replaces names the job file of a batch whose requests these are,
	// sealed again on the caller's word. A second batch may then run and be
	// charged beside the first; the new job file names the one it replaces,
	// and Refresh and Wait keep looking for it. A job known to be accepted
	// cannot be replaced.
	Replaces string
	// Timeout bounds how long a create whose outcome is not known is sent
	// again; zero means DefaultSealedCreateTimeout.
	Timeout time.Duration
}

// SealedSendOptions configures Batches.Resend.
type SealedSendOptions struct {
	// ResultKey is the job's result key when its private half is kept
	// elsewhere; it opens a validation error's detail.
	ResultKey *ExternalResultKey
	// Timeout bounds how long the stored body is sent again; zero means
	// DefaultSealedCreateTimeout.
	Timeout time.Duration
}

// SealedOpenOptions configures Batches.Open.
type SealedOpenOptions struct {
	// ResultKey is the job's result key when its private half is kept
	// elsewhere (the job file names it under external).
	ResultKey *ExternalResultKey
}

// SealedReadOptions configures the reads of a sealed job.
type SealedReadOptions struct {
	// Timeout bounds how long a read is tried again on answers that say
	// another try may do better; zero means DefaultSealedReadTimeout.
	Timeout time.Duration
}

// ExternalResultKey is a result key whose private half the caller keeps
// elsewhere, for instance in a hardware key store. Make one with
// NewExternalResultKey (Go 1.26 and later); the job file then names it and
// holds no private seed, and the SDK asks the key for each opening.
type ExternalResultKey struct {
	name string
	key  any
}

// Name returns the name the job file keeps for the key.
func (k *ExternalResultKey) Name() string {
	if k == nil {
		return ""
	}
	return k.name
}

// SealedBatchJob is a sealed batch, by its job file. Batches.Create and
// Batches.Open return one; its calls read the job file as it is each time.
type SealedBatchJob struct {
	// ID is the batch id, the hash of the header and the encapsulation.
	ID string
	// JobFile is where the job is kept.
	JobFile string
	// Suite is the HPKE suite the create was sealed with.
	Suite string
	// ResultSuite is the result key's HPKE suite.
	ResultSuite string

	openedID  string
	client    *Client
	resultKey *ExternalResultKey
	runtime   *sealedRuntime
}

// SealedBatchStatus is what a read of a sealed job found.
type SealedBatchStatus struct {
	// ID is the batch id.
	ID string
	// State is the job file's state after the read: sealed, accepted or
	// refused.
	State string
	// Status is the gateway's status of the batch, which is not signed, or
	// the summary's once it has ended; empty when the answer gave none.
	Status string
	// Ended reports that the job has ended: its final summary verified.
	Ended bool
	// RequestCounts are the counts the gateway answered, as it gave them.
	// They are not signed; the counts in Summary are.
	RequestCounts map[string]any
	// Summary is the final summary, after it verified; nil until the job
	// has ended.
	Summary *SealedBatchSummary
	// ReceiptVerified reports that the read of a running job carried a
	// receipt that verified.
	ReceiptVerified bool
	// ReceiptReason describes a supplied running receipt that failed
	// verification. It is empty when no receipt was given or it verified.
	ReceiptReason string
	// Replaced is what a read found of the batch this job replaces, for a
	// job made by sealing the requests of another job again; nil otherwise.
	Replaced *ReplacedBatch
	// RetryAfter is the pause the gateway suggested, when it gave one.
	RetryAfter time.Duration
}

// SealedBatchSummary is a sealed job's final summary, after its check.
type SealedBatchSummary struct {
	// Status is completed, expired, cancelled or failed.
	Status string
	// Count is the number of requests.
	Count int64
	// Completed and Failed count the answers by their states.
	Completed, Failed int64
	// CreatedAt, FinalizedAt and EndedAt are Unix times. EndedAt starts
	// the read window for finished results: 28 days, or 25 for a Pool order.
	CreatedAt, FinalizedAt, EndedAt int64
	// Usage is what the job used.
	Usage SealedBatchUsage
}

// SealedBatchUsage is what a sealed job's summary says it used.
type SealedBatchUsage struct {
	// PromptTokens and CompletionTokens are the job's token totals.
	PromptTokens, CompletionTokens int64
	// CostMicrodollars is the job's cost. For a Pool order it is what the job
	// had recorded as settled: the charge is higher in the rare case that the
	// confirmation of a settlement never reached the job.
	CostMicrodollars int64
	// IsBYOK reports that the job ran on the customer's own provider keys.
	IsBYOK bool
}

// ReplacedBatch is what a read found of the batch a job replaces: whether
// something that its epoch signed for it verified (its receipt, a final
// summary or an answer), with the replaced job's own key.
type ReplacedBatch struct {
	// BatchID is the replaced batch's id.
	BatchID string
	// JobFile is the replaced job's file, by the name the caller gave.
	JobFile string
	// Accepted reports that the replaced batch was accepted after all.
	Accepted bool
	// JobFileFound reports that the replaced job's file is still there; it
	// alone opens that batch's answers.
	JobFileFound bool
	// Evidence is what verified: receipt, summary or answer; empty when
	// nothing did.
	Evidence string
}

// SealedBatchResult is one answer of a sealed batch, verified and opened.
type SealedBatchResult struct {
	// Index is the request's position.
	Index int64
	// CustomID is the request's custom id, as the answer carries it.
	CustomID string
	// Response and Error are those of today's result object, as JSON; nil
	// when the answer has none.
	Response, Error json.RawMessage
	// Run is the Pool run whose answer this is; empty for a managed batch.
	Run string
	// Plaintext is the answer as it opened.
	Plaintext []byte
	// Partial is retained for compatibility. The preview serves whole jobs only.
	Partial bool
}

// The kinds of SealedBatchError.
const (
	// SealedErrorSealingKey: the sealing key could not be got or checked,
	// so nothing was sealed. Step is the step of the check (1 to 6), and
	// Reason names its rule: sigstore_missing, for one, for a program built
	// without the module that Batches names.
	SealedErrorSealingKey = "sealing_key"
	// SealedErrorJobFile: a job file that is not in its form, does not hold
	// together, or cannot be written.
	SealedErrorJobFile = "job_file"
	// SealedErrorRequest: the requests or the arguments cannot be sealed.
	SealedErrorRequest = "request"
	// SealedErrorCheck: one of the client's checks refused what came back.
	// Check is its number in "What the client checks" (1 to 4).
	SealedErrorCheck = "check"
	// SealedErrorCreate: a create that did not end accepted. Outcome says
	// what is known.
	SealedErrorCreate = "create"
	// SealedErrorRead: a read, a wait, results or a delete that did not give
	// what was asked for. Outcome says what happened.
	SealedErrorRead = "read"
)

// The outcomes of a SealedBatchError of the kind create.
const (
	// SealedOutcomeUncertain: the outcome is not known; the batch may exist
	// and may be running.
	SealedOutcomeUncertain = "uncertain"
	// SealedOutcomeRefused: an instance that holds the key refused the body
	// under its signature, and a read found nothing the epoch signed. The
	// batch may exist all the same.
	SealedOutcomeRefused = "refused"
	// SealedOutcomeRejected: the gateway found a request not valid, under
	// the epoch's signature: RequestIndex, Rule and DetailMessage say which
	// and why.
	SealedOutcomeRejected = "rejected"
	// SealedOutcomeUnchecked: the gateway said a request was not valid, and
	// its answer could not be checked.
	SealedOutcomeUnchecked = "unchecked"
	// SealedOutcomeNotTaken: the gateway does not take sealed batches yet;
	// it answered the create's seal block as an unknown field.
	SealedOutcomeNotTaken = "not_taken"
	// SealedOutcomeGone reports HTTP 410 on create. See Reason for the code.
	SealedOutcomeGone = "gone"
	// SealedOutcomeStopped: the gateway said no, and the SDK does not send
	// again by itself. The message says whether the same bytes can go later,
	// once something is put right.
	SealedOutcomeStopped = "stopped"
)

// The outcomes of a SealedBatchError of the kind read.
const (
	// SealedOutcomeDeleted is retained for compatibility with batch_deleted.
	SealedOutcomeDeleted = "deleted"
	// SealedOutcomeExpired means that the time for reading is over: it ends
	// 28 days after ended_at, or 25 for a Pool order. The status "expired"
	// says how a job ended, and does not by itself end the time for reading.
	SealedOutcomeExpired = "expired"
	// SealedOutcomeKeyLost means the gateway reported a lost sealing key.
	// Keep the local files private and contact support with the batch ID for a refund.
	SealedOutcomeKeyLost = "key_lost"
	// SealedOutcomeNotFound: the gateway says it has no such batch. A 404 is
	// not signed; ProofOfAcceptance says whether the job file holds proof
	// that the batch was accepted.
	SealedOutcomeNotFound = "not_found"
	// SealedOutcomeNotFinished: the job has not ended.
	SealedOutcomeNotFinished = "not_finished"
	// SealedOutcomeNotDeleted: nothing was deleted.
	SealedOutcomeNotDeleted = "not_deleted"
	// SealedOutcomeFormatOld: the batch is older than deleting and is
	// removed by age.
	SealedOutcomeFormatOld = "format_old"
	// SealedOutcomeUnavailable: no usable answer in the time allowed.
	SealedOutcomeUnavailable = "unavailable"
	// SealedOutcomeTimeout: the job had not ended when the time allowed was
	// over.
	SealedOutcomeTimeout = "timeout"
	// SealedOutcomeNotPartial: the job ended with its summary; Results gives
	// its whole set of answers.
	SealedOutcomeNotPartial = "not_partial"
)

// SealedBatchError is the error of a sealed batch call that did not do what
// was asked. Its message is in plain words; it never holds key material, a
// request or an answer. Kind says what failed, Outcome (for a create or a
// read) what is known, and Reason is a short stable word for the rule or the
// answer that stopped the call.
type SealedBatchError struct {
	// Kind is one of the SealedError constants.
	Kind string
	// Outcome is, for a create or a read, one of the SealedOutcome
	// constants.
	Outcome string
	// Reason is a short stable word for the rule or the answer. Where it is the
	// code that the gateway gave, it is one that the SDK knows, or
	// "unknown_code" for any other.
	Reason string
	// Param is, for a create that the gateway said no to, what the answer was
	// about, when it named the "model", the "pool" or one of its terms
	// ("pool.on_deadline", say).
	Param string
	// Message says what happened, in plain words.
	Message string
	// StatusCode is the HTTP status of the answer concerned, 0 when none.
	StatusCode int
	// JobFile is the job file concerned, when there is one; it stays.
	JobFile string
	// Step is, for a sealing key error, the step of the check (1 to 6).
	Step int
	// Check is, for a check error, the number of the check (1 to 4).
	Check int
	// Index is the position of the request or answer concerned, -1 when
	// there is none.
	Index int64
	// PartialPosition is the zero-based position in the returned list for
	// an individual PartialResults error. A nil pointer means no position.
	PartialPosition *int
	// RefusalReason is, for a refused create, the reason the signed
	// refusal gives.
	RefusalReason string
	// Rule and DetailMessage are, for a rejected create, the rule the
	// request broke and the gateway's text, sealed to the result key and
	// signed. They are for people to read; nothing should be decided by
	// them.
	Rule, DetailMessage string
	// ProofOfAcceptance reports, for a read, that the job file holds proof
	// that the epoch accepted the batch.
	ProofOfAcceptance bool
	// JobState is this job's state when reporting its predecessor.
	JobState string
	// Replaced is, for a job made by sealing again, what a read found of the
	// batch it replaces.
	Replaced *ReplacedBatch
	// Err is the cause, when there is one.
	Err error
}

// Error returns the error's message.
func (e *SealedBatchError) Error() string {
	if e == nil {
		return ""
	}
	return "trustedrouter: sealed batch: " + e.Message
}

// Unwrap returns the cause.
func (e *SealedBatchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Create seals req.Requests and creates the batch. It makes the result key and
// serializes the requests, gets and checks the sealing key, seals, writes the
// job file and the sealed body, sends the create, checks the receipt, marks the
// job file accepted and removes the stored body. A create whose outcome is not
// known is sent again, the same bytes, for up to req.Timeout; it is never
// sealed again by itself. Unless every check of the sealing key passes, nothing
// is sealed, written or sent. The program needs the module that Batches names.
//
// With req.Pool the batch is an order in the Pool. Create checks neither the
// credit for it nor the key's spend limits. If the gateway records a refusal
// (for too little credit, say, or for the key's total limit), the job ends as
// failed. If it first records that the time to place the order is over (one
// hour from the create, or FinishWithin if that is shorter), the job ends as
// expired. A daily, weekly or monthly limit usually ends it that way too, and
// then no error names a limit. None of this costs anything.
func (b *Batches) Create(ctx context.Context, req SealedBatchRequest) (*SealedBatchJob, error) {
	return sealedCreate(ctx, b, req)
}

// Resend sends the stored body of a create whose outcome was not known again,
// byte for byte, from its job file. It never seals: with the body file gone,
// it reads the batch by its id instead. A job file whose state is accepted is
// returned as it is.
func (b *Batches) Resend(ctx context.Context, jobFile string, opts *SealedSendOptions) (*SealedBatchJob, error) {
	return sealedResend(ctx, b, jobFile, opts)
}

// Open loads a job file, checked to hold together. It makes no call.
func (b *Batches) Open(jobFile string, opts *SealedOpenOptions) (*SealedBatchJob, error) {
	return sealedOpen(b, jobFile, opts)
}

// State returns the job file's state as it is now: sealed, accepted or
// refused.
func (j *SealedBatchJob) State() (string, error) {
	return sealedState(j)
}

// Refresh reads the job: its status and counts while it runs, which are not
// signed (and its receipt, checked, when the job file holds none yet); its
// summary, checked, once it has ended.
func (j *SealedBatchJob) Refresh(ctx context.Context, opts *SealedReadOptions) (*SealedBatchStatus, error) {
	return sealedRefresh(ctx, j, opts)
}

// Wait reads the job until it has ended, with the pauses the gateway
// suggests, for at most timeout, which has to be positive. A job that ended as
// expired or failed is returned like one that completed: what became of each
// request is in its answer.
//
// A Pool order runs for at most its FinishWithin and 25 hours, counted from
// the create. The summary normally comes right after the order's end, and later
// if the gateway was interrupted. When timeout is over first, call Wait again
// on the same job.
func (j *SealedBatchJob) Wait(ctx context.Context, timeout time.Duration) (*SealedBatchStatus, error) {
	return sealedWait(ctx, j, timeout)
}

// Results yields every answer of the finished job, in request order, each
// verified and opened. Nothing is yielded before the summary and the whole
// set of answers have passed the client's checks 1 to 3; an answer that then
// fails to open (check 4) ends the iteration with an error. One opened answer
// is held at a time. A summary or an answer that verified proves that the job
// was accepted, and the job file says so then, also where the set is refused.
func (j *SealedBatchJob) Results(ctx context.Context, opts *SealedReadOptions) iter.Seq2[SealedBatchResult, error] {
	return sealedResults(ctx, j, opts, false)
}

// PartialResults is retained for compatibility. The preview serves only
// complete results.
func (j *SealedBatchJob) PartialResults(ctx context.Context, opts *SealedReadOptions) iter.Seq2[SealedBatchResult, error] {
	return sealedResults(ctx, j, opts, true)
}

// Delete is retained for compatibility. Owner deletion is unavailable in the preview.
func (j *SealedBatchJob) Delete(ctx context.Context, opts *SealedReadOptions) error {
	return sealedDelete(ctx, j, opts)
}

// UnsealedBatchRequest is a new unsealed batch for Batches.CreateUnsealed.
type UnsealedBatchRequest struct {
	// Endpoint is the endpoint every request goes to.
	Endpoint string `json:"endpoint"`
	// Model is the model of every request.
	Model string `json:"model"`
	// Pool holds the Pool terms of a Pool batch; nil for a managed batch.
	Pool *BatchPoolTerms `json:"pool,omitempty"`
	// Requests are the requests, in their order.
	Requests []BatchRequest `json:"requests"`
}

// CreateUnsealed sends requests over TLS and returns the batch object.
// The cloud key service protects the stored batch. The SDK writes no job
// file and sends no seal block.
func (b *Batches) CreateUnsealed(ctx context.Context, req UnsealedBatchRequest) (map[string]any, error) {
	var out map[string]any
	err := b.unsealedRequest(ctx, http.MethodPost, batchesPath, req, &out)
	return out, err
}

// RetrieveUnsealed reads an unsealed batch by its id, with its results once it
// has ended.
func (b *Batches) RetrieveUnsealed(ctx context.Context, batchID string) (map[string]any, error) {
	path, err := unsealedBatchPath(batchID)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = b.unsealedRequest(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// DeleteUnsealed is retained for compatibility. The gateway has no batch deletion route.
func (b *Batches) DeleteUnsealed(ctx context.Context, batchID string) (map[string]any, error) {
	path, err := unsealedBatchPath(batchID)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = b.unsealedRequest(ctx, http.MethodDelete, path, nil, &out)
	return out, err
}

// unsealedRequest sends one call of the unsealed batch API through the
// transport engine, with the client's retries, to the API host's root.
func (b *Batches) unsealedRequest(ctx context.Context, method, path string, body any, out any) error {
	resp, err := b.client.dispatchRequest(ctx, method, path, body, nil, []string{b.client.apiRoot()}, false, false, false)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.
	return decodeResponse(ctx, resp, out)
}

// unsealedBatchPath is the route of one batch, for a batch id of either kind:
// batch_ or batch_pool_ and 32 lowercase hex digits.
func unsealedBatchPath(batchID string) (string, error) {
	hexPart, ok := strings.CutPrefix(batchID, "batch_pool_")
	if !ok {
		hexPart, ok = strings.CutPrefix(batchID, "batch_")
	}
	if !ok || len(hexPart) != 32 || strings.Trim(hexPart, "0123456789abcdef") != "" {
		return "", fmt.Errorf("trustedrouter: %q is not a batch id", batchID)
	}
	return batchesPath + "/" + batchID, nil
}

// apiRoot is the API host's root, where the batch routes and /sealing-key
// are: the primary base URL without its /v1.
func (c *Client) apiRoot() string {
	return strings.TrimSuffix(strings.TrimRight(c.baseURL, "/"), "/v1")
}

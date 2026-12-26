//go:build go1.26

package trustedrouter

// batches_sealed.go is the SEALED BATCH CLIENT's flows (sealed batches, step
// 4: "Rules for a client" and "What the client does when the gateway says
// no"), built with Go 1.26 and later only, for crypto/hpke. The byte formats
// and the client's checks are internal/sealedfmt's; the job file is
// batches_jobfile.go's; the sealing key's check is batches_trust.go's.
//
// The rules followed:
//
//   - A create is sealed once. Whatever its outcome, the SDK never seals the
//     same requests again by itself; it sends the stored body again, byte for
//     byte, while the outcome is not known, and only the caller's explicit
//     word (SealedBatchRequest.Replaces) seals them again, as a new batch.
//   - An answer over TLS is not evidence. A job is accepted only once
//     something the epoch signed for it has verified: the receipt, a final
//     summary or an answer. A signed refusal says only that one instance
//     refused the body.
//   - Results are checked before they are shown, and every answer's size is
//     checked before it is parsed. The status and the counts of a job that is
//     running are shown as the gateway gives them: nothing signs them.
//   - The job file is read again before each write of its state: another
//     process may have written it meanwhile, and a state it holds is never
//     moved back.
//
// Every request goes through the transport engine once (singleAttempt): the
// flow decides on each answer itself, and pauses between attempts with
// Retry-After as a floor under its own pause.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
	"github.com/Lore-Hex/trusted-router-go/internal/sealedtrust"
)

const (
	sealedHeaderName     = "TR-Sealed-Header"
	sealedEncName        = "TR-Sealed-Enc"
	sealedFirstPause     = time.Second
	sealedLastPause      = 30 * time.Second
	sealedWaitFirstPause = 2 * time.Second
	sealedWaitLastPause  = 60 * time.Second
	// maxSealedAnswerBytes bounds what is read of an answer that is not a
	// read of a batch: the reply to a create, an error answer, a delete's.
	// The limits of the answers that carry an object are within it, and
	// each is checked before its answer is parsed.
	maxSealedAnswerBytes = 64 << 10
)

// sealedRuntime is what the sealed flows need beside their arguments: the
// client whose transport and API key they use, the sealing key's checker,
// the clock and the pause. Production's is newSealedRuntime's; the tests
// give theirs.
type sealedRuntime struct {
	client  *Client
	checker sealingKeyChecker
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
}

func newSealedRuntime(c *Client) *sealedRuntime {
	return &sealedRuntime{client: c, checker: productionChecker{productionTrust}, now: time.Now, sleep: sleepContext}
}

func (b *Batches) sealedRuntime() *sealedRuntime {
	if b.runtime != nil {
		return b.runtime
	}
	return newSealedRuntime(b.client)
}

func (j *SealedBatchJob) sealedRuntime() *sealedRuntime {
	if j.runtime != nil {
		return j.runtime
	}
	return newSealedRuntime(j.client)
}

// NewExternalResultKey makes a result key whose private half the caller
// keeps elsewhere: key is an X25519 (DHKEM) or an X-Wing private key as Go
// 1.26's crypto/hpke takes one, for instance from hpke.NewDHKEMPrivateKey or
// hpke.NewHybridPrivateKey over a hardware key. name is what the job file
// keeps for it under external. The key has to be one its suite can seal to.
func NewExternalResultKey(name string, key hpke.PrivateKey) (*ExternalResultKey, error) {
	if name == "" {
		return nil, requestError("result_key_invalid", "a result key kept elsewhere needs a name for the job file", -1, nil)
	}
	suite, ok := sealedfmt.SuiteOf(key)
	if !ok {
		return nil, requestError("result_key_invalid", "a result key has to be an X25519 or an X-Wing key of crypto/hpke", -1, nil)
	}
	if err := sealedfmt.CheckResultKey(suite, key.PublicKey().Bytes()); err != nil {
		return nil, requestError("result_key_unusable", "the result key's suite cannot seal to it", -1, err)
	}
	return &ExternalResultKey{name: name, key: key}, nil
}

// externalKey returns the caller's key and its suite.
func externalKey(k *ExternalResultKey) (hpke.PrivateKey, string, error) {
	key, ok := k.key.(hpke.PrivateKey)
	if !ok {
		return nil, "", requestError("result_key_invalid", "a result key kept elsewhere is made with NewExternalResultKey", -1, nil)
	}
	suite, ok := sealedfmt.SuiteOf(key)
	if !ok {
		return nil, "", requestError("result_key_invalid", "a result key has to be an X25519 or an X-Wing key of crypto/hpke", -1, nil)
	}
	return key, suite, nil
}

// --- errors ------------------------------------------------------------------

func requestError(reason, message string, index int64, cause error) *SealedBatchError {
	return &SealedBatchError{Kind: SealedErrorRequest, Reason: reason, Message: message, Index: index, Err: cause}
}

func createError(outcome, reason, message, path string, status int, cause error) *SealedBatchError {
	return &SealedBatchError{Kind: SealedErrorCreate, Outcome: outcome, Reason: reason, Message: message, JobFile: path, StatusCode: status, Index: -1, Err: cause}
}

func readError(outcome, reason, message string, status int, cause error) *SealedBatchError {
	return &SealedBatchError{Kind: SealedErrorRead, Outcome: outcome, Reason: reason, Message: message, StatusCode: status, Index: -1, Err: cause}
}

// formatReason is this implementation's word for each refusal of
// internal/sealedfmt.
func formatReason(err error) string {
	for _, r := range []struct {
		err  error
		word string
	}{
		{sealedfmt.ErrTooLarge, "too_large"}, {sealedfmt.ErrSpelling, "not_one_spelling"},
		{sealedfmt.ErrValue, "invalid_value"}, {sealedfmt.ErrFields, "invalid_fields"},
		{sealedfmt.ErrDuplicate, "duplicate_field"}, {sealedfmt.ErrNotJSON, "not_json"},
		{sealedfmt.ErrNotUTF8, "not_utf8"}, {sealedfmt.ErrByteOrderMark, "byte_order_mark"},
		{sealedfmt.ErrRequest, "invalid_request"}, {sealedfmt.ErrCount, "count"},
		{sealedfmt.ErrResultKeyUnusable, "result_key_unusable"}, {sealedfmt.ErrOpen, "open"},
		{sealedfmt.ErrSignature, "signature"}, {sealedfmt.ErrAnswer, "not_the_answer"},
		{sealedfmt.ErrNotSealed, "not_sealed"}, {sealedfmt.ErrEncLength, "enc_length"},
		{sealedfmt.ErrBatchID, "batch_id"}, {sealedfmt.ErrHeaderHash, "header_hash"},
		{sealedfmt.ErrEpoch, "epoch"}, {sealedfmt.ErrKept, "kept"},
		{sealedfmt.ErrAnswerSet, "set"}, {sealedfmt.ErrRun, "run"},
		{sealedfmt.ErrDetailPlaintext, "detail_plaintext"},
	} {
		if errors.Is(err, r.err) {
			return r.word
		}
	}
	return "invalid"
}

// checkError is a refusal of what came back by one of the client's checks:
// Check is its number (0 for an answer refused before the checks), and
// Reason names the rule, as summary_ or answer_ and the word of the refusal.
func checkError(err error) *SealedBatchError {
	var refused *sealedfmt.CheckError
	if !errors.As(err, &refused) {
		return &SealedBatchError{Kind: SealedErrorCheck, Reason: formatReason(err), Index: -1, Err: err,
			Message: "the gateway's answer is not one a client can check (" + formatReason(err) + "); nothing of it is shown"}
	}
	word := formatReason(refused.Err)
	if errors.Is(refused.Err, sealedfmt.ErrSpelling) || errors.Is(refused.Err, sealedfmt.ErrValue) || errors.Is(refused.Err, sealedfmt.ErrTooLarge) {
		word = "spelling"
	}
	what := "answer_"
	if refused.Check == 1 {
		what = "summary_"
	}
	message := "check " + strconv.Itoa(refused.Check) + " refused"
	if refused.Index >= 0 {
		message += " the answer at " + strconv.FormatInt(refused.Index, 10)
	}
	return &SealedBatchError{Kind: SealedErrorCheck, Check: refused.Check, Index: refused.Index, Reason: what + word, Err: err,
		Message: message + " (" + what + word + "); nothing of this job is shown"}
}

// --- the transport -----------------------------------------------------------

// sealedReply is one answer of the batch API.
type sealedReply struct {
	status int
	header http.Header
	body   []byte
}

// exchange sends one request of the batch API, once, to the API host's
// root. An error is no answer: a connection that failed or broke. It reads
// at most limit bytes of the answer plus one (0 reads it all), so that an
// answer over its limit is known to be, and is refused before it is parsed.
func (r *sealedRuntime) exchange(ctx context.Context, method, path string, headers map[string]string, body []byte, limit int) (*sealedReply, error) {
	c := r.client
	if _, err := sealedOwner(c.apiKey); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, requestSpec{
		method:        method,
		path:          path,
		body:          body,
		hasBody:       body != nil,
		opts:          &CallOptions{ExtraHeaders: headers},
		candidates:    []string{c.apiRoot()},
		singleAttempt: true,
		telemetry:     telemetryRequestFactsFor(method, path, nil),
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.
	var reader io.Reader = resp.Body
	if limit > 0 {
		reader = io.LimitReader(resp.Body, int64(limit)+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	return &sealedReply{status: resp.StatusCode, header: resp.Header.Clone(), body: data}, nil
}

// Nobody signs the code or the status of an answer, so an error repeats only
// those that the SDK knows. sealedCodes are the codes: the batch routes' own,
// and after them the gateway's general ones. Any other code is sealedUnknownCode
// in an error.
var sealedCodes = []string{
	"bad_request", "batch_creates_closed", "batch_deleted", "batch_expired", "batch_format_newer", "batch_format_old",
	"batch_id_conflict", "batch_not_finished", "batch_route_unavailable", "batch_state_invalid", "batch_too_large",
	"invalid_api_key", "not_found", "pool_rule_refused", "pool_unavailable", "result_key_unusable", "sealed_header_required",
	"sealed_model_unavailable", "sealed_pool_unavailable", "sealed_request_invalid", "sealed_request_rejected",
	"sealing_key_expired", "sealing_key_lost", "sealing_key_unavailable", "sealing_key_unknown", "unsupported_endpoint",

	"auth_cached_reject", "auth_rate_limited", "batch_unavailable", "control_plane_unavailable", "forbidden",
	"insufficient_scope", "internal_error", "invalid_json", "invalid_request", "rate_limit_exceeded",
	"request_body_too_large", "request_failed", "request_headers_too_large", "request_read_failed", "service_unavailable",
	"unauthorized", "upstream_error", "upstream_timeout",
}

const sealedUnknownCode = "unknown_code"

// sealedStatuses are the statuses of a batch that an error can name.
var sealedStatuses = []string{
	"validating", "in_progress", "finalizing", "completed", "failed", "expired", "cancelling", "cancelled",
}

// namedStatus is a batch's unsigned status as an error tells it: "unknown" when
// there is none, or one that is not in sealedStatuses.
func namedStatus(status string) string {
	if slices.Contains(sealedStatuses, status) {
		return status
	}
	return "unknown"
}

// code is error.code of an answer within limit bytes: "" when the answer gives
// none, and sealedUnknownCode for one that is not in sealedCodes.
func (reply *sealedReply) code(limit int) string {
	document, err := sealedfmt.ReadAnswer(reply.body, limit)
	if err != nil {
		return ""
	}
	code, given := sealedfmt.ErrorCode(document)
	if given && !slices.Contains(sealedCodes, code) {
		return sealedUnknownCode
	}
	return code
}

// param is error.param of an answer within limit bytes when it names something
// that the caller gave a create, or "".
func (reply *sealedReply) param(limit int) string {
	document, err := sealedfmt.ReadAnswer(reply.body, limit)
	if err != nil {
		return ""
	}
	param, _ := sealedfmt.ErrorParam(document)
	if _, named := sealedPoolTakes(param); !named {
		return ""
	}
	return param
}

// batchLabel is what SealedBatchStatus.Status shows of an unsigned status: a
// short printable label, or nothing. An error says less: see namedStatus.
func batchLabel(value string) string {
	if len(value) > 128 {
		return ""
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			continue
		}
		return ""
	}
	return value
}

// stoppedReason preserves the last usable reply when a later attempt
// ran out of budget. A caller's cancellation stays distinct.
func stoppedReason(err error, last string) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return orWord(last, "timeout")
	}
	return "canceled"
}

// describe says what an answer was, for a message: its status and code.
func describe(reply *sealedReply) string {
	if reply == nil {
		return "no answer"
	}
	switch code := reply.code(maxSealedAnswerBytes); code {
	case "":
		return strconv.Itoa(reply.status)
	case sealedUnknownCode:
		return strconv.Itoa(reply.status) + " with a code that this SDK does not name"
	default:
		return strconv.Itoa(reply.status) + " " + code
	}
}

// notSent reports a refusal by this SDK before anything was sent: the
// transport engine's gate for private inference, which wants a verified
// connection (Options.GatewayPolicy) for a model or a host that asks for one.
// It is not an answer that was lost, so the flows stop on it at once.
func notSent(err error) bool {
	var attestation *AttestationVerificationError
	return errors.As(err, &attestation)
}

func notSentError(err error, path string) *SealedBatchError {
	e := createError(SealedOutcomeStopped, "not_sent", "nothing was sent: "+err.Error(), path, 0, err)
	e.Kind = SealedErrorRequest
	return e
}

func statusOf(reply *sealedReply) int {
	if reply == nil {
		return 0
	}
	return reply.status
}

// retryAfterOf is the Retry-After an answer gave, bounded as everywhere.
func retryAfterOf(reply *sealedReply) *float64 {
	if reply == nil {
		return nil
	}
	return retryAfterSeconds(reply.header)
}

// pauseFor is how long to wait before asking again: the gateway's Retry-After
// is a floor under the client's own pause, and never takes the pause away
// (Retry-After: 0).
func pauseFor(retryAfter *float64, pause time.Duration) time.Duration {
	if retryAfter == nil {
		return pause
	}
	return max(pause, time.Duration(*retryAfter*float64(time.Second)))
}

// fetchSealingKey is step 1: GET /sealing-key from the API host, with no
// credential, not even one that the host's address holds. A status other than
// 200 is refused with the status alone, and a failure with nothing of its
// cause: nothing signs what the answer says.
func (r *sealedRuntime) fetchSealingKey(ctx context.Context) ([]byte, error) {
	unavailable := func(got string) error {
		e := sealingKeyError(1, "sealing_key_unavailable", "the sealing key could not be fetched: "+got+"; nothing was sealed")
		if cause := ctx.Err(); cause != nil {
			e.Reason, e.Err = stoppedReason(cause, ""), cause
		}
		return e
	}
	resp, err := r.client.absoluteRequestIn(ctx, http.MethodGet, withoutUser(r.client.apiRoot())+sealingKeyPath, sealedtrust.AnswerCodings)
	if err != nil {
		return nil, unavailable("no answer")
	}
	defer resp.Body.Close() //nolint:errcheck // Close is best-effort cleanup; preserve the completed operation result.
	if resp.StatusCode != http.StatusOK {
		return nil, unavailable("status " + strconv.Itoa(resp.StatusCode))
	}
	answer, err := sealedtrust.ReadAnswer(resp.Body, strings.Join(resp.Header.Values("Content-Encoding"), ", "))
	if errors.Is(err, sealedtrust.ErrAnswerBrokeOff) {
		return nil, unavailable("the answer broke off")
	}
	if err != nil {
		return nil, sealingKeyRefusal(err)
	}
	return answer, nil
}

// withoutUser is an address without its user information, which net/http
// would send as a credential.
func withoutUser(address string) string {
	parsed, err := url.Parse(address)
	if err != nil || parsed.User == nil {
		return address
	}
	parsed.User = nil
	return parsed.String()
}

// checkedKey gets the sealing key and makes every check on it.
func (r *sealedRuntime) checkedKey(ctx context.Context, suites []string) (checkedSealingKey, error) {
	answer, err := r.fetchSealingKey(ctx)
	if err != nil {
		return checkedSealingKey{}, err
	}
	key, err := r.checker.check(ctx, answer, r.now(), suites)
	if err != nil {
		return checkedSealingKey{}, err
	}
	if keyID, err := sealedfmt.KeyID(key.Suite, key.PublicKey); err != nil || keyID != key.KeyID ||
		len(key.ResultSigningKey) != ed25519.PublicKeySize {
		return checkedSealingKey{}, sealingKeyError(3, "invalid_document", "the sealing key does not match its key id; nothing was sealed")
	}
	if _, ok := sealedfmt.ParseEpochID(key.EpochID); !ok {
		return checkedSealingKey{}, sealingKeyError(3, "invalid_document", "the sealing key's epoch id is not of its form; nothing was sealed")
	}
	return key, nil
}

// startedSeal is the start of a seal: the key that was decided on, the header
// for it, and the encapsulation to it with the sender of its requests.
type startedSeal struct {
	key         checkedSealingKey
	header      sealedfmt.Header
	headerBytes []byte
	enc         []byte
	sender      *hpke.Sender
}

// startSeal gets and checks the sealing key, completes header for it, and
// makes the final decision to seal together with the encapsulation to the key.
// When the decision is refused, because the evidence expired or was superseded
// since it was checked, all of it runs once more from the GET, and only once.
func (r *sealedRuntime) startSeal(ctx context.Context, header sealedfmt.Header, suites []string) (startedSeal, error) {
	for again := true; ; again = false {
		key, err := r.checkedKey(ctx, suites)
		if err != nil {
			return startedSeal{}, err
		}
		started, err := r.decidedSeal(ctx, header, key)
		if err == nil || !again || ctx.Err() != nil || !worthAnotherCheck(err) {
			return started, err
		}
	}
}

// worthAnotherCheck reports whether a decision was refused for something that
// fresh evidence can change. Lists that disagree at one time are not: a fresh
// fetch might see only one side of a disagreement that is known. Neither is a
// key that cannot be sealed to.
func worthAnotherCheck(err error) bool {
	var refused *SealedBatchError
	return errors.As(err, &refused) && refused.Kind == SealedErrorSealingKey &&
		refused.Reason != "custody_list_conflict" && refused.Reason != "invalid_document"
}

func (r *sealedRuntime) decidedSeal(ctx context.Context, header sealedfmt.Header, key checkedSealingKey) (startedSeal, error) {
	header.Suite, header.KeyID = key.Suite, key.KeyID
	encoded, err := header.Encode()
	if err != nil {
		return startedSeal{}, requestError("header_invalid", "the batch's header cannot be built: "+formatReason(err), -1, err)
	}
	started := startedSeal{key: key, header: header, headerBytes: encoded}
	if err := r.checker.decide(ctx, key, r.now, func() error {
		var err error
		if started.enc, started.sender, err = sealedfmt.NewCreateSender(header, key.PublicKey); err != nil {
			return sealingKeyError(3, "invalid_document", "the sealing key cannot be sealed to; nothing was sealed")
		}
		return nil
	}); err != nil {
		return startedSeal{}, err
	}
	return started, nil
}

// --- the job as the client holds it ------------------------------------------

// batchView is one batch as the client holds it: its header and enc, the
// epoch's id and its result-signing key.
type batchView struct {
	batch      sealedfmt.Batch
	epoch      sealedfmt.EpochID
	signingKey ed25519.PublicKey
}

func newBatchView(header, enc []byte, epoch string, signingKey []byte) (batchView, error) {
	batch, err := sealedfmt.NewBatch(header, enc)
	if err != nil {
		return batchView{}, err
	}
	id, ok := sealedfmt.ParseEpochID(epoch)
	if !ok || len(signingKey) != ed25519.PublicKeySize {
		return batchView{}, sealedfmt.ErrValue
	}
	return batchView{batch: batch, epoch: id, signingKey: ed25519.PublicKey(bytes.Clone(signingKey))}, nil
}

func viewOf(j jobFile) (batchView, error) {
	view, err := newBatchView(j.Header, j.Enc, j.Epoch.ID, j.Epoch.ResultSigningKey)
	if err != nil {
		return batchView{}, refusedJobFile("the job file does not hold a sealed batch")
	}
	return view, nil
}

// readHeaders are the two request headers that carry the header and enc.
func (v batchView) readHeaders() map[string]string {
	header, enc := v.batch.ReadHeaders()
	return map[string]string{sealedHeaderName: header, sealedEncName: enc}
}

// resultKeyOf is the job's result key: derived from the job file's seed, or
// the caller's own, which has to be the job's.
func resultKeyOf(j jobFile, external *ExternalResultKey) (hpke.PrivateKey, error) {
	if j.ResultKey.Seed != nil {
		key, _, err := sealedfmt.DeriveResultKey(j.ResultKey.Suite, j.ResultKey.Seed[:])
		if err != nil {
			return nil, refusedJobFile("the job file's result key cannot be derived")
		}
		return key, nil
	}
	if external == nil {
		return nil, jobFileError("result_key_missing", "the job's result key is kept elsewhere ("+j.ResultKey.External+"); pass it as ResultKey to open its answers", "", nil)
	}
	key, _, err := externalKey(external)
	if err != nil {
		return nil, err
	}
	if !sealedfmt.ResultKeyMatches(j.ResultKey.Suite, key, j.ResultKey.PublicKey) {
		return nil, jobFileError("result_key_mismatch", "the result key given is not the job's", "", nil)
	}
	return key, nil
}

// sealedOwner is step 2's owner of a batch: the SHA-256, in lowercase hex, of
// the API key as the gateway takes it, the value after Bearer.
func sealedOwner(apiKey string) (string, error) {
	if apiKey == "" {
		return "", requestError("api_key_missing", "a sealed batch needs the API key it belongs to", -1, nil)
	}
	for i := 0; i < len(apiKey); i++ {
		if apiKey[i] < 0x21 || apiKey[i] > 0x7e {
			return "", requestError("api_key_invalid", "the API key holds white space or a character a header cannot carry", -1, nil)
		}
	}
	sum := sha256.Sum256([]byte(apiKey))
	return hex.EncodeToString(sum[:]), nil
}

// currentJob refuses to follow an opened handle to another job.
func currentJob(path, expectedID string) (jobFile, error) {
	if expectedID == "" {
		return jobFile{}, jobFileError("job_file_changed", "no batch is open", path, nil)
	}
	return readJobMatching(path, expectedID)
}

// saveJob writes a job file's new state in place of its old one.
func saveJob(path string, j jobFile) error {
	raw, err := jobFileBytes(j)
	if err != nil {
		return err
	}
	if err := writeReplacingFile(path, raw); err != nil {
		return jobFileError("job_file_unwritable", "the job file "+filepath.Base(path)+" cannot be written", path, err)
	}
	return nil
}

// accept marks the job accepted and removes the stored body. A receipt that
// the file holds already stays, and a job that is accepted already is not
// written again unless it gains its receipt.
func (r *sealedRuntime) accept(path string, j jobFile, receipt []byte) (jobFile, error) {
	unlock, err := lockJobDirectory(path)
	if err != nil {
		return jobFile{}, jobFileError("job_file_busy", "the job file cannot be locked for update", path, err)
	}
	defer unlock()
	current, err := currentJob(path, j.BatchID)
	if err != nil {
		return jobFile{}, err
	}
	if current.State == SealedStateAccepted && (receipt == nil || current.Receipt != nil) {
		return current, nil
	}
	if current.Receipt != nil {
		receipt = nil
	}
	body := current.Body
	updated := current.accepted(receipt)
	if err := saveJob(path, updated); err != nil {
		return jobFile{}, err
	}
	if body != "" {
		removeCompanion(path, current)
	}
	return updated, nil
}

// recordRefusal serializes the final read and update with acceptance.
// No lock is held during a network request.
func recordRefusal(path string, j jobFile, refusal []byte) (jobFile, error) {
	unlock, err := lockJobDirectory(path)
	if err != nil {
		return jobFile{}, jobFileError("job_file_busy", "the job file cannot be locked for update", path, err)
	}
	defer unlock()
	current, err := currentJob(path, j.BatchID)
	if err != nil || current.State == SealedStateAccepted {
		return current, err
	}
	current = current.refused(refusal)
	return current, saveJob(path, current)
}

// newJob is the SealedBatchJob of a job file.
func (r *sealedRuntime) newJob(path string, j jobFile, external *ExternalResultKey) *SealedBatchJob {
	batch, _ := sealedfmt.ParseHeader(j.Header) //nolint:errcheck // The job file was read and checked to hold a sealed batch.
	return &SealedBatchJob{ID: j.BatchID, openedID: j.BatchID, JobFile: path, Suite: batch.Suite, ResultSuite: batch.ResultSuite,
		client: r.client, resultKey: external, runtime: r}
}

// --- the requests, sealed ----------------------------------------------------

// serializeRequests writes the create's items, before the sealing key is
// fetched, so that no code of the caller's runs between the final decision to
// seal and the seal of the last item. With each item goes the custom_id it was
// written with, since that code may change the caller's requests meanwhile. It
// stops at the first item that takes the body past the create's limit whatever
// the key is: the sealer then says how many fit. It returns the items written
// so far with an error too, for the caller to clear.
func serializeRequests(requests []BatchRequest) (items [][]byte, customIDs []string, err error) {
	items, customIDs = make([][]byte, 0, len(requests)), make([]string, 0, len(requests))
	size := 0
	for i, request := range requests {
		item, err := serializeRequest(request, int64(i))
		if err != nil {
			return items, customIDs, err
		}
		items, customIDs = append(items, item), append(customIDs, request.CustomID)
		if size += sealedfmt.SealedRequestSize(len(item)); size > sealedfmt.MaxCreateBytes {
			break
		}
	}
	return items, customIDs, nil
}

// serializeRequest writes one compact create item.
func serializeRequest(request BatchRequest, index int64) ([]byte, error) {
	if !utf8.ValidString(request.CustomID) {
		return nil, requestError("invalid_request", "a request needs a custom_id of valid UTF-8", index, nil)
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(request); err != nil {
		return nil, requestError("invalid_request", "a request that is not JSON", index, nil)
	}
	plaintext := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	var members map[string]json.RawMessage
	if json.Unmarshal(plaintext, &members) != nil || len(members["body"]) == 0 || members["body"][0] != '{' {
		clear(plaintext)
		return nil, requestError("invalid_request", "a request needs a body that is a JSON object", index, nil)
	}
	return plaintext, nil
}

// poolObject is the create's pool object as it is sent: the terms given, in
// their order, as compact JSON.
func poolObject(p *BatchPoolTerms) []byte {
	w := &jsonWriter{}
	w.open()
	w.text("max_price", p.MaxPrice)
	w.text("finish_within", p.FinishWithin)
	if p.OnDeadline != "" {
		w.text("on_deadline", p.OnDeadline)
	}
	if p.MinPrivacy != "" {
		w.text("min_privacy", p.MinPrivacy)
	}
	w.close()
	return w.out
}

// --- create --------------------------------------------------------------------

func sealedCreate(ctx context.Context, b *Batches, req SealedBatchRequest) (*SealedBatchJob, error) {
	return b.sealedRuntime().create(ctx, req)
}

// create makes the result key and serializes the requests, gets and checks the
// sealing key, seals, writes the body file and the job file, sends the create
// and settles its outcome.
func (r *sealedRuntime) create(ctx context.Context, req SealedBatchRequest) (*SealedBatchJob, error) {
	ctx, cancel := context.WithTimeout(ctx, orDefault(req.Timeout, DefaultSealedCreateTimeout))
	defer cancel()
	owner, err := sealedOwner(r.client.apiKey)
	if err != nil {
		return nil, err
	}
	if !sealedfmt.ValidText(req.Endpoint, sealedfmt.MaxEndpointBytes) {
		return nil, requestError("invalid_endpoint", "the endpoint must be 1 to 256 printable ASCII characters other than \" and \\", -1, nil)
	}
	if !sealedfmt.ValidText(req.Model, sealedfmt.MaxModelBytes) {
		return nil, requestError("invalid_model", "the model must be 1 to 1024 printable ASCII characters other than \" and \\", -1, nil)
	}
	var pool []byte
	var terms *sealedfmt.PoolTerms
	if req.Pool != nil {
		pool = poolObject(req.Pool)
		parsed, err := sealedfmt.PoolTermsFromCreate(pool)
		if err != nil {
			return nil, requestError("invalid_pool", "the Pool terms need max_price and finish_within, each 1 to 128 printable ASCII characters other than \" and \\", -1, err)
		}
		terms = &parsed
	}
	if req.JobFile == "" {
		return nil, jobFileError("job_file_missing", "a sealed batch needs a job file to be kept in", "", nil)
	}
	jobPath := req.JobFile
	bodyPath := filepath.Join(filepath.Dir(jobPath), bodyFileName(jobPath))
	for _, path := range []string{jobPath, bodyPath} {
		if _, err := os.Lstat(path); err == nil {
			return nil, jobFileError("job_file_exists", filepath.Base(path)+" exists already; a new batch needs new files (to send a stored body again, use Resend)", path, nil)
		}
	}
	var replaced *jobReplaces
	if req.Replaces != "" {
		old, err := readJobFile(req.Replaces)
		if err != nil {
			return nil, err
		}
		if old.State == SealedStateAccepted {
			return nil, jobFileError("already_accepted", "the job to replace was accepted already", req.Replaces, nil)
		}
		replaced = &jobReplaces{BatchID: old.BatchID, Header: old.Header, Enc: old.Enc, EpochID: old.Epoch.ID,
			ResultSigningKey: old.Epoch.ResultSigningKey, JobFile: req.Replaces}
	}
	if err := r.checker.ready(); err != nil {
		return nil, err
	}
	// X-Wing where it can be, X25519 otherwise: Go 1.26's crypto/hpke has
	// both, so a create is sealed with X-Wing when the epoch has its key.
	suites := []string{sealedfmt.SuiteXWing, sealedfmt.SuiteX25519}
	var record jobResultKey
	if req.ResultKey != nil {
		key, suite, err := externalKey(req.ResultKey)
		if err != nil {
			return nil, err
		}
		record = jobResultKey{Suite: suite, PublicKey: key.PublicKey().Bytes(), External: req.ResultKey.name}
	}
	if len(req.Requests) == 0 || len(req.Requests) > sealedfmt.MaxRequests {
		return nil, requestError("invalid_request", "a batch needs 1 to "+strconv.Itoa(sealedfmt.MaxRequests)+" requests", -1, nil)
	}
	// What can wait comes first: the caller's own code may run here.
	items, customIDs, err := serializeRequests(req.Requests)
	defer func() {
		for _, item := range items {
			clear(item)
		}
	}()
	if err != nil {
		return nil, err
	}
	next := func(i int) ([]byte, error) {
		if i >= len(items) {
			return nil, sealedfmt.ErrValue // The items before it are over the limit already.
		}
		return items[i], nil
	}
	if req.ResultKey == nil {
		seed := new(resultSeed)
		if _, err := rand.Read(seed[:]); err != nil {
			return nil, requestError("no_randomness", "the operating system gave no randomness for the result key", -1, err)
		}
		_, public, err := sealedfmt.DeriveResultKey(suites[0], seed[:])
		if err != nil {
			return nil, requestError("result_key_invalid", "the result key could not be made", -1, err)
		}
		record = jobResultKey{Suite: suites[0], PublicKey: public, Seed: seed}
	}
	wanted := sealedfmt.Header{Endpoint: req.Endpoint, Model: req.Model, Count: int64(len(req.Requests)), Owner: owner,
		ResultSuite: record.Suite, ResultKey: record.PublicKey, Pool: terms}
	if _, err := rand.Read(wanted.SealID[:]); err != nil {
		return nil, requestError("no_randomness", "the operating system gave no randomness for the seal id", -1, err)
	}
	// The random part of the files' temporary names is drawn here for the
	// same reason: a program can put its own code in place of rand.Reader.
	suffix, err := newSuffix()
	if err != nil {
		return nil, requestError("no_randomness", "the operating system gave no randomness for a temporary name", -1, err)
	}
	// Nothing is sealed, written or sent before every check has passed, and
	// the final decision after them.
	started, err := r.startSeal(ctx, wanted, suites)
	if err != nil {
		return nil, err
	}
	sealing, header, enc := started.key, started.header, started.enc
	batchID, err := sealedfmt.BatchID(started.headerBytes, enc)
	if err != nil {
		return nil, requestError("header_invalid", "the batch id cannot be computed", -1, err)
	}
	job := jobFile{
		BatchID: batchID, Endpoint: req.Endpoint, Model: req.Model, Count: header.Count,
		Header: started.headerBytes, Enc: enc, ResultKey: record,
		Epoch: jobEpoch{ID: sealing.EpochID, ResultSigningKey: bytes.Clone(sealing.ResultSigningKey),
			SealNotAfter: sealing.SealNotAfter, OpenNotAfter: sealing.OpenNotAfter},
		KeyEvidence: sealing.Evidence, State: SealedStateSealed, Body: filepath.Base(bodyPath), Replaces: replaced,
	}
	// A batch over the limit has fewer, and is refused before its job file is
	// written.
	if !req.OmitCustomIDs && len(customIDs) == len(req.Requests) {
		job.CustomIDs = customIDs
	}
	// The job file's bytes are read back before either file is written: a
	// job that would not reopen as itself leaves nothing behind and sends
	// nothing.
	encoded, err := jobFileBytes(job)
	if err != nil {
		return nil, err
	}
	block := sealedfmt.SealBlock{Suite: header.Suite, KeyID: header.KeyID, Enc: enc, SealID: header.SealID,
		ResultSuite: header.ResultSuite, ResultKey: header.ResultKey, Count: header.Count}
	err = writeNewFile(bodyPath, suffix, func(w io.Writer) error {
		return sealedfmt.WriteCreateItems(func(part []byte) error {
			_, err := w.Write(part)
			return err
		}, req.Endpoint, req.Model, block, pool, started.sender, next)
	})
	if err != nil {
		var tooLarge *sealedfmt.CreateSizeError
		if errors.As(err, &tooLarge) {
			return nil, requestError("create_too_large", fmt.Sprintf("the sealed body would exceed the create's 10 MiB; the first %d of the %d requests fit", tooLarge.Fit, tooLarge.Count), int64(tooLarge.Fit), err)
		}
		var sealedErr *SealedBatchError
		if errors.As(err, &sealedErr) {
			return nil, err
		}
		return nil, jobFileError("body_unwritable", "the sealed body cannot be written beside the job file", bodyPath, err)
	}
	if err := writeNewFile(jobPath, suffix, func(w io.Writer) error {
		_, err := w.Write(encoded)
		return err
	}); err != nil {
		removeCompanion(jobPath, job)
		var sealedErr *SealedBatchError
		if errors.As(err, &sealedErr) {
			return nil, err
		}
		return nil, jobFileError("job_file_unwritable", "the job file cannot be written", jobPath, err)
	}
	body, _, err := verifiedBody(jobPath, job)
	if err != nil {
		return nil, err
	}
	job, err = r.send(ctx, jobPath, job, body, r.now().Add(orDefault(req.Timeout, DefaultSealedCreateTimeout)), req.ResultKey, true)
	if err != nil {
		return nil, err
	}
	return r.newJob(jobPath, job, req.ResultKey), nil
}

func orDefault(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}

func sealedResend(ctx context.Context, b *Batches, jobFile string, opts *SealedSendOptions) (*SealedBatchJob, error) {
	var external *ExternalResultKey
	var timeout time.Duration
	if opts != nil {
		external, timeout = opts.ResultKey, opts.Timeout
	}
	return b.sealedRuntime().resend(ctx, jobFile, external, orDefault(timeout, DefaultSealedCreateTimeout))
}

// resend sends a create whose outcome is not known again, from the stored
// body, byte for byte. Without the body it cannot send again; it reads the
// batch by its id instead. It never seals.
func (r *sealedRuntime) resend(ctx context.Context, path string, external *ExternalResultKey, timeout time.Duration) (*SealedBatchJob, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	job, err := readJobFile(path)
	if err != nil {
		return nil, err
	}
	if job.State == SealedStateAccepted {
		return r.newJob(path, job, external), nil
	}
	view, err := viewOf(job)
	if err != nil {
		return nil, err
	}
	owner, err := sealedOwner(r.client.apiKey)
	if err != nil {
		return nil, err
	}
	if owner != view.batch.Header.Owner {
		return nil, createError(SealedOutcomeStopped, "owner_mismatch", "this job was sealed for another API key; the gateway takes it from that key only", path, 0, nil)
	}
	body, _, err := verifiedBody(path, job)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		if found := r.evidence(ctx, view); found != nil {
			job, err := r.accept(path, job, found.receipt)
			if err != nil {
				return nil, err
			}
			return r.newJob(path, job, external), nil
		}
		if cause := ctx.Err(); cause != nil {
			return nil, createError(SealedOutcomeUncertain, "body_missing", "the stored body is missing and the check for acceptance was stopped", path, 0, cause)
		}
		return nil, createError(SealedOutcomeUncertain, "body_missing",
			"the stored body is gone, so the create cannot be sent again; a read of the batch by its id found nothing that the epoch signed. The batch may exist all the same: Open and Refresh the job to see what the gateway says of it", path, 0, nil)
	}
	job, err = r.send(ctx, path, job, body, r.now().Add(timeout), external, false)
	if err != nil {
		return nil, err
	}
	return r.newJob(path, job, external), nil
}

// verifiedBody reads at most one byte past the create limit and proves
// the companion belongs to the batch before sending or removing it.
func verifiedBody(path string, j jobFile) ([]byte, os.FileInfo, error) {
	name := bodyFileName(path)
	if j.Body != name {
		return nil, nil, jobFileError("body_invalid", "the stored body has another name", path, nil)
	}
	bodyPath := filepath.Join(filepath.Dir(path), name)
	view, err := viewOf(j)
	if err != nil {
		return nil, nil, err
	}
	file, err := openRegular(bodyPath)
	if err != nil {
		return nil, nil, jobFileError("body_unreadable", "the stored body is missing or not a regular file", bodyPath, err)
	}
	defer file.Close() //nolint:errcheck // A read-only handle.
	info, err := file.Stat()
	if err != nil {
		return nil, nil, jobFileError("body_unreadable", "cannot inspect the stored body", bodyPath, err)
	}
	body, err := io.ReadAll(io.LimitReader(file, sealedfmt.MaxCreateBytes+1))
	if err != nil {
		return nil, nil, jobFileError("body_unreadable", "cannot read the stored body", bodyPath, err)
	}
	if err := checkStoredBody(body, j, view); err != nil {
		return nil, nil, err
	}
	return body, info, nil
}

// A missing body can leave the name free for a different job. First
// verify the expected file, then take it under a private name and verify
// that the same regular file and bytes were moved. Never unlink the
// shared name after checking it.
func removeCompanion(path string, j jobFile) {
	body, info, err := verifiedBody(path, j)
	if err != nil {
		return
	}
	removeVerifiedCompanion(filepath.Join(filepath.Dir(path), j.Body), info, sha256.Sum256(body))
}

func removeVerifiedCompanion(name string, info os.FileInfo, want [sha256.Size]byte) {
	dir := filepath.Dir(name)
	holding, err := os.MkdirTemp(dir, ".sealed-")
	if err != nil {
		return
	}
	defer os.Remove(holding) //nolint:errcheck // An occupied directory must survive.
	private := filepath.Join(holding, filepath.Base(name))
	if err := os.Rename(name, private); err != nil {
		return
	}
	got, err := os.Lstat(private)
	if err == nil && os.SameFile(got, info) && got.Mode().IsRegular() {
		file, openErr := openRegular(private)
		if openErr == nil {
			hash := sha256.New()
			_, copyErr := io.Copy(hash, io.LimitReader(file, sealedfmt.MaxCreateBytes+1))
			_ = file.Close() //nolint:errcheck,gosec // G104: A read-only handle.
			if copyErr == nil && bytes.Equal(hash.Sum(nil), want[:]) {
				removeFile(private)
				syncDirectory(dir)
				return
			}
		}
	}
	// A replacement raced the move. Restore it only if the old name
	// remains vacant. A second writer must never be overwritten.
	if os.Link(private, name) == nil {
		removeFile(private)
	}
}

// checkStoredBody checks that the stored body is this job's create: its
// header, built from the body and the job's owner, is the job's, and so is
// its enc.
func checkStoredBody(body []byte, j jobFile, view batchView) error {
	created, err := sealedfmt.ParseCreate(body)
	if err != nil {
		return jobFileError("body_invalid", "the stored body is not a sealed create ("+formatReason(err)+"); it is not sent", "", err)
	}
	header, err := created.Header(view.batch.Header.Owner)
	if err != nil {
		return jobFileError("body_invalid", "the stored body is not a sealed create; it is not sent", "", err)
	}
	raw, err := header.Encode()
	if err != nil || !bytes.Equal(raw, j.Header) || !bytes.Equal(created.Seal.Enc, j.Enc) {
		return jobFileError("body_mismatch", "the stored body is another batch's create; it is not sent", "", err)
	}
	return nil
}

// createOutcome is what one answer to a create says, by step 4's table.
type createOutcome struct {
	kind       string
	reason     string
	detail     string
	param      string
	receipt    []byte
	refusal    []byte
	retryAfter *float64
}

const (
	outcomeAccepted        = "accepted"
	outcomeRefused         = "refused"
	outcomeRejected        = "rejected"
	outcomeNotTaken        = "not_taken"
	outcomePoolNotTaken    = "pool_not_taken"
	outcomePoolTermRefused = "pool_term_refused"
	outcomeStopped         = "stopped"
	outcomeGone            = "gone"
	outcomeUncertain       = "uncertain"
)

// unknownFieldSeal reports today's answer to a field the gateway does not
// know, for seal: 400 with error.code bad_request and error.param seal.
func unknownFieldSeal(reply *sealedReply) bool {
	document, err := sealedfmt.ReadAnswer(reply.body, maxSealedAnswerBytes)
	if err != nil {
		return false
	}
	code, _ := sealedfmt.ErrorCode(document)
	param, _ := sealedfmt.ErrorParam(document)
	return code == "bad_request" && param == "seal"
}

// classifyCreate is what one answer to a create says, by step 4's table.
func classifyCreate(reply *sealedReply, view batchView) createOutcome {
	if reply == nil {
		return createOutcome{kind: outcomeUncertain, reason: "no_answer", detail: "no answer"}
	}
	switch status := reply.status; {
	case status == http.StatusOK || status == http.StatusAccepted:
		receipt, err := sealedfmt.CheckCreateReplyForEpoch(reply.body, view.batch, view.epoch, view.signingKey)
		if err != nil {
			return createOutcome{kind: outcomeUncertain, reason: "receipt_unverified",
				detail: "a " + strconv.Itoa(status) + " without a receipt that verifies (" + formatReason(err) + ")"}
		}
		return createOutcome{kind: outcomeAccepted, receipt: receipt[:]}
	case status == http.StatusConflict:
		switch code := reply.code(sealedfmt.MaxRefusalAnswerBytes); code {
		case "sealing_key_expired":
			refusal, err := sealedfmt.RefusalFromAnswer(reply.body)
			if err == nil {
				var reason string
				if reason, err = sealedfmt.CheckRefusal(refusal, view.batch, view.signingKey); err == nil {
					// The signature binds the batch and reason. A saved
					// refusal also has to name the job's epoch.
					signed, parseErr := sealedfmt.ParseRefusal(refusal)
					if parseErr == nil && signed.Epoch == view.epoch {
						return createOutcome{kind: outcomeRefused, reason: reason, refusal: refusal}
					}
					err = sealedfmt.ErrEpoch
				}
			}
			return createOutcome{kind: outcomeUncertain, reason: "refusal_unverified",
				detail: "409 sealing_key_expired without a refusal that verifies (" + formatReason(err) + ")"}
		case "sealing_key_unknown", "":
			return createOutcome{kind: outcomeUncertain, reason: orWord(code, "conflict"), detail: describe(reply)}
		default:
			return createOutcome{kind: outcomeStopped, reason: code, detail: describe(reply)}
		}
	case status == http.StatusBadRequest:
		if len(reply.body) > sealedfmt.MaxRejectedAnswerBytes {
			return createOutcome{kind: outcomeStopped, reason: "too_large", detail: "400 with an answer over " + strconv.Itoa(sealedfmt.MaxRejectedAnswerBytes) + " bytes"}
		}
		code := reply.code(sealedfmt.MaxRejectedAnswerBytes)
		if code == "sealed_request_rejected" {
			return createOutcome{kind: outcomeRejected, reason: code}
		}
		if code != "sealed_request_invalid" && unknownFieldSeal(reply) {
			return createOutcome{kind: outcomeNotTaken, reason: "sealed_batches_not_taken"}
		}
		outcome := createOutcome{kind: outcomeStopped, reason: orWord(code, "bad_request"), detail: describe(reply),
			param: reply.param(sealedfmt.MaxRejectedAnswerBytes)}
		if outcome.param != "" {
			outcome.detail += ", param " + outcome.param
		}
		if outcome.param != "" && sealedfmt.IsPoolBatch(view.batch.ID) {
			// Only the error of a Pool order says what to do about one.
			switch {
			case outcome.param != "pool":
				outcome.kind = outcomePoolTermRefused
			case code == "sealed_pool_unavailable":
				outcome.kind = outcomePoolNotTaken
			}
		}
		return outcome
	case status == http.StatusGone:
		return createOutcome{kind: outcomeGone, reason: orWord(reply.code(maxSealedAnswerBytes), "gone"), detail: describe(reply)}
	case status == http.StatusTooManyRequests || status >= 500:
		return createOutcome{kind: outcomeUncertain, reason: orWord(reply.code(maxSealedAnswerBytes), strconv.Itoa(status)),
			detail: describe(reply), retryAfter: retryAfterOf(reply)}
	default:
		return createOutcome{kind: outcomeStopped, reason: orWord(reply.code(maxSealedAnswerBytes), strconv.Itoa(status)), detail: describe(reply)}
	}
}

func orWord(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

const sealedMayExist = "The batch may exist and may be running. The job file is kept as it is with the stored body: " +
	"send it again with Resend (the same bytes), refresh it, or seal the requests again with Replaces " +
	"(then a second batch may run and be charged beside the first)."

// send sends the stored body until the create is accepted, refused, rejected,
// or the caller's time is up. It never seals anything. fresh says that this
// call sealed the body, so that its first attempt is the first time the body
// is sent at all.
func (r *sealedRuntime) send(ctx context.Context, path string, job jobFile, body []byte, deadline time.Time, external *ExternalResultKey, fresh bool) (jobFile, error) {
	view, err := viewOf(job)
	if err != nil {
		return jobFile{}, err
	}
	pause := sealedFirstPause
	var last string
	for attempt := 1; ; attempt++ {
		reply, sendErr := r.exchange(ctx, http.MethodPost, batchesPath, nil, body, maxSealedAnswerBytes)
		if notSent(sendErr) {
			return jobFile{}, notSentError(sendErr, path)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return jobFile{}, createError(SealedOutcomeUncertain, stoppedReason(ctxErr, last), "the create was stopped before its outcome was known. "+sealedMayExist, path, statusOf(reply), ctxErr)
		}
		if sendErr != nil {
			reply = nil
		}
		outcome := classifyCreate(reply, view)
		last = outcome.reason
		switch outcome.kind {
		case outcomeAccepted:
			return r.accept(path, job, outcome.receipt)
		case outcomeRefused:
			if found := r.evidence(ctx, view); found != nil {
				return r.accept(path, job, found.receipt)
			}
			if err := ctx.Err(); err != nil {
				stopped := createError(SealedOutcomeUncertain, stoppedReason(err, last), "the check for acceptance was stopped. "+sealedMayExist, path, http.StatusConflict, err)
				stopped.RefusalReason = outcome.reason
				return jobFile{}, stopped
			}
			current, err := recordRefusal(path, job, outcome.refusal)
			if err != nil {
				return jobFile{}, err
			}
			if current.State == SealedStateAccepted {
				return current, nil
			}

			refused := createError(SealedOutcomeRefused, "sealing_key_expired",
				"an instance that holds the sealing key refused the batch, under its signature ("+outcome.reason+"), and a read of the batch by its id found nothing that the epoch signed. The SDK stops and does not seal again. The batch may exist all the same if an earlier attempt got through. "+sealedMayExist,
				path, http.StatusConflict, nil)
			refused.RefusalReason = outcome.reason
			return jobFile{}, refused
		case outcomeRejected:
			return jobFile{}, rejected(reply, view, job, path, external)
		case outcomeNotTaken:
			return jobFile{}, notTaken(path, fresh && attempt == 1)
		case outcomePoolNotTaken, outcomePoolTermRefused:
			// What another call recorded meanwhile shows a sending of this
			// body: its acceptance settles it, and a refusal does not.
			current, err := currentJob(path, job.BatchID)
			if err != nil || current.State == SealedStateAccepted {
				return current, err
			}
			if outcome.kind == outcomePoolTermRefused {
				return jobFile{}, stopped(outcome, reply, path, view.batch.ID)
			}
			return jobFile{}, poolNotTaken(outcome, path, fresh && attempt == 1 && current.State == SealedStateSealed)
		case outcomeStopped, outcomeGone:
			return jobFile{}, stopped(outcome, reply, path, view.batch.ID)
		}
		wait := pauseFor(outcome.retryAfter, pause)
		pause = min(pause*2, sealedLastPause)
		if r.now().Add(wait).After(deadline) {
			return jobFile{}, createError(SealedOutcomeUncertain, outcome.reason,
				"the outcome of the create is not known: the last answer was "+outcome.detail+", and the time allowed is over. "+sealedMayExist,
				path, statusOf(reply), sendErr)
		}
		if err := r.sleep(ctx, wait); err != nil {
			return jobFile{}, createError(SealedOutcomeUncertain, stoppedReason(err, last), "the create was stopped before its outcome was known. "+sealedMayExist, path, statusOf(reply), err)
		}
	}
}

// notTaken: an instance answered the create's seal block as an unknown
// field. Nothing was created only when this was the first time the body was
// sent at all: after an attempt whose answer was lost, another instance (one
// that takes sealed batches, during their rollout) may have taken it.
func notTaken(path string, firstSending bool) error {
	if firstSending {
		return createError(SealedOutcomeNotTaken, "sealed_batches_not_taken",
			"the gateway does not take sealed batches from this account: it answered the create's seal block as an unknown field. Nothing was created; the job file and the stored body it wrote are harmless and can be removed.",
			path, http.StatusBadRequest, nil)
	}
	return createError(SealedOutcomeUncertain, "sealed_batches_not_taken",
		"an instance of the gateway answered the create's seal block as an unknown field: it does not take sealed batches from this account. This body was sent before without an answer that settled it, so another instance may have taken it. "+sealedMayExist,
		path, http.StatusBadRequest, nil)
}

// poolNotTaken: an instance takes no sealed Pool orders from this account now.
// It says so to a repeated create too, also when the order exists, since a
// gateway that stops taking such creates goes on with the orders it has. So
// after an earlier sending nothing is settled, and a read may tell more: how
// the order stands, or that the time for reading it is over. This call knows
// its own attempts and what the job file records, where another sending of the
// body shows only once something signed has come back for it.
func poolNotTaken(outcome createOutcome, path string, firstSending bool) error {
	kind := SealedOutcomeUncertain
	message := "an instance of the gateway takes no sealed Pool orders from this account now (" + outcome.detail + "). " +
		"This body may have been sent before, and an earlier sending may have been accepted: " +
		"Open and Refresh the job first, once no other call is working on its job file. " + sealedMayExist
	if firstSending {
		kind = SealedOutcomeStopped
		message = "the gateway takes no sealed Pool orders from this account now (" + outcome.detail + "). " +
			"It did not take this sending of the body, and the SDK does not seal again by itself. " +
			"If anything else may have sent the same body (another call with this job file, or a RoundTripper of your HTTP client that sends a request again), an order may exist: " +
			"Open and Refresh the job first, once no other call is working on its job file. The job file and the stored body are kept. " +
			"As long as no acceptance is known, Resend can send the same bytes again once the gateway takes sealed Pool orders. " +
			"The answer is not signed, so it proves nothing about the batch."
	}
	e := createError(kind, outcome.reason, message, path, http.StatusBadRequest, nil)
	e.Param = outcome.param
	return e
}

const sealedKeyLostMessage = "The gateway reports that the sealing key was lost before the batch finished. " +
	"Keep the job file and any saved body private. As the owner, contact support with the " +
	"batch ID to request a refund of all charges for this job. If you still need results " +
	"after confirming the loss, submit a new batch with a new job file. " +
	"The SDK will not resubmit automatically."

// sealedExpiredMessage is what 410 batch_expired says of a batch, by its
// kind: a Pool order can be read for 25 days, the other sealed batches for 28.
func sealedExpiredMessage(batchID string) string {
	days := "28"
	if sealedfmt.IsPoolBatch(batchID) {
		days = "25"
	}
	return "The " + days + "-day read window from ended_at has closed. The gateway no longer serves " +
		"the results. Keep the job file and any results you saved."
}

// sealedPoolTakes is what the model or a term of a sealed Pool order may be,
// by the param of the answer that refuses one. named reports that param is
// something that the caller gave a create: errors name nothing else. "pool" is
// the block as a whole, or whether such orders are taken at all.
func sealedPoolTakes(param string) (rule string, named bool) {
	switch param {
	case "model":
		return `A Pool order takes a grade as its Model: "advanced", "professional" or "efficient", with or without "trustedrouter/" in front. `, true
	case "pool":
		return "", true
	case "pool.max_price":
		return `A Pool order takes as MaxPrice a percentage from "0.01%" to "10000%", with at most two decimal places ("85%", say). `, true
	case "pool.finish_within":
		return `A sealed Pool order takes a FinishWithin from 60 seconds to three days, as a whole number with s, m, h or d ("4h", say), and not "instant". `, true
	case "pool.on_deadline":
		return `A sealed Pool order needs OnDeadline "cancel". Left empty, it means "spot", which a sealed order cannot have. `, true
	case "pool.min_privacy":
		return `A sealed Pool order takes "confidential" as MinPrivacy, or none. `, true
	}
	return "", false
}

const sealedPoolTerms = "The model and the terms are part of what was sealed: to change one, create a new batch with a new job file."

// stopped: the gateway said no, and sending the same body again would not
// help now. After an answer about a key, an access, a route or a size limit
// on the way, the same bytes may go through later.
func stopped(outcome createOutcome, reply *sealedReply, path, batchID string) error {
	status := statusOf(reply)
	hint := ""
	switch {
	case status == http.StatusGone && outcome.reason == "sealing_key_lost":
		hint = " " + sealedKeyLostMessage
	case status == http.StatusGone && outcome.reason == "batch_expired":
		hint = " " + sealedExpiredMessage(batchID)
	case outcome.kind == outcomePoolTermRefused:
		rule, _ := sealedPoolTakes(outcome.param)
		hint = " " + rule + sealedPoolTerms
	}
	again := "sending the same body again would not help, and the SDK does not seal again by itself."
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusRequestEntityTooLarge:
		// A code that belongs to HTTP 410 conflicts with this status.
		// Keep the files without advising a resend.
		if outcome.reason != "batch_deleted" && outcome.reason != "batch_expired" && outcome.reason != "sealing_key_lost" {
			again = "sending the same body again now would not help, and the SDK does not seal again by itself. The job file and the stored body are kept: once that is put right, Resend sends the same bytes again."
		}
	}
	kind := SealedOutcomeStopped
	if outcome.kind == outcomeGone {
		kind = SealedOutcomeGone
	}
	e := createError(kind, outcome.reason, "the gateway said no ("+outcome.detail+"); "+again+hint+" The answer is not signed, so it proves nothing about the batch.", path, status, nil)
	e.Param = outcome.param
	return e
}

// rejected: the gateway found a request not valid. The detail is shown only
// when its signature verifies and it opens; otherwise the answer could not be
// checked. Either way nothing is sealed again.
func rejected(reply *sealedReply, view batchView, job jobFile, path string, external *ExternalResultKey) error {
	unchecked := func(err error) error {
		reason := formatReason(err)
		var sealedErr *SealedBatchError
		if errors.As(err, &sealedErr) {
			reason = sealedErr.Reason
		}
		return createError(SealedOutcomeUnchecked, "detail_unverified",
			"the gateway said a request was not valid, and its answer could not be checked ("+reason+"). The SDK stops and does not seal again.",
			path, http.StatusBadRequest, err)
	}
	detail, err := sealedfmt.DetailFromAnswer(reply.body)
	if err != nil {
		return unchecked(err)
	}
	key, err := resultKeyOf(job, external)
	if err != nil {
		return unchecked(err)
	}
	shown, err := sealedfmt.OpenValidationDetail(detail, view.batch, key, view.signingKey)
	if err != nil {
		return unchecked(err)
	}
	e := createError(SealedOutcomeRejected, "sealed_request_rejected",
		"request "+strconv.FormatInt(shown.Index, 10)+" is not valid ("+shown.Rule+"): "+shown.Message, path, http.StatusBadRequest, nil)
	e.Index, e.Rule, e.DetailMessage = shown.Index, shown.Rule, shown.Message
	return e
}

// --- reading ------------------------------------------------------------------

// evidenceFound is something the epoch signed for a batch, verified: a
// receipt, a final summary or an answer.
type evidenceFound struct {
	kind    string
	receipt []byte
}

// read is one read of the batch with its two headers.
func (r *sealedRuntime) read(ctx context.Context, view batchView, partial bool) (*sealedReply, error) {
	path := batchesPath + "/" + view.batch.ID
	if partial {
		path += "?partial=1"
	}
	return r.exchange(ctx, http.MethodGet, path, view.readHeaders(), nil, 0)
}

// evidenceIn is a receipt, a final summary or an answer in a read, verified
// with the key the client holds; no key and no statement is taken from the
// answer.
func evidenceIn(reply *sealedReply, view batchView) *evidenceFound {
	if reply == nil || reply.status != http.StatusOK {
		return nil
	}
	document, err := sealedfmt.ReadAnswer(reply.body, 0)
	if err != nil {
		return nil
	}
	return signedEvidence(document, view)
}

// Any verified receipt, summary or individual answer proves acceptance.
// Check each independently. Results still requires the whole signed set.
func signedEvidence(document map[string]json.RawMessage, view batchView) *evidenceFound {
	if string(document["sealed"]) != "true" {
		return nil
	}
	if receipt, err := sealedfmt.CheckBatchObjectForEpoch(document, view.batch, view.epoch, view.signingKey); err == nil {
		return &evidenceFound{kind: "receipt", receipt: receipt[:]}
	}
	if summary, err := sealedfmt.RebuildSummary(document); err == nil {
		if _, _, err := sealedfmt.CheckSummary(summary, view.batch, view.epoch, view.signingKey); err == nil {
			return &evidenceFound{kind: "summary"}
		}
	}
	var results []json.RawMessage
	if json.Unmarshal(document["results"], &results) == nil {
		for _, raw := range results {
			answer, err := sealedfmt.RebuildReturnedAnswer(raw)
			if err != nil {
				continue
			}
			if _, err := sealedfmt.CheckPartialAnswer(answer, view.batch, view.signingKey); err == nil {
				return &evidenceFound{kind: "answer"}
			}
		}
	}
	return nil
}

// acceptEvidence is for a finished read that failed a check: the job is
// accepted all the same where something else in the read, which its epoch
// signed for it, verifies on its own.
func (r *sealedRuntime) acceptEvidence(path string, job jobFile, document map[string]json.RawMessage, view batchView) (jobFile, error) {
	found := signedEvidence(document, view)
	if found == nil {
		return job, nil
	}
	return r.accept(path, job, found.receipt)
}

// evidence reads the batch by its id once and looks for what its epoch
// signed.
func (r *sealedRuntime) evidence(ctx context.Context, view batchView) *evidenceFound {
	reply, err := r.read(ctx, view, false)
	if err != nil {
		return nil
	}
	return evidenceIn(reply, view)
}

// gone is the error of a read that the gateway answered with anything but
// 200 or an answer that says another try may do better.
func gone(reply *sealedReply, job jobFile) error {
	code := reply.code(maxSealedAnswerBytes)
	switch {
	case reply.status == http.StatusGone && code == "batch_deleted":
		return readError(SealedOutcomeDeleted, code, "the batch was deleted; its answers are gone", reply.status, nil)
	case reply.status == http.StatusGone && code == "batch_expired":
		return readError(SealedOutcomeExpired, code, sealedExpiredMessage(job.BatchID), reply.status, nil)
	case reply.status == http.StatusGone && code == "sealing_key_lost":
		return readError(SealedOutcomeKeyLost, code, sealedKeyLostMessage, reply.status, nil)
	case reply.status == http.StatusNotFound && job.State == SealedStateAccepted:
		e := readError(SealedOutcomeNotFound, "not_found", "the gateway says it has no such batch, although the job file holds proof, signed by the epoch, that the batch was accepted", reply.status, nil)
		e.ProofOfAcceptance = true
		return e
	case reply.status == http.StatusNotFound:
		return readError(SealedOutcomeNotFound, "not_found", "the gateway says it has no such batch. A 404 is not signed and proves nothing: whether the batch exists is still not known", reply.status, nil)
	default:
		return readError(SealedOutcomeStopped, orWord(code, strconv.Itoa(reply.status)), "the read was answered "+describe(reply), reply.status, nil)
	}
}

// rereadable reports an answer after which another read may do better.
func rereadable(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// readAnswering is one read of the batch, read again on 503
// batch_format_newer, 503 sealing_key_unavailable and their like (another
// instance answers better), within the time allowed. Anything but a 200 ends
// it with an error; a 200 is read as an answer of the API.
func (r *sealedRuntime) readAnswering(ctx context.Context, view batchView, job jobFile, deadline time.Time, partial bool) (*sealedReply, map[string]json.RawMessage, error) {
	if _, err := sealedOwner(r.client.apiKey); err != nil {
		return nil, nil, err
	}
	pause := sealedFirstPause
	var last string
	for {
		reply, err := r.read(ctx, view, partial)
		if notSent(err) {
			return nil, nil, notSentError(err, "")
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, readError(SealedOutcomeUnavailable, stoppedReason(ctxErr, last), "the read was stopped", 0, ctxErr)
		}
		if err == nil && reply.status == http.StatusOK {
			document, err := sealedfmt.ReadAnswer(reply.body, 0)
			if err != nil {
				return nil, nil, checkError(err)
			}
			return reply, document, nil
		}
		if err != nil {
			reply = nil
		}
		if reply != nil && !rereadable(reply.status) {
			return nil, nil, gone(reply, job)
		}
		if reply != nil {
			last = reply.code(maxSealedAnswerBytes)
		}
		wait := pauseFor(retryAfterOf(reply), pause)
		pause = min(pause*2, sealedLastPause)
		if r.now().Add(wait).After(deadline) {
			return nil, nil, readError(SealedOutcomeUnavailable, "unavailable", "the read gave no usable answer in the time allowed: "+describe(reply), statusOf(reply), err)
		}
		if err := r.sleep(ctx, wait); err != nil {
			return nil, nil, readError(SealedOutcomeUnavailable, stoppedReason(err, last), "the read was stopped", 0, err)
		}
	}
}

func readTimeout(opts *SealedReadOptions) time.Duration {
	if opts == nil {
		return DefaultSealedReadTimeout
	}
	return orDefault(opts.Timeout, DefaultSealedReadTimeout)
}

func summaryOf(s sealedfmt.Summary) *SealedBatchSummary {
	return &SealedBatchSummary{Status: s.Status, Count: s.Count, Completed: s.Completed, Failed: s.Failed,
		CreatedAt: s.CreatedAt, FinalizedAt: s.FinalizedAt, EndedAt: s.EndedAt,
		Usage: SealedBatchUsage{PromptTokens: s.Usage.PromptTokens, CompletionTokens: s.Usage.CompletionTokens,
			CostMicrodollars: s.Usage.CostMicrodollars, IsBYOK: s.Usage.IsBYOK}}
}

func sealedOpen(b *Batches, jobFile string, opts *SealedOpenOptions) (*SealedBatchJob, error) {
	var external *ExternalResultKey
	if opts != nil {
		external = opts.ResultKey
	}
	r := b.sealedRuntime()
	job, err := readJobFile(jobFile)
	if err != nil {
		return nil, err
	}
	if external != nil {
		if _, err := resultKeyOf(job, external); err != nil && job.ResultKey.Seed == nil {
			return nil, err
		}
	}
	return r.newJob(jobFile, job, external), nil
}

func sealedState(j *SealedBatchJob) (string, error) {
	job, err := currentJob(j.JobFile, j.openedID)
	if err != nil {
		return "", err
	}
	return job.State, nil
}

func sealedRefresh(ctx context.Context, j *SealedBatchJob, opts *SealedReadOptions) (*SealedBatchStatus, error) {
	return j.sealedRuntime().refresh(ctx, j.JobFile, j.openedID, readTimeout(opts), &replacementHistory{})
}

// A Wait keeps the original predecessor and its first verified evidence
// together. Neither the path nor the signing material is part of this
// batch's ID, so subsequent file reads cannot supply them independently.
type replacementHistory struct {
	original *jobReplaces
	verified *ReplacedBatch
}

// refresh reads the job with its two headers: status and counts of a running
// job (and its receipt, checked, when the job file holds none yet); the
// summary of a job that has ended, checked.
func (r *sealedRuntime) refresh(ctx context.Context, path, expectedID string, timeout time.Duration, history *replacementHistory) (status *SealedBatchStatus, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	job, err := currentJob(path, expectedID)
	if err != nil {
		return nil, err
	}
	if _, err := sealedOwner(r.client.apiKey); err != nil {
		return nil, err
	}
	view, err := viewOf(job)
	if err != nil {
		return nil, err
	}
	if history.original == nil {
		history.original = job.Replaces
	}
	if history.original != nil {
		replaces := *history.original
		defer func() {
			report := r.replacedReport(ctx, path, replaces)
			if history.verified != nil {
				remembered := *history.verified
				remembered.JobFileFound = report.JobFileFound
				report = &remembered
			} else if report.Accepted {
				history.verified = report
			}
			if resultErr != nil {
				resultErr = withReplaced(resultErr, report, path, job.State)
			} else {
				status.Replaced = report
			}
		}()
	}
	reply, document, err := r.readAnswering(ctx, view, job, r.now().Add(timeout), false)
	if err != nil {
		return nil, err
	}
	status = &SealedBatchStatus{ID: job.BatchID}
	if _, ok := document["final"]; ok {
		summary, err := sealedfmt.RebuildSummary(document)
		var checked sealedfmt.Summary
		if err == nil {
			checked, _, err = sealedfmt.CheckSummary(summary, view.batch, view.epoch, view.signingKey)
		}
		if err != nil {
			// A valid independent answer still proves acceptance, even
			// though this read cannot report a verified job ending.
			accepted, saveErr := r.acceptEvidence(path, job, document, view)
			if saveErr != nil {
				return nil, saveErr
			}
			job = accepted
			return nil, checkError(err)
		}
		accepted, err := r.accept(path, job, nil)
		if err != nil {
			return nil, err
		}
		job = accepted
		status.Summary, status.Ended = summaryOf(checked), true
	} else if _, ok := document["seal"]; ok {
		if receipt, err := sealedfmt.CheckBatchObjectForEpoch(document, view.batch, view.epoch, view.signingKey); err == nil {
			status.ReceiptVerified = true
			accepted, err := r.accept(path, job, receipt[:])
			if err != nil {
				return nil, err
			}
			job = accepted
		} else {
			status.ReceiptReason = formatReason(err)
		}
	}
	status.State = job.State

	if raw, ok := document["status"]; ok && len(raw) > 0 && raw[0] == '"' {
		_ = json.Unmarshal(raw, &status.Status) //nolint:errcheck,gosec // G104: a JSON string as read; an empty status is none.
		status.Status = batchLabel(status.Status)
	}
	if status.Summary != nil {
		status.Status = status.Summary.Status
	}
	if raw, ok := document["request_counts"]; ok && len(raw) > 0 && raw[0] == '{' {
		_ = json.Unmarshal(raw, &status.RequestCounts) //nolint:errcheck,gosec // G104: counts are shown as given, or not at all.
	}
	if retryAfter := retryAfterOf(reply); retryAfter != nil {
		status.RetryAfter = time.Duration(*retryAfter * float64(time.Second))
	}
	return status, nil
}

// withReplaced adds what a read found of the job this one replaces to the
// error of this job's read.
func withReplaced(err error, report *ReplacedBatch, path, state string) error {
	var sealedErr *SealedBatchError
	if !errors.As(err, &sealedErr) {
		return err
	}
	out := *sealedErr
	out.Replaced = report
	out.JobFile, out.JobState = path, state
	if report.Accepted {
		where := "its job file is " + report.JobFile
		if !report.JobFileFound {
			where = "its job file (" + report.JobFile + ") cannot be found; it alone opens that batch's answers"
		}
		out.Message += ". The batch this job replaces (" + report.BatchID + ") was accepted after all, by something its epoch signed; " +
			where + ". This job's own state is still " + state + "."
	} else {
		out.Message += ". Nothing that its epoch signed was found for the batch this job replaces (" + report.BatchID + ")."
	}
	return &out
}

// replacedReport reads the job this one replaces by its id, with its header
// and enc, and checks what comes back with that job's own result-signing
// key. Its file stays as it is.
func (r *sealedRuntime) replacedReport(ctx context.Context, path string, replaces jobReplaces) *ReplacedBatch {
	report := &ReplacedBatch{BatchID: replaces.BatchID, JobFile: replaces.JobFile}
	if view, err := newBatchView(replaces.Header, replaces.Enc, replaces.EpochID, replaces.ResultSigningKey); err == nil {
		if found := r.evidence(ctx, view); found != nil {
			report.Accepted, report.Evidence = true, found.kind
		}
	}
	candidates := []string{replaces.JobFile}
	if !filepath.IsAbs(replaces.JobFile) {
		candidates = append([]string{filepath.Join(filepath.Dir(path), replaces.JobFile)}, candidates...)
	}
	for _, candidate := range candidates {
		if old, err := readJobFile(candidate); err == nil && old.BatchID == replaces.BatchID &&
			old.Epoch.ID == replaces.EpochID && bytes.Equal(old.Epoch.ResultSigningKey, replaces.ResultSigningKey) {
			report.JobFileFound = true
		}
	}
	return report
}

func sealedWait(ctx context.Context, j *SealedBatchJob, timeout time.Duration) (*SealedBatchStatus, error) {
	if timeout <= 0 {
		return nil, requestError("invalid_timeout", "Wait needs a positive time to wait", -1, nil)
	}
	return j.sealedRuntime().wait(ctx, j.JobFile, j.openedID, timeout)
}

// wait reads the job until it has ended, with the pauses the gateway
// suggests.
func (r *sealedRuntime) wait(ctx context.Context, path, expectedID string, timeout time.Duration) (*SealedBatchStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline := r.now().Add(timeout)
	pause := sealedWaitFirstPause
	var history replacementHistory
	var previous *ReplacedBatch
	var state string
	stop := func(err error) error {
		var e *SealedBatchError
		if previous != nil && errors.As(err, &e) && e.Replaced == nil {
			return withReplaced(err, previous, path, state)
		}
		return err
	}
	for {
		status, err := r.refresh(ctx, path, expectedID, max(0, deadline.Sub(r.now())), &history)
		if err != nil {
			var e *SealedBatchError
			if errors.Is(err, context.DeadlineExceeded) && errors.As(err, &e) {
				out := *e
				out.Outcome = SealedOutcomeTimeout
				err = &out
			}
			return nil, stop(err)
		}
		state, previous = status.State, status.Replaced
		if ctx.Err() != nil || !r.now().Before(deadline) {
			cause := ctx.Err()
			if cause == nil {
				cause = context.DeadlineExceeded
			}
			return nil, stop(readError(SealedOutcomeTimeout, stoppedReason(cause, ""), "the wait ended before completion", 0, cause))
		}
		if status.Ended {
			return status, nil
		}
		delay := max(pause, status.RetryAfter)
		pause = min(pause*3/2, sealedWaitLastPause)
		if r.now().Add(delay).After(deadline) {
			return nil, stop(readError(SealedOutcomeTimeout, "timeout", "the job had not ended when the time allowed was over (its status was "+namedStatus(status.Status)+")", 0, nil))
		}
		if err := r.sleep(ctx, delay); err != nil {
			return nil, stop(readError(SealedOutcomeTimeout, stoppedReason(err, ""), "the wait was stopped", 0, err))
		}
	}
}

// resultOf is one opened answer as the caller gets it: custom_id, response
// and error of today's result object; a member that is missing or null is
// left empty.
func resultOf(p sealedfmt.PlacedAnswer, plaintext []byte, partial bool) SealedBatchResult {
	result := SealedBatchResult{Index: p.Answer.Index, Run: p.Run, Plaintext: plaintext, Partial: partial}
	var members map[string]json.RawMessage
	if json.Unmarshal(plaintext, &members) != nil {
		return result
	}
	if raw := members["custom_id"]; len(raw) > 0 && raw[0] == '"' {
		_ = json.Unmarshal(raw, &result.CustomID) //nolint:errcheck,gosec // G104: a string as read, or none.
	}
	for name, target := range map[string]*json.RawMessage{"response": &result.Response, "error": &result.Error} {
		if raw := members[name]; len(raw) > 0 && string(raw) != "null" {
			*target = raw
		}
	}
	return result
}

// A partial read has no summary. Each item is checked independently and
// any failure identifies its original position, even if the item itself
// does not carry a usable index.
type partialAnswer struct {
	position int
	placed   sealedfmt.PlacedAnswer
}

type partialRead struct {
	verified []partialAnswer
	reports  []*SealedBatchError
}

func (p *partialRead) report(position int, err error) {
	e := checkError(err)
	if errors.Is(err, sealedfmt.ErrAnswerSet) {
		e.Reason = "answer_index"
	}
	e.PartialPosition = &position
	e.Message = "check " + strconv.Itoa(e.Check) + " refused the partial answer at position " + strconv.Itoa(position) + " (" + e.Reason + ")"
	p.reports = append(p.reports, e)
}

func (p *partialRead) check(elements []json.RawMessage, view batchView) {
	for position, element := range elements {
		answer, err := sealedfmt.RebuildReturnedAnswer(element)
		if err != nil {
			p.report(position, &sealedfmt.CheckError{Check: 2, Index: -1, Err: sealedfmt.ErrSpelling})
			continue
		}
		placed, err := sealedfmt.CheckPartialAnswer(answer, view.batch, view.signingKey)
		if err != nil {
			p.report(position, err)
			continue
		}
		p.verified = append(p.verified, partialAnswer{position: position, placed: placed})
	}
}

func (p *partialRead) yieldResults(view batchView, key hpke.PrivateKey, yield func(SealedBatchResult, error) bool) {
	// A Pool job may have several answers at an index. Preserve their
	// original order and take the first that verifies and opens.
	slices.SortStableFunc(p.verified, func(a, b partialAnswer) int {
		return cmp.Compare(a.placed.Answer.Index, b.placed.Answer.Index)
	})
	last := int64(-1)
	for _, item := range p.verified {
		if item.placed.Answer.Index == last {
			continue
		}
		plaintext, err := sealedfmt.OpenPlacedAnswer(item.placed, view.batch, key)
		if err != nil {
			p.report(item.position, err)
			continue
		}
		last = item.placed.Answer.Index
		if !yield(resultOf(item.placed, plaintext, true), nil) {
			return
		}
	}
	slices.SortFunc(p.reports, func(a, b *SealedBatchError) int {
		return *a.PartialPosition - *b.PartialPosition
	})
	for _, report := range p.reports {
		if !yield(SealedBatchResult{}, report) {
			return
		}
	}
}

func sealedResults(ctx context.Context, j *SealedBatchJob, opts *SealedReadOptions, partial bool) iter.Seq2[SealedBatchResult, error] {
	r := j.sealedRuntime()
	timeout := readTimeout(opts)
	return func(yield func(SealedBatchResult, error) bool) {
		var part *partialRead
		if partial {
			part = &partialRead{}
		}
		view, key, placed, err := r.checkedAnswers(ctx, j.JobFile, j.openedID, j.resultKey, timeout, part)
		if err != nil {
			yield(SealedBatchResult{}, err)
			return
		}
		if part != nil {
			part.yieldResults(view, key, yield)
			return
		}
		for _, p := range placed {
			plaintext, err := sealedfmt.OpenPlacedAnswer(p, view.batch, key)
			if err != nil {
				yield(SealedBatchResult{}, checkError(err))
				return
			}
			if !yield(resultOf(p, plaintext, false), nil) {
				return
			}
		}
	}
}

// checkedAnswers reads the job's answers and makes every check but the
// opening: for a finished job, checks 1 to 3 over the whole set; for a job
// given up before it ended (partial), each answer that exists on its own.
// Nothing is opened here, and the job is accepted once something its epoch
// signed has verified.
func (r *sealedRuntime) checkedAnswers(ctx context.Context, path, expectedID string, external *ExternalResultKey, timeout time.Duration, partial *partialRead) (batchView, hpke.PrivateKey, []sealedfmt.PlacedAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	job, err := currentJob(path, expectedID)
	if err != nil {
		return batchView{}, nil, nil, err
	}
	view, err := viewOf(job)
	if err != nil {
		return batchView{}, nil, nil, err
	}
	key, err := resultKeyOf(job, external)
	if err != nil {
		return batchView{}, nil, nil, err
	}
	_, document, err := r.readAnswering(ctx, view, job, r.now().Add(timeout), partial != nil)
	if err != nil {
		return batchView{}, nil, nil, err
	}
	_, ended := document["final"]
	if partial != nil {
		if string(document["sealed"]) != "true" {
			return batchView{}, nil, nil, checkError(sealedfmt.ErrNotSealed)
		}
		if ended {
			return batchView{}, nil, nil, readError(SealedOutcomeNotPartial, "not_partial", "the job ended with its summary; Results gives its whole set of answers", 0, nil)
		}
		var id string
		if json.Unmarshal(document["id"], &id) != nil || id != view.batch.ID {
			return batchView{}, nil, nil, checkError(sealedfmt.ErrBatchID)
		}
		var elements []json.RawMessage
		raw := document["results"]
		if string(document["partial"]) != "true" || len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &elements) != nil {
			return batchView{}, nil, nil, checkError(sealedfmt.ErrAnswer)
		}
		partial.check(elements, view)
		if len(partial.verified) > 0 {
			if _, err := r.accept(path, job, nil); err != nil {
				return batchView{}, nil, nil, err
			}
		}
		return view, key, nil, nil
	}
	if !ended {
		var status string
		if raw := document["status"]; len(raw) > 0 && raw[0] == '"' {
			_ = json.Unmarshal(raw, &status) //nolint:errcheck,gosec // G104: a JSON string as read; an empty status is none.
		}
		return batchView{}, nil, nil, readError(SealedOutcomeNotFinished, "not_finished", "the job has not ended (its status is "+strconv.Quote(namedStatus(status))+"); its answers are served once it has", 0, nil)
	}
	var set sealedfmt.CheckedSet
	summary, answers, err := sealedfmt.FinishedParts(document)
	if err == nil {
		set, err = sealedfmt.CheckAnswers(summary, answers, view.batch, view.epoch, view.signingKey)
	}
	if err != nil {
		// No answer is given. The summary, or one answer, can prove the job's
		// acceptance all the same.
		if _, saveErr := r.acceptEvidence(path, job, document, view); saveErr != nil {
			return batchView{}, nil, nil, saveErr
		}
		return batchView{}, nil, nil, checkError(err)
	}
	if _, err := r.accept(path, job, nil); err != nil {
		return batchView{}, nil, nil, err
	}
	return view, key, set.Answers, nil
}

func sealedDelete(ctx context.Context, j *SealedBatchJob, opts *SealedReadOptions) error {
	return j.sealedRuntime().delete(ctx, j.JobFile, j.openedID, readTimeout(opts))
}

// delete deletes a finished job's answers on the gateway's side. The job
// file stays.
func (r *sealedRuntime) delete(ctx context.Context, path, expectedID string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := sealedOwner(r.client.apiKey); err != nil {
		return err
	}
	job, err := currentJob(path, expectedID)
	if err != nil {
		return err
	}
	view, err := viewOf(job)
	if err != nil {
		return err
	}
	deadline := r.now().Add(timeout)
	var last string
	pause := sealedFirstPause
	for {
		reply, err := r.exchange(ctx, http.MethodDelete, batchesPath+"/"+view.batch.ID, view.readHeaders(), nil, maxSealedAnswerBytes)
		if notSent(err) {
			return notSentError(err, path)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return readError(SealedOutcomeUnavailable, stoppedReason(ctxErr, last), "the delete was stopped", 0, ctxErr)
		}
		if err != nil {
			reply = nil
		}
		if reply != nil {
			code := reply.code(maxSealedAnswerBytes)
			switch {
			case reply.status == http.StatusOK:
				return nil
			case reply.status == http.StatusNotFound:
				return readError(SealedOutcomeNotDeleted, "not_found", "nothing was deleted: the gateway does not delete batches at this time, or says it has no such batch", reply.status, nil)
			case reply.status == http.StatusConflict && code == "batch_format_old":
				return readError(SealedOutcomeFormatOld, code, "this batch is older than deleting and is removed by age", reply.status, nil)
			case reply.status == http.StatusConflict && code == "batch_not_finished":
				return readError(SealedOutcomeNotFinished, code, "the job has not ended, or is being finished; only a finished job's answers are deleted", reply.status, nil)
			case !rereadable(reply.status):
				return readError(SealedOutcomeStopped, orWord(code, strconv.Itoa(reply.status)), "the delete was answered "+describe(reply), reply.status, nil)
			}
		}
		if reply != nil {
			last = reply.code(maxSealedAnswerBytes)
		}
		wait := pauseFor(retryAfterOf(reply), pause)
		pause = min(pause*2, sealedLastPause)
		if r.now().Add(wait).After(deadline) {
			return readError(SealedOutcomeUnavailable, "unavailable", "the delete gave no usable answer in the time allowed: "+describe(reply), statusOf(reply), err)
		}
		if err := r.sleep(ctx, wait); err != nil {
			return readError(SealedOutcomeUnavailable, stoppedReason(err, last), "the delete was stopped", 0, err)
		}
	}
}

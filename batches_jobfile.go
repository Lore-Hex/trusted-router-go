//go:build go1.26

package trustedrouter

// batches_jobfile.go is the SEALED JOB FILE (sealed batches, step 4, "The
// sealed job file"): one JSON file, readable by its owner only, that holds
// everything needed to fetch, verify and open a sealed batch's answers: the
// header, enc, the result key, the epoch's id and result-signing key, and what
// the client verified before it sealed. Nothing on the gateway's side can
// replace it. Its layout is the one every SDK writes and reads, so a batch
// sealed by one SDK is read by another from its job file.
//
// The result key's private half is private_seed: 32 bytes for its suite's
// DeriveKeyPair, in the clear. It is as secret as the answers; it is never
// printed, logged or put into an error (resultSeed formats as a placeholder).
// A reader derives the key pair from the seed and refuses the file when the
// public key it gets is not the one the file holds. A result key kept
// elsewhere is named by external instead; a file holds exactly one of the two.
//
// The body file beside it holds the exact bytes of the create's body, so a
// create whose outcome is not known can be sent again byte for byte.
//
// Both files are created with mode 0600 where the operating system keeps
// POSIX modes (Linux, macOS). Windows does not: there a file takes the access
// rules of the folder it is created in, so keep job files in a folder only
// you can read.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

const (
	jobFileVersion  = 1
	maxJobFileBytes = 64 << 20
	jobFileMode     = 0o600
)

// resultSeed is the result key's private seed. It formats as a placeholder
// with every verb, so that no %v of a job file prints it.
type resultSeed [sealedfmt.ResultSeedSize]byte

// Format writes a placeholder in place of the seed.
func (resultSeed) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[private seed withheld]") //nolint:errcheck // fmt's own buffer; Format has no error to return.
}

// jobResultKey is the job file's result_key.
type jobResultKey struct {
	Suite     string
	PublicKey []byte
	// Seed is the private seed; nil for a key kept elsewhere.
	Seed *resultSeed
	// External names a key kept elsewhere; empty for a seed.
	External string
}

// jobEpoch is the job file's epoch: the one the create was sealed under.
type jobEpoch struct {
	ID               string
	ResultSigningKey []byte
	SealNotAfter     int64
	OpenNotAfter     int64
}

// keyEvidence is what the client verified before it sealed: the key document
// with its attestation token, and the custody list with its bundle.
type keyEvidence struct {
	Document      []byte
	Att           string
	CustodyList   []byte
	CustodyBundle []byte
}

// jobReplaces is what a job made by sealing the requests of another job
// again keeps of that job: what a read of it and the check of the read's
// answer need, and the name of its file. Nothing of its result key.
type jobReplaces struct {
	BatchID          string
	Header           []byte
	Enc              []byte
	EpochID          string
	ResultSigningKey []byte
	JobFile          string
}

// jobFile is a sealed job file.
type jobFile struct {
	BatchID     string
	Endpoint    string
	Model       string
	Count       int64
	Header      []byte
	Enc         []byte
	ResultKey   jobResultKey
	Epoch       jobEpoch
	KeyEvidence keyEvidence
	State       string
	// Body names the body file beside the job file; empty once accepted.
	Body string
	// Receipt is the receipt's 64 bytes, once one verified; nil before.
	Receipt []byte
	// Refusal is the signed refusal in its one spelling, once one verified.
	Refusal  []byte
	Replaces *jobReplaces
	// CustomIDs is one custom id for each request; nil when left out.
	CustomIDs []string
}

// accepted is the job once something the epoch signed for it has verified:
// the body file is no longer named, and a receipt it holds already stays.
func (j jobFile) accepted(receipt []byte) jobFile {
	j.State = SealedStateAccepted
	j.Refusal = nil
	j.Body = ""
	if receipt != nil {
		j.Receipt = slices.Clone(receipt)
	}
	return j
}

// refused is the job once a signed refusal verified and a read found nothing.
func (j jobFile) refused(refusal []byte) jobFile {
	j.State = SealedStateRefused
	j.Refusal = slices.Clone(refusal)
	return j
}

// bodyFileName is the body file's name beside the job file: x.sealed.json
// gives x.sealed.body.
func bodyFileName(jobPath string) string {
	name := filepath.Base(jobPath)
	return strings.TrimSuffix(name, ".json") + ".body"
}

// --- writing ---------------------------------------------------------------

// appendJSONText appends s as a JSON string in printable ASCII: the quotation
// mark, the backslash and the control characters escaped, and every other
// character outside space to tilde as \u escapes (a pair of them beyond the
// BMP), as the Python SDK writes a job file (json.dumps with ensure_ascii). s is valid UTF-8 (jobFileBytes refuses a job that does
// not reopen as itself).
func appendJSONText(out []byte, s string) []byte {
	const digits = "0123456789abcdef"
	out = append(out, '"')
	for _, r := range s {
		switch r {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		default:
			switch {
			case r < 0x20 || (r >= 0x7f && r <= 0xffff):
				out = append(out, '\\', 'u', digits[r>>12&0xf], digits[r>>8&0xf], digits[r>>4&0xf], digits[r&0xf])
			case r > 0xffff:
				high, low := utf16.EncodeRune(r)
				for _, half := range []rune{high, low} {
					out = append(out, '\\', 'u', digits[half>>12&0xf], digits[half>>8&0xf], digits[half>>4&0xf], digits[half&0xf])
				}
			default:
				out = append(out, byte(r))
			}
		}
	}
	return append(out, '"')
}

// jsonWriter writes a JSON object's members in their order, compact.
type jsonWriter struct {
	out   []byte
	first []bool
}

func (w *jsonWriter) open() {
	w.out = append(w.out, '{')
	w.first = append(w.first, true)
}

func (w *jsonWriter) close() {
	w.out = append(w.out, '}')
	w.first = w.first[:len(w.first)-1]
}

func (w *jsonWriter) name(name string) {
	if !w.first[len(w.first)-1] {
		w.out = append(w.out, ',')
	}
	w.first[len(w.first)-1] = false
	w.out = appendJSONText(w.out, name)
	w.out = append(w.out, ':')
}

func (w *jsonWriter) text(name, value string) {
	w.name(name)
	w.out = appendJSONText(w.out, value)
}

func (w *jsonWriter) base64(name string, value []byte) {
	w.text(name, base64.StdEncoding.EncodeToString(value))
}

func (w *jsonWriter) integer(name string, value int64) {
	w.name(name)
	w.out = strconv.AppendInt(w.out, value, 10)
}

func (w *jsonWriter) object(name string) {
	w.name(name)
	w.open()
}

// encodeJobFile writes the job file: compact JSON in ASCII, the members in
// the order of the design's layout, with no trailing white space.
func encodeJobFile(j jobFile) []byte {
	w := &jsonWriter{}
	w.open()
	w.integer("v", jobFileVersion)
	w.text("batch_id", j.BatchID)
	w.text("endpoint", j.Endpoint)
	w.text("model", j.Model)
	w.integer("count", j.Count)
	w.base64("header", j.Header)
	w.base64("enc", j.Enc)
	w.object("result_key")
	w.text("suite", j.ResultKey.Suite)
	w.base64("public_key", j.ResultKey.PublicKey)
	if j.ResultKey.Seed != nil {
		w.base64("private_seed", j.ResultKey.Seed[:])
	}
	if j.ResultKey.External != "" {
		w.text("external", j.ResultKey.External)
	}
	w.close()
	w.object("epoch")
	w.text("id", j.Epoch.ID)
	w.base64("result_signing_key", j.Epoch.ResultSigningKey)
	w.integer("seal_not_after", j.Epoch.SealNotAfter)
	w.integer("open_not_after", j.Epoch.OpenNotAfter)
	w.close()
	w.object("key_evidence")
	w.base64("document", j.KeyEvidence.Document)
	w.text("att", j.KeyEvidence.Att)
	w.base64("custody_list", j.KeyEvidence.CustodyList)
	w.base64("custody_bundle", j.KeyEvidence.CustodyBundle)
	w.close()
	w.text("state", j.State)
	if j.Body != "" {
		w.text("body", j.Body)
	}
	if j.Receipt != nil {
		w.base64("receipt", j.Receipt)
	}
	if j.Refusal != nil {
		w.base64("refusal", j.Refusal)
	}
	if r := j.Replaces; r != nil {
		w.object("replaces")
		w.text("batch_id", r.BatchID)
		w.base64("header", r.Header)
		w.base64("enc", r.Enc)
		w.object("epoch")
		w.text("id", r.EpochID)
		w.base64("result_signing_key", r.ResultSigningKey)
		w.close()
		w.text("job_file", r.JobFile)
		w.close()
	}
	if j.CustomIDs != nil {
		w.name("custom_ids")
		w.out = append(w.out, '[')
		for i, id := range j.CustomIDs {
			if i > 0 {
				w.out = append(w.out, ',')
			}
			w.out = appendJSONText(w.out, id)
		}
		w.out = append(w.out, ']')
	}
	w.close()
	return w.out
}

// jobFileBytes returns the job file's bytes, read back before they are
// written: a job that would not reopen as itself (a result key kept elsewhere
// under an empty name, say) is refused here, before anything is written or
// sent.
func jobFileBytes(j jobFile) ([]byte, error) {
	raw := encodeJobFile(j)
	reopened, err := decodeJobFile(raw)
	if err != nil {
		return nil, jobFileError("job_file_invalid", "the job file would not reopen ("+err.Error()+"); it is not written", "", err)
	}
	if !sameJobFile(reopened, j) {
		return nil, jobFileError("job_file_invalid", "the job file would not reopen as it was written; it is not written", "", nil)
	}
	return raw, nil
}

// sameJobFile reports whether two job files hold the same values.
func sameJobFile(a, b jobFile) bool {
	sameReplaces := (a.Replaces == nil) == (b.Replaces == nil)
	if sameReplaces && a.Replaces != nil {
		x, y := a.Replaces, b.Replaces
		sameReplaces = x.BatchID == y.BatchID && bytes.Equal(x.Header, y.Header) && bytes.Equal(x.Enc, y.Enc) &&
			x.EpochID == y.EpochID && bytes.Equal(x.ResultSigningKey, y.ResultSigningKey) && x.JobFile == y.JobFile
	}
	sameSeed := (a.ResultKey.Seed == nil) == (b.ResultKey.Seed == nil) &&
		(a.ResultKey.Seed == nil || *a.ResultKey.Seed == *b.ResultKey.Seed)
	return sameReplaces && sameSeed &&
		a.BatchID == b.BatchID && a.Endpoint == b.Endpoint && a.Model == b.Model && a.Count == b.Count &&
		bytes.Equal(a.Header, b.Header) && bytes.Equal(a.Enc, b.Enc) &&
		a.ResultKey.Suite == b.ResultKey.Suite && bytes.Equal(a.ResultKey.PublicKey, b.ResultKey.PublicKey) &&
		a.ResultKey.External == b.ResultKey.External &&
		a.Epoch.ID == b.Epoch.ID && bytes.Equal(a.Epoch.ResultSigningKey, b.Epoch.ResultSigningKey) &&
		a.Epoch.SealNotAfter == b.Epoch.SealNotAfter && a.Epoch.OpenNotAfter == b.Epoch.OpenNotAfter &&
		bytes.Equal(a.KeyEvidence.Document, b.KeyEvidence.Document) && a.KeyEvidence.Att == b.KeyEvidence.Att &&
		bytes.Equal(a.KeyEvidence.CustodyList, b.KeyEvidence.CustodyList) &&
		bytes.Equal(a.KeyEvidence.CustodyBundle, b.KeyEvidence.CustodyBundle) &&
		a.State == b.State && a.Body == b.Body && bytes.Equal(a.Receipt, b.Receipt) &&
		(a.Receipt == nil) == (b.Receipt == nil) && bytes.Equal(a.Refusal, b.Refusal) &&
		(a.Refusal == nil) == (b.Refusal == nil) && slices.Equal(a.CustomIDs, b.CustomIDs) &&
		(a.CustomIDs == nil) == (b.CustomIDs == nil)
}

// newSuffix is the random part of the temporary names of one writer, so that
// two writers never share one.
func newSuffix() (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(suffix[:]), nil
}

// temporaryName is a hidden name beside path for a file being written.
func temporaryName(path, suffix string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"."+suffix+".tmp")
}

// writeTemporary writes a file under a temporary name beside path, readable
// and writable by its owner only, through fill, and syncs it. If fill or the
// write fails, nothing is left.
func writeTemporary(path, suffix string, fill func(w io.Writer) error) (string, error) {
	temporary := temporaryName(path, suffix)
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, jobFileMode) //nolint:gosec // G304: a fresh name beside the caller's job file.
	if err != nil {
		return "", err
	}
	buffered := bufio.NewWriterSize(file, 1<<20)
	err = fill(buffered)
	if err == nil {
		err = buffered.Flush()
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(temporary) //nolint:errcheck,gosec // G104: best-effort cleanup of a file this call made; the write's error is returned.
		return "", err
	}
	return temporary, nil
}

// syncDirectory syncs a directory, so that a name given in it lasts. Where a
// directory cannot be synced (Windows), it does nothing.
func syncDirectory(dir string) {
	if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the job file's own directory.
		_ = d.Sync()  //nolint:errcheck,gosec // G104: not every platform syncs a directory.
		_ = d.Close() //nolint:errcheck,gosec // G104: a read-only handle.
	}
}

// existsAlready is the refusal of a name that is taken.
func existsAlready(path string) error {
	return jobFileError("job_file_exists", filepath.Base(path)+" exists already; it is not replaced", path, fs.ErrExist)
}

// giveName gives a written file its name, which fails if anything is there:
// a hard link, or where the file system has none, the name taken first with
// O_EXCL and the written file then put in its place. Either way a file that
// is there, or appears meanwhile, is never replaced.
func giveName(temporary, path string) error {
	err := os.Link(temporary, path)
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return existsAlready(path)
	}
	placeholder, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, jobFileMode) //nolint:gosec // G304: the caller's job file, which must not exist yet.
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return existsAlready(path)
		}
		return err
	}
	_ = placeholder.Close() //nolint:errcheck,gosec // G104: an empty file only holds the name.
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(path) //nolint:errcheck,gosec // G104: the placeholder this call made.
		return err
	}
	return nil
}

// writeNewFile writes a file that must not exist yet: under a temporary
// name with suffix, synced, then given its name, which fails if anything is
// there. If anything fails, nothing is left at either name.
func writeNewFile(path, suffix string, fill func(w io.Writer) error) error {
	temporary, err := writeTemporary(path, suffix, fill)
	if err != nil {
		return err
	}
	defer os.Remove(temporary) //nolint:errcheck // The name was given by a link; the temporary name goes either way.
	if err := giveName(temporary, path); err != nil {
		return err
	}
	syncDirectory(filepath.Dir(path))
	return nil
}

// writeReplacingFile writes a file in place of the one at path, at once: a
// reader sees the old bytes or the new ones.
func writeReplacingFile(path string, data []byte) error {
	suffix, err := newSuffix()
	if err != nil {
		return err
	}
	temporary, err := writeTemporary(path, suffix, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
	if err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary) //nolint:errcheck,gosec // G104: best-effort cleanup; the rename's error is returned.
		return err
	}
	syncDirectory(filepath.Dir(path))
	return nil
}

// removeFile removes a private temporary file that may be gone already.
func removeFile(path string) {
	if err := os.Remove(path); err == nil {
		syncDirectory(filepath.Dir(path))
	}
}

// --- reading ---------------------------------------------------------------

// jobFileError is a SealedBatchError of the kind job_file.
func jobFileError(reason, message, path string, cause error) *SealedBatchError {
	return &SealedBatchError{Kind: SealedErrorJobFile, Reason: reason, Message: message, JobFile: path, Index: -1, Err: cause}
}

func refusedJobFile(message string) error {
	return jobFileError("job_file_invalid", message, "", nil)
}

// jobObject reads a JSON object of the job file with exactly the required
// members and some of the optional ones. As in an API answer, the last
// value of a repeated name counts, including in nested objects.
func jobObject(raw json.RawMessage, what string, required, optional []string) (map[string]json.RawMessage, error) {
	members, err := sealedfmt.ReadAnswer(raw, 0)
	if err != nil {
		return nil, refusedJobFile(what + " must be an object")
	}
	for _, name := range required {
		if _, ok := members[name]; !ok {
			return nil, refusedJobFile(what + " must hold " + strings.Join(required, ", "))
		}
	}
	for name := range members {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return nil, refusedJobFile(what + " holds a member it may not")
		}
	}
	return members, nil
}

// jobString reads a JSON string that is not empty.
func jobString(raw json.RawMessage, what string) (string, error) {
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil || value == "" {
		return "", refusedJobFile(what + " must be a non-empty string")
	}
	return value, nil
}

// jobInteger reads a whole number by its binary64 value, as in an API answer.
func jobInteger(raw json.RawMessage, what string) (int64, error) {
	value, ok := sealedfmt.JobInteger(raw)
	if !ok {
		return 0, refusedJobFile(what + " must be a whole number")
	}
	return value, nil
}

// jobBytes reads standard base64 with padding in its one spelling, of size
// bytes when size is not 0.
func jobBytes(raw json.RawMessage, what string, size int) ([]byte, error) {
	text, err := jobString(raw, what)
	if err != nil {
		return nil, refusedJobFile(what + " must be standard base64")
	}
	value, ok := sealedfmt.DecodeBase64(text)
	if !ok {
		return nil, refusedJobFile(what + " must be standard base64")
	}
	if size != 0 && len(value) != size {
		return nil, refusedJobFile(what + " must be " + strconv.Itoa(size) + " bytes")
	}
	return value, nil
}

// jobHex32 reads 32 lowercase hex digits.
func jobHex32(raw json.RawMessage, what string) (string, error) {
	text, err := jobString(raw, what)
	if err != nil {
		return "", err
	}
	if _, ok := sealedfmt.ParseEpochID(text); !ok {
		return "", refusedJobFile(what + " must be 32 lowercase hex digits")
	}
	return text, nil
}

// bareName reads a file name beside the job file: no directory, no
// separator.
func bareName(raw json.RawMessage, what string) (string, error) {
	name, err := jobString(raw, what)
	if err != nil {
		return "", err
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") || strings.ContainsRune(name, os.PathSeparator) {
		return "", refusedJobFile(what + " must be a bare file name beside the job file")
	}
	return name, nil
}

// decodeJobFile reads a job file, checked to hold together: the id is the
// hash of the header and enc, the endpoint, model, count and result key are
// the header's, and the seed gives the public key.
func decodeJobFile(raw []byte) (jobFile, error) {
	if len(raw) > maxJobFileBytes {
		return jobFile{}, refusedJobFile("the job file is too large")
	}
	if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
		return jobFile{}, refusedJobFile("the job file is not JSON in UTF-8")
	}
	top, err := jobObject(raw, "the job file",
		[]string{"v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key", "epoch", "key_evidence", "state"},
		[]string{"body", "receipt", "refusal", "replaces", "custom_ids"})
	if err != nil {
		return jobFile{}, err
	}
	version, ok := sealedfmt.JobInteger(top["v"])
	if ok && version > jobFileVersion {
		return jobFile{}, jobFileError("job_file_newer", "this job file needs a newer SDK", "", nil)
	}
	if !ok || version != jobFileVersion {
		return jobFile{}, jobFileError("job_file_version", "this SDK reads job files of version 1", "", nil)
	}
	var j jobFile
	if j.Header, err = jobBytes(top["header"], "header", 0); err != nil {
		return jobFile{}, err
	}
	if j.Enc, err = jobBytes(top["enc"], "enc", 0); err != nil {
		return jobFile{}, err
	}
	batch, err := sealedfmt.NewBatch(j.Header, j.Enc)
	if err != nil {
		return jobFile{}, refusedJobFile("the header or enc is not a sealed batch's")
	}
	if j.BatchID, err = jobString(top["batch_id"], "batch_id"); err != nil {
		return jobFile{}, err
	}
	if j.BatchID != batch.ID {
		return jobFile{}, jobFileError("job_file_mismatch", "batch_id is not the hash of the header and enc", "", nil)
	}
	if j.Endpoint, err = jobString(top["endpoint"], "endpoint"); err != nil {
		return jobFile{}, err
	}
	if j.Model, err = jobString(top["model"], "model"); err != nil {
		return jobFile{}, err
	}
	if j.Count, err = jobInteger(top["count"], "count"); err != nil {
		return jobFile{}, err
	}
	if j.Endpoint != batch.Header.Endpoint || j.Model != batch.Header.Model || j.Count != batch.Header.Count {
		return jobFile{}, jobFileError("job_file_mismatch", "the endpoint, model or count is not the header's", "", nil)
	}
	if j.ResultKey, err = decodeResultKey(top["result_key"]); err != nil {
		return jobFile{}, err
	}
	if j.ResultKey.Suite != batch.Header.ResultSuite || !bytes.Equal(j.ResultKey.PublicKey, batch.Header.ResultKey) {
		return jobFile{}, jobFileError("job_file_mismatch", "the result key is not the header's", "", nil)
	}
	epoch, err := jobObject(top["epoch"], "epoch", []string{"id", "result_signing_key", "seal_not_after", "open_not_after"}, nil)
	if err != nil {
		return jobFile{}, err
	}
	if j.Epoch.ID, err = jobHex32(epoch["id"], "epoch.id"); err != nil {
		return jobFile{}, err
	}
	if j.Epoch.ResultSigningKey, err = jobBytes(epoch["result_signing_key"], "epoch.result_signing_key", 32); err != nil {
		return jobFile{}, err
	}
	if j.Epoch.SealNotAfter, err = jobInteger(epoch["seal_not_after"], "epoch.seal_not_after"); err != nil {
		return jobFile{}, err
	}
	if j.Epoch.OpenNotAfter, err = jobInteger(epoch["open_not_after"], "epoch.open_not_after"); err != nil {
		return jobFile{}, err
	}
	evidence, err := jobObject(top["key_evidence"], "key_evidence", []string{"document", "att", "custody_list", "custody_bundle"}, nil)
	if err != nil {
		return jobFile{}, err
	}
	if j.KeyEvidence.Document, err = jobBytes(evidence["document"], "key_evidence.document", 0); err != nil {
		return jobFile{}, err
	}
	if j.KeyEvidence.Att, err = jobString(evidence["att"], "key_evidence.att"); err != nil {
		return jobFile{}, err
	}
	if j.KeyEvidence.CustodyList, err = jobBytes(evidence["custody_list"], "key_evidence.custody_list", 0); err != nil {
		return jobFile{}, err
	}
	if j.KeyEvidence.CustodyBundle, err = jobBytes(evidence["custody_bundle"], "key_evidence.custody_bundle", 0); err != nil {
		return jobFile{}, err
	}
	if !j.matchesDocument(batch.Header) {
		return jobFile{}, jobFileError("job_file_epoch_mismatch", "the epoch or sealing key does not match the saved document", "", nil)
	}
	if j.State, err = jobString(top["state"], "state"); err != nil {
		return jobFile{}, err
	}
	if j.State != SealedStateSealed && j.State != SealedStateAccepted && j.State != SealedStateRefused {
		return jobFile{}, refusedJobFile("state must be sealed, accepted or refused")
	}
	if raw, ok := top["body"]; ok {
		if j.Body, err = bareName(raw, "body"); err != nil {
			return jobFile{}, err
		}
	}
	if raw, ok := top["receipt"]; ok {
		if j.Receipt, err = jobBytes(raw, "receipt", sealedfmt.SignatureSize); err != nil {
			return jobFile{}, err
		}
	}
	if raw, ok := top["refusal"]; ok {
		if j.Refusal, err = jobBytes(raw, "refusal", 0); err != nil {
			return jobFile{}, err
		}
		refusal, err := sealedfmt.ParseRefusal(j.Refusal)
		if err != nil {
			return jobFile{}, refusedJobFile("refusal is not a signed refusal in its one spelling")
		}
		if refusal.Epoch.String() != j.Epoch.ID || refusal.BatchID != batch.ID ||
			sealedfmt.VerifyRefusal(j.Epoch.ResultSigningKey, refusal, batch.HeaderHash) != nil {
			return jobFile{}, jobFileError("job_file_refusal", "the refusal does not verify for this batch and epoch", "", nil)
		}
	}
	if (j.Body != "") != (j.State != SealedStateAccepted) ||
		(j.Refusal != nil) != (j.State == SealedStateRefused) ||
		(j.Receipt != nil && j.State != SealedStateAccepted) {
		return jobFile{}, jobFileError("job_file_state", "the body, receipt or refusal disagrees with the job state", "", nil)
	}
	if j.Receipt != nil && sealedfmt.VerifyReceipt(j.Epoch.ResultSigningKey, j.Receipt, batch.ID, batch.HeaderHash) != nil {
		return jobFile{}, jobFileError("job_file_receipt", "the receipt does not verify for this batch", "", nil)
	}
	if raw, ok := top["replaces"]; ok {
		if j.Replaces, err = decodeReplaces(raw); err != nil {
			return jobFile{}, err
		}
		if j.Replaces.BatchID == j.BatchID {
			return jobFile{}, jobFileError("job_file_replaces", "a job cannot replace itself", "", nil)
		}
	}
	if raw, ok := top["custom_ids"]; ok {
		var ids []json.RawMessage
		if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &ids) != nil || int64(len(ids)) != j.Count {
			return jobFile{}, refusedJobFile("custom_ids must be one string for each request")
		}
		j.CustomIDs = make([]string, 0, len(ids))
		for _, id := range ids {
			var value string
			if len(id) == 0 || id[0] != '"' || json.Unmarshal(id, &value) != nil {
				return jobFile{}, refusedJobFile("custom_ids must be one string for each request")
			}
			j.CustomIDs = append(j.CustomIDs, value)
		}
	}
	return j, nil
}

// decodeResultKey reads the job file's result_key: its suite, its public key
// and exactly one of private_seed and external. A seed has to give the public
// key.
func decodeResultKey(raw json.RawMessage) (jobResultKey, error) {
	members, err := jobObject(raw, "result_key", []string{"suite", "public_key"}, []string{"private_seed", "external"})
	if err != nil {
		return jobResultKey{}, err
	}
	var key jobResultKey
	if key.Suite, err = jobString(members["suite"], "result_key.suite"); err != nil {
		return jobResultKey{}, err
	}
	size, ok := sealedfmt.PublicKeySize(key.Suite)
	if !ok {
		return jobResultKey{}, refusedJobFile("result_key.suite is not a suite of sealed batches")
	}
	if key.PublicKey, err = jobBytes(members["public_key"], "result_key.public_key", size); err != nil {
		return jobResultKey{}, err
	}
	seedRaw, hasSeed := members["private_seed"]
	externalRaw, hasExternal := members["external"]
	if hasSeed == hasExternal {
		return jobResultKey{}, refusedJobFile("result_key holds exactly one of private_seed and external")
	}
	if hasExternal {
		if key.External, err = jobString(externalRaw, "result_key.external"); err != nil {
			return jobResultKey{}, err
		}
		return key, nil
	}
	seedBytes, err := jobBytes(seedRaw, "result_key.private_seed", sealedfmt.ResultSeedSize)
	if err != nil {
		return jobResultKey{}, err
	}
	seed := new(resultSeed)
	copy(seed[:], seedBytes)
	clear(seedBytes)
	_, public, err := sealedfmt.DeriveResultKey(key.Suite, seed[:])
	if err != nil || !bytes.Equal(public, key.PublicKey) {
		return jobResultKey{}, jobFileError("job_file_seed_mismatch", "the job file's private_seed does not give its public_key; the file is refused", "", nil)
	}
	key.Seed = seed
	return key, nil
}

// decodeReplaces reads the job file's replaces: a sealed batch's header and
// enc that hash to its id, the epoch's id and result-signing key, and the name
// of its job file.
func decodeReplaces(raw json.RawMessage) (*jobReplaces, error) {
	members, err := jobObject(raw, "replaces", []string{"batch_id", "header", "enc", "epoch", "job_file"}, nil)
	if err != nil {
		return nil, err
	}
	var r jobReplaces
	if r.Header, err = jobBytes(members["header"], "replaces.header", 0); err != nil {
		return nil, err
	}
	if r.Enc, err = jobBytes(members["enc"], "replaces.enc", 0); err != nil {
		return nil, err
	}
	batch, err := sealedfmt.NewBatch(r.Header, r.Enc)
	if err != nil {
		return nil, refusedJobFile("replaces does not hold a sealed batch's header and enc")
	}
	if r.BatchID, err = jobString(members["batch_id"], "replaces.batch_id"); err != nil {
		return nil, err
	}
	if r.BatchID != batch.ID {
		return nil, jobFileError("job_file_replaces", "replaces.batch_id is not the hash of its header and enc", "", nil)
	}
	epoch, err := jobObject(members["epoch"], "replaces.epoch", []string{"id", "result_signing_key"}, nil)
	if err != nil {
		return nil, err
	}
	if r.EpochID, err = jobHex32(epoch["id"], "replaces.epoch.id"); err != nil {
		return nil, err
	}
	if r.ResultSigningKey, err = jobBytes(epoch["result_signing_key"], "replaces.epoch.result_signing_key", 32); err != nil {
		return nil, err
	}
	if r.JobFile, err = jobString(members["job_file"], "replaces.job_file"); err != nil {
		return nil, err
	}
	return &r, nil
}

// openRegular checks the file name and the opened file against each other.
func openRegular(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	file, err := openJobHandle(path)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close() //nolint:errcheck,gosec // G104: preserve the read error.
		return nil, fs.ErrInvalid
	}
	return file, nil
}

// readJobFile reads the job file at path. A refusal names the file.
func readJobFile(path string) (jobFile, error) {
	return readJobMatching(path, "")
}

func readJobMatching(path, expectedID string) (jobFile, error) {
	file, err := openRegular(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return jobFile{}, jobFileError("job_file_missing", "no job file at "+filepath.Base(path), path, err)
		}
		return jobFile{}, jobFileError("job_file_unreadable", "the job file "+filepath.Base(path)+" cannot be read", path, err)
	}
	defer file.Close() //nolint:errcheck // A read-only handle.
	raw, err := io.ReadAll(io.LimitReader(file, maxJobFileBytes+1))
	if err != nil {
		return jobFile{}, jobFileError("job_file_unreadable", "the job file "+filepath.Base(path)+" cannot be read", path, err)
	}
	j, err := decodeJobFile(raw)
	if err == nil && expectedID != "" && j.BatchID != expectedID {
		return jobFile{}, jobFileError("job_file_changed", filepath.Base(path)+" now holds another batch", path, nil)
	}
	if err == nil && j.Body != "" && j.Body != bodyFileName(path) {
		err = refusedJobFile("body must name the companion of this job file")
	}
	if err != nil {
		var sealedErr *SealedBatchError
		if errors.As(err, &sealedErr) {
			sealedErr.JobFile = path
			sealedErr.Message = filepath.Base(path) + ": " + sealedErr.Message
		}
		return jobFile{}, err
	}
	return j, nil
}

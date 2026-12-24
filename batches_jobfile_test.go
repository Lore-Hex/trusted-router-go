//go:build go1.26

package trustedrouter

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// The sealed job file: its layout, read strictly; the seed and the public key
// it must give; and files written owner-only and at once, a new one never in
// place of another.

// vectorJob is a job file of the vectors' managed X-Wing case of answers.json:
// its header, enc and result key, under the epoch that signed it.
func vectorJob(t *testing.T) jobFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name      string `json:"name"`
			HeaderB64 string `json:"header_b64"`
			EncB64    string `json:"enc_b64"`
			Epoch     string `json:"epoch"`
			ResultKey struct {
				Suite     string `json:"suite"`
				SeedHex   string `json:"seed_hex"`
				PublicB64 string `json:"public_b64"`
			} `json:"result_key"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		if c.Name != "managed-xwing" {
			continue
		}
		header, _ := base64.StdEncoding.DecodeString(c.HeaderB64)
		enc, _ := base64.StdEncoding.DecodeString(c.EncB64)
		batch, err := sealedfmt.NewBatch(header, enc)
		if err != nil {
			t.Fatal(err)
		}
		public, _ := base64.StdEncoding.DecodeString(c.ResultKey.PublicB64)
		seed := new(resultSeed)
		copy(seed[:], mustHex(t, c.ResultKey.SeedHex))
		epochs := loadStandInEpochs(t)
		return jobFile{
			BatchID: batch.ID, Endpoint: batch.Header.Endpoint, Model: batch.Header.Model, Count: batch.Header.Count,
			Header: header, Enc: enc,
			ResultKey: jobResultKey{Suite: c.ResultKey.Suite, PublicKey: public, Seed: seed},
			Epoch: jobEpoch{ID: c.Epoch, ResultSigningKey: epochs["epoch"].signingPublic(),
				SealNotAfter: epochs["epoch"].sealNotAfter, OpenNotAfter: epochs["epoch"].openNotAfter},
			KeyEvidence: keyEvidence{Document: epochs["epoch"].document(), Att: "header.claims.signature", CustodyList: []byte("list"), CustodyBundle: []byte("bundle")},
			State:       SealedStateSealed, Body: "x.sealed.body",
			CustomIDs: []string{"a", "\u00e9", "\U0001F600"},
		}
	}
	t.Fatal("no managed-xwing case")
	return jobFile{}
}

func TestTheJobFileReadsBackAsItWasWritten(t *testing.T) {
	job := vectorJob(t)
	raw, err := jobFileBytes(job)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte(`{"v":1,"batch_id":"`+job.BatchID+`","endpoint":"`)) || !bytes.HasSuffix(raw, []byte("]}")) {
		t.Errorf("the job file is %.120s", raw)
	}
	// ASCII, as every SDK writes it: what is beyond ASCII is escaped.
	for _, c := range raw {
		if c >= 0x80 {
			t.Fatal("the job file is not ASCII")
		}
	}
	if !bytes.Contains(raw, []byte(`"custom_ids":["a","\u00e9","\ud83d\ude00"]`)) {
		t.Errorf("the custom ids are written as %s", raw[bytes.Index(raw, []byte(`"custom_ids"`)):])
	}
	order := []string{`"v"`, `"batch_id"`, `"endpoint"`, `"model"`, `"count"`, `"header"`, `"enc"`, `"result_key"`, `"suite"`, `"public_key"`, `"private_seed"`,
		`"epoch"`, `"id"`, `"result_signing_key"`, `"seal_not_after"`, `"open_not_after"`, `"key_evidence"`, `"document"`, `"att"`,
		`"custody_list"`, `"custody_bundle"`, `"state"`, `"body"`, `"custom_ids"`}
	at := 0
	for _, name := range order {
		next := bytes.Index(raw[at:], []byte(name))
		if next < 0 {
			t.Fatalf("%s is not where the layout puts it", name)
		}
		at += next
	}
	again, err := decodeJobFile(raw)
	if err != nil || !sameJobFile(again, job) {
		t.Fatalf("the job file reads back as %+v: %v", again, err)
	}
	// A receipt and a refusal belong to separate states.
	batch, err := sealedfmt.NewBatch(job.Header, job.Enc)
	if err != nil {
		t.Fatal(err)
	}
	epoch := loadStandInEpochs(t)["epoch"]
	refused := job.refused((&standIn{}).refusal(&standInJob{batch: batch, epoch: epoch}, "seal_window_closed", nil))
	raw, err = jobFileBytes(refused)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := decodeJobFile(raw); err != nil || !sameJobFile(again, refused) {
		t.Fatalf("a refused job file did not round trip: %v", err)
	}
	message, err := sealedfmt.ReceiptMessage(batch.ID, batch.HeaderHash)
	if err != nil {
		t.Fatal(err)
	}
	job = refused.accepted(epoch.sign(message))
	if job.Refusal != nil {
		t.Fatal("a refusal stayed after acceptance")
	}
	previousEnc := bytes.Clone(job.Enc)
	previousEnc[0] ^= 1
	previousID, err := sealedfmt.BatchID(job.Header, previousEnc)
	if err != nil {
		t.Fatal(err)
	}
	job.Replaces = &jobReplaces{BatchID: previousID, Header: job.Header, Enc: previousEnc, EpochID: job.Epoch.ID, ResultSigningKey: job.Epoch.ResultSigningKey, JobFile: "../old/first.sealed.json"}
	if raw, err = jobFileBytes(job); err != nil {
		t.Fatal(err)
	}
	if again, err := decodeJobFile(raw); err != nil || !sameJobFile(again, job) {
		t.Fatalf("a full job file reads back as %+v: %v", again, err)
	}
	// A result key kept elsewhere.
	job.ResultKey.Seed, job.ResultKey.External = nil, "hsm:slot-1"
	if raw, err = jobFileBytes(job); err != nil || bytes.Contains(raw, []byte("private_seed")) {
		t.Fatalf("a job with an external key: %v", err)
	}
	if again, err := decodeJobFile(raw); err != nil || again.ResultKey.External != "hsm:slot-1" || again.ResultKey.Seed != nil {
		t.Fatalf("a job with an external key reads back as %+v: %v", again.ResultKey, err)
	}
	// A job that would not reopen as itself is refused before it is written.
	job.ResultKey.External = ""
	if _, err := jobFileBytes(job); asSealedError(t, err).Reason != "job_file_invalid" {
		t.Errorf("a job file with neither a seed nor an external key: %v", err)
	}
}

func TestAJobFileIsReadStrictly(t *testing.T) {
	job := vectorJob(t)
	raw, err := jobFileBytes(job)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	// Stock JSON accepts the last value and numbers by binary64 value.
	for name, variant := range map[string]string{
		"a member given twice":            strings.Replace(text, `"state":"sealed"`, `"state":"sealed","state":"sealed"`, 1),
		"a member given twice, deep down": strings.Replace(text, `"suite":`, `"suite":"x","suite":`, 1),
		"a version written 1.0":           strings.Replace(text, `{"v":1,`, `{"v":1.0,`, 1),
		"a count with a fraction":         strings.Replace(text, `"count":3`, `"count":3.0`, 1),
	} {
		again, err := decodeJobFile([]byte(variant))
		if text == variant || err != nil || !sameJobFile(again, job) {
			t.Errorf("%s did not read as the same job: %v", name, err)
		}
	}
	seedB64 := base64.StdEncoding.EncodeToString(job.ResultKey.Seed[:])
	otherSeed := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for name, c := range map[string]struct {
		text   string
		reason string
	}{
		"wrong last state":              {strings.Replace(text, `"state":"sealed"`, `"state":"sealed","state":"wrong"`, 1), "job_file_invalid"},
		"wrong last suite":              {strings.Replace(text, `"public_key":`, `"suite":"x","public_key":`, 1), "job_file_invalid"},
		"an unknown member":             {strings.Replace(text, `"state":`, `"extra":1,"state":`, 1), "job_file_invalid"},
		"a missing member":              {strings.Replace(text, `"model":"`+job.Model+`",`, ``, 1), "job_file_invalid"},
		"version 2":                     {strings.Replace(text, `{"v":1,`, `{"v":2,`, 1), "job_file_newer"},
		"a version written 1.5":         {strings.Replace(text, `{"v":1,`, `{"v":1.5,`, 1), "job_file_version"},
		"another batch id":              {strings.Replace(text, job.BatchID, "batch_"+strings.Repeat("0", 32), 1), "job_file_mismatch"},
		"another model":                 {strings.Replace(text, `"model":"`+job.Model, `"model":"x`+job.Model, 1), "job_file_mismatch"},
		"another count":                 {strings.Replace(text, `"count":3`, `"count":4`, 1), "job_file_mismatch"},
		"a non-integral count":          {strings.Replace(text, `"count":3`, `"count":3.5`, 1), "job_file_invalid"},
		"a seed of another key":         {strings.Replace(text, seedB64, otherSeed, 1), "job_file_seed_mismatch"},
		"a seed and an external key":    {strings.Replace(text, `"private_seed":`, `"external":"x","private_seed":`, 1), "job_file_invalid"},
		"base64 not in its spelling":    {strings.Replace(text, `"att":`, `"custody_bundle_x":1,"att":`, 1), "job_file_invalid"},
		"an unknown state":              {strings.Replace(text, `"state":"sealed"`, `"state":"done"`, 1), "job_file_invalid"},
		"a body in another directory":   {strings.Replace(text, `"body":"x.sealed.body"`, `"body":"../x.sealed.body"`, 1), "job_file_invalid"},
		"a body that is a dot":          {strings.Replace(text, `"body":"x.sealed.body"`, `"body":".."`, 1), "job_file_invalid"},
		"a receipt of 63 bytes":         {strings.Replace(text, `"body":`, `"receipt":"`+base64.StdEncoding.EncodeToString(make([]byte, 63))+`","body":`, 1), "job_file_invalid"},
		"a refusal not in its spelling": {strings.Replace(text, `"body":`, `"refusal":"`+base64.StdEncoding.EncodeToString([]byte(`{"x":1}`))+`","body":`, 1), "job_file_invalid"},
		"custom ids one short":          {strings.Replace(text, `["a","\u00e9","\ud83d\ude00"]`, `["a","b"]`, 1), "job_file_invalid"},
		"a custom id that is a number":  {strings.Replace(text, `["a","\u00e9","\ud83d\ude00"]`, `["a",1,"c"]`, 1), "job_file_invalid"},
		"an epoch id in upper case":     {strings.Replace(text, `"id":"`+job.Epoch.ID, `"id":"`+strings.ToUpper(job.Epoch.ID), 1), "job_file_invalid"},
		"a byte order mark":             {"\xef\xbb\xbf" + text, "job_file_invalid"},
		"not UTF-8":                     {strings.Replace(text, `"a",`, "\"\xff\",", 1), "job_file_invalid"},
		"not JSON":                      {text[:len(text)/2], "job_file_invalid"},
		"a list":                        {"[" + text + "]", "job_file_invalid"},
	} {
		if c.text == text {
			t.Fatalf("%s: the job file is unchanged", name)
		}
		_, err := decodeJobFile([]byte(c.text))
		if e := asSealedError(t, err); e.Reason != c.reason || e.Kind != SealedErrorJobFile {
			t.Errorf("%s: %+v", name, e)
		}
		if err != nil && strings.Contains(err.Error(), seedB64) {
			t.Errorf("%s: the error holds the seed", name)
		}
	}
	if _, err := decodeJobFile(make([]byte, maxJobFileBytes+1)); err == nil {
		t.Error("a job file over its limit was read")
	}
}

func TestTheSeedIsNeverPrinted(t *testing.T) {
	job := vectorJob(t)
	seedB64 := base64.StdEncoding.EncodeToString(job.ResultKey.Seed[:])
	seedHex := fmt.Sprintf("%x", job.ResultKey.Seed[:])
	for _, text := range []string{
		fmt.Sprint(job), fmt.Sprintf("%+v", job), fmt.Sprintf("%#v", job), fmt.Sprintf("%v", *job.ResultKey.Seed),
		fmt.Sprintf("%x", *job.ResultKey.Seed), fmt.Sprintf("%s", job.ResultKey.Seed), fmt.Sprintf("%d", *job.ResultKey.Seed),
	} {
		if strings.Contains(text, seedB64) || strings.Contains(text, seedHex) || strings.Contains(text, fmt.Sprintf("%d", job.ResultKey.Seed[:])) {
			t.Errorf("the seed is printed: %.200s", text)
		}
	}
}

func TestFilesAreWrittenOwnerOnlyAtOnceAndNeverInPlaceOfAnother(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.sealed.json")
	write := func(data string) func(io.Writer) error {
		return func(w io.Writer) error { _, err := io.WriteString(w, data); return err }
	}
	if err := writeNewFile(path, "1", write("first")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("the file's mode is %v", info.Mode())
		}
	}
	err := writeNewFile(path, "2", write("second"))
	if e := asSealedError(t, err); e.Reason != "job_file_exists" || !errors.Is(err, fs.ErrExist) {
		t.Errorf("a file written in place of another: %+v", e)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "first" {
		t.Errorf("the file holds %q", raw)
	}
	// A fill that fails leaves nothing behind.
	failing := errors.New("sealing stopped")
	if err := writeNewFile(filepath.Join(dir, "b.sealed.body"), "3", func(io.Writer) error { return failing }); !errors.Is(err, failing) {
		t.Errorf("a failed fill: %v", err)
	}
	// A state write replaces the file at once and leaves no temporary file.
	if err := writeReplacingFile(path, []byte("updated")); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "updated" {
		t.Errorf("the file holds %q", raw)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "a.sealed.json" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("the directory holds %q", names)
	}
	if bodyFileName(path) != "a.sealed.body" || bodyFileName("orders") != "orders.body" {
		t.Errorf("body file names %q %q", bodyFileName(path), bodyFileName("orders"))
	}
	if _, err := readJobFile(filepath.Join(dir, "missing.json")); asSealedError(t, err).Reason != "job_file_missing" {
		t.Errorf("a missing job file: %v", err)
	}
	if _, err := readJobFile(path); !strings.Contains(asSealedError(t, err).Error(), "a.sealed.json") {
		t.Errorf("a refusal of a job file does not name it: %v", err)
	}
}

// TestJobFileTextsAreWrittenAsThePythonSDKWritesThem pins the job file's
// strings to json.dumps with ensure_ascii, which the Python SDK writes them
// with: the spellings below are what Python 3 prints for each.
func TestJobFileTextsAreWrittenAsThePythonSDKWritesThem(t *testing.T) {
	for value, python := range map[string]string{
		"a\"b\\c": `"a\"b\\c"`,
		"tab\u0009here\u000anl\u000d\u0008\u000c": `"tab\there\nnl\r\b\f"`,
		"\u0000\u001f\u007f":                      `"\u0000\u001f\u007f"`,
		"\u00e9\u2028":                            `"\u00e9\u2028"`,
		"\U0001f600":                              `"\ud83d\ude00"`,
		"plain ~":                                 `"plain ~"`,
	} {
		if got := string(appendJSONText(nil, value)); got != python {
			t.Errorf("%q is written %s, Python writes %s", value, got, python)
		}
	}
}

// The key of a suite that this client does not know is left alone, as the
// sealing key's check leaves it. One of a suite that it knows has to match its
// id, whether or not the job was sealed to it.
func TestSavedDocumentMayHaveAKeyOfAnotherSuite(t *testing.T) {
	zeros := strings.Repeat("0", 32)
	for _, test := range []struct {
		name string
		key  map[string]any
		kept bool
	}{
		{"another suite", map[string]any{"key_id": zeros, "suite": "another", "public_key": []byte{1}}, true},
		{"another suite without a key id", map[string]any{"suite": "another", "public_key": []byte{1}}, false},
		{"another suite with a short key id", map[string]any{"key_id": zeros[1:], "suite": "another", "public_key": []byte{1}}, false},
		{"another suite with a key id in capitals", map[string]any{"key_id": strings.Repeat("A", 32), "suite": "another", "public_key": []byte{1}}, false},
		{"another suite with a key id that is not hex", map[string]any{"key_id": strings.Repeat("x", 32), "suite": "another", "public_key": []byte{1}}, false},
		{"another suite without a key", map[string]any{"key_id": zeros, "suite": "another"}, false},
		{"no suite", map[string]any{"key_id": zeros, "public_key": []byte{1}}, false},
		{"a known suite with another key id", map[string]any{"key_id": zeros, "suite": sealedfmt.SuiteX25519, "public_key": make([]byte, 32)}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			job := vectorJob(t)
			var document map[string]any
			if err := json.Unmarshal(job.KeyEvidence.Document, &document); err != nil {
				t.Fatal(err)
			}
			epoch := document["epochs"].([]any)[0].(map[string]any)
			epoch["keys"] = append(epoch["keys"].([]any), test.key)
			var err error
			if job.KeyEvidence.Document, err = json.Marshal(document); err != nil {
				t.Fatal(err)
			}
			// The job file is read back before it is written.
			if _, err := jobFileBytes(job); (err == nil) != test.kept {
				t.Errorf("the job file is kept: %v, want %v: %v", err == nil, test.kept, err)
			}
		})
	}
}

func TestSavedDocumentMustNameTheJob(t *testing.T) {
	job := vectorJob(t)
	header, err := sealedfmt.ParseHeader(job.Header)
	if err != nil {
		t.Fatal(err)
	}
	if !job.matchesDocument(header) {
		t.Fatal("the stand-in document does not match")
	}
	for _, field := range []string{"epoch_id", "created_at", "seal_not_after", "open_not_after", "keys", "result_signing_key"} {
		t.Run("missing_"+field, func(t *testing.T) {
			changed := job
			changed.KeyEvidence.Document = bytes.Replace(job.KeyEvidence.Document, []byte(`"`+field+`":`), []byte(`"unknown":`), 1)
			if changed.matchesDocument(header) {
				t.Fatal("accepted a document missing " + field)
			}
		})
	}
	for _, field := range []string{"v", "as_of", "custody_list", "issued_at", "sha256", "epochs", "alg", "key_id", "public_key", "suite"} {
		t.Run("wrong_"+field, func(t *testing.T) {
			changed := job
			changed.KeyEvidence.Document = bytes.Replace(job.KeyEvidence.Document, []byte(`"`+field+`":`), []byte(`"`+field+`":null,"unknown":`), 1)
			if changed.matchesDocument(header) {
				t.Fatal("accepted a null " + field)
			}
		})
	}
	doc := documentObject(job.KeyEvidence.Document)
	var entries []json.RawMessage
	if err := json.Unmarshal(doc["epochs"], &entries); err != nil {
		t.Fatal(err)
	}
	repeated := append(entries, entries[0])
	doc["epochs"], err = json.Marshal(repeated)
	if err != nil {
		t.Fatal(err)
	}
	changed := job
	changed.KeyEvidence.Document, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if changed.matchesDocument(header) {
		t.Fatal("accepted a repeated epoch")
	}
	other := documentObject(loadStandInEpochs(t)["other-epoch"].document())
	var otherEntries []json.RawMessage
	if err := json.Unmarshal(other["epochs"], &otherEntries); err != nil {
		t.Fatal(err)
	}
	for _, secondPreferred := range []bool{false, true} {
		var two []map[string]json.RawMessage
		for i, entry := range []json.RawMessage{entries[0], otherEntries[0]} {
			epoch := documentObject(entry)
			if i == 0 || secondPreferred {
				epoch["preferred"] = json.RawMessage("true")
			}
			two = append(two, epoch)
		}
		doc["epochs"], err = json.Marshal(two)
		if err != nil {
			t.Fatal(err)
		}
		changed.KeyEvidence.Document, err = json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if changed.matchesDocument(header) == secondPreferred {
			t.Errorf("second preferred epoch %v: wrong verdict", secondPreferred)
		}
	}
	for name, change := range map[string]struct{ before, after string }{
		"repeated version":     {`"v":1`, `"v":1,"v":1`},
		"wrong algorithm":      {`"Ed25519"`, `"other"`},
		"wrong preferred type": {`"created_at":`, `"preferred":null,"created_at":`},
		"negative time":        {`"as_of":`, `"as_of":-`},
		"large time":           {`"as_of":`, `"as_of":9007199254740993,"old":`},
		"invalid key id":       {`"key_id":"`, `"key_id":"x`},
		"key out of order":     {`"created_at":`, `"created_at":9007199254740992,"old":`},
	} {
		changed.KeyEvidence.Document = bytes.Replace(job.KeyEvidence.Document, []byte(change.before), []byte(change.after), 1)
		if changed.matchesDocument(header) {
			t.Errorf("accepted %s", name)
		}
	}
}

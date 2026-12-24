//go:build go1.26

package trustedrouter

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

func readBatchVector(t *testing.T, name string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatalf("unexpected %s format: %v", name, err)
	}
}

type jobFileCase struct {
	Variant string `json:"variant"`
	Job     string `json:"job_file_json"`
	Expect  struct {
		Accepted      bool   `json:"accepted"`
		WrittenAsRead bool   `json:"written_as_read"`
		Writer        string `json:"writer_json"`
		Rule          string `json:"rule"`
		Reason        string `json:"reason"`
	} `json:"expect"`
	ResultKey *struct {
		Seed    string `json:"seed_hex"`
		Private string `json:"private_hex"`
		Public  string `json:"public_b64"`
	} `json:"result_key"`
	Answer *struct {
		Returned  string `json:"returned_json"`
		Plaintext string `json:"plaintext"`
	} `json:"answer"`
}

func jobFileVectors(t *testing.T) []jobFileCase {
	t.Helper()
	var file struct {
		Set   string        `json:"set"`
		About string        `json:"about"`
		Cases []jobFileCase `json:"cases"`
	}
	readBatchVector(t, "job-file.json", &file)
	if file.Set != "job file" || len(file.Cases) < 41 {
		t.Fatal("missing job file cases")
	}
	return file.Cases
}

// Every refused job file breaks just one rule. Map each reference reason
// to the corresponding SDK error and check it on the same bytes.
func TestJobFileVectors(t *testing.T) {
	reasons := map[string]string{
		"job_file_seed_mismatch":       "job_file_seed_mismatch",
		"job_file_header_mismatch":     "job_file_mismatch",
		"job_file_not_json":            "job_file_invalid",
		"job_file_unknown_member":      "job_file_invalid",
		"job_file_missing_member":      "job_file_invalid",
		"job_file_invalid_value":       "job_file_invalid",
		"job_file_newer":               "job_file_newer",
		"job_file_version":             "job_file_version",
		"job_file_batch_id":            "job_file_mismatch",
		"job_file_result_key_mismatch": "job_file_mismatch",
		"job_file_epoch_mismatch":      "job_file_epoch_mismatch",
		"job_file_state":               "job_file_state",
		"job_file_receipt":             "job_file_receipt",
		"job_file_refusal":             "job_file_refusal",
		"job_file_custom_ids":          "job_file_invalid",
		"job_file_replaces":            "job_file_replaces",
	}
	for _, c := range jobFileVectors(t) {
		t.Run(c.Variant, func(t *testing.T) {
			job, err := decodeJobFile([]byte(c.Job))
			if !c.Expect.Accepted {
				got := asSealedError(t, err)
				want := reasons[c.Expect.Reason]
				if got.Kind != SealedErrorJobFile || want == "" || got.Reason != want {
					t.Fatalf("rule %s: got %s, want %s", c.Expect.Rule, got.Reason, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := c.Expect.Writer
			if c.Expect.WrittenAsRead {
				want = c.Job
			}
			raw, err := jobFileBytes(job)
			if err != nil || string(raw) != want {
				t.Fatalf("job file bytes differ: %v", err)
			}
			if c.Answer == nil && c.ResultKey == nil {
				return
			}
			if c.Answer == nil || c.ResultKey == nil {
				t.Fatal("incomplete answer vector")
			}
			kem := hpke.DHKEM(ecdh.X25519())
			if job.ResultKey.Suite == sealedfmt.SuiteXWing {
				kem = hpke.MLKEM768X25519()
			}
			// Load the vector before comparing serialized values. X25519
			// vectors list bytes before clamping, while Bytes clamps them.
			given, err := kem.NewPrivateKey(mustHex(t, c.ResultKey.Private))
			if err != nil {
				t.Fatal(err)
			}
			var external *ExternalResultKey
			if job.ResultKey.External != "" {
				external, err = NewExternalResultKey(job.ResultKey.External, given)
				if err != nil {
					t.Fatal(err)
				}
			} else if !bytes.Equal(mustHex(t, c.ResultKey.Seed), job.ResultKey.Seed[:]) ||
				base64.StdEncoding.EncodeToString(job.ResultKey.PublicKey) != c.ResultKey.Public {
				t.Fatal("different stored seed or public key")
			}
			key, err := resultKeyOf(job, external)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := key.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			expected, err := given.Bytes()
			if err != nil || !bytes.Equal(stored, expected) {
				t.Fatal("different private half")
			}
			view, err := viewOf(job)
			if err != nil {
				t.Fatal(err)
			}
			a, err := sealedfmt.CheckPartialAnswer([]byte(c.Answer.Returned), view.batch, view.signingKey)
			if err != nil {
				t.Fatal(err)
			}
			plaintext, err := sealedfmt.OpenPlacedAnswer(a, view.batch, key)
			if err != nil || string(plaintext) != c.Answer.Plaintext {
				t.Fatalf("opening the answer: %v", err)
			}
		})
	}
}

func sharedJob(t *testing.T, variant string) jobFile {
	t.Helper()
	for _, c := range jobFileVectors(t) {
		if c.Variant == variant {
			job, err := decodeJobFile([]byte(c.Job))
			if err != nil {
				t.Fatal(err)
			}
			return job
		}
	}
	t.Fatalf("missing case %s", variant)
	return jobFile{}
}

func TestPartialReadVector(t *testing.T) {
	var file struct {
		Set             string          `json:"set"`
		About           string          `json:"about"`
		Cases           json.RawMessage `json:"cases"`
		RunNames        json.RawMessage `json:"run_names"`
		ReadsAsReceived json.RawMessage `json:"reads_as_received"`
		Partial         struct {
			Case   string `json:"case"`
			Status int    `json:"status"`
			Read   string `json:"read_json"`
			Expect struct {
				Opened []struct {
					Index     int64  `json:"index"`
					Run       string `json:"run"`
					Plaintext string `json:"plaintext"`
				} `json:"opened"`
				Reported []struct {
					Position int    `json:"position"`
					Index    int64  `json:"index"`
					Check    int    `json:"check"`
					Reason   string `json:"reason"`
				} `json:"reported"`
				Accepted bool `json:"evidence_of_acceptance"`
			} `json:"expect"`
		} `json:"partial_read"`
	}
	readBatchVector(t, "answers.json", &file)
	c := file.Partial
	if file.Set != "answers" || c.Case != "managed-x25519" || c.Status != 200 || len(c.Expect.Opened) == 0 || len(c.Expect.Reported) == 0 {
		t.Fatal("missing mixed partial read")
	}
	w := newWorld(t)
	j := sharedJob(t, "x25519_sealed")
	path := w.path("orders.sealed.json")
	if err := saveJob(path, j); err != nil {
		t.Fatal(err)
	}
	job, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.s.queue(&w.s.reads, answerWith(c.Status, []byte(c.Read)))
	var opened, reported int
	for result, err := range job.PartialResults(context.Background(), nil) {
		if err != nil {
			if reported >= len(c.Expect.Reported) {
				t.Fatal(err)
			}
			e := asSealedError(t, err)
			want := c.Expect.Reported[reported]
			if e.PartialPosition == nil || *e.PartialPosition != want.Position || e.Index != want.Index || e.Check != want.Check || e.Reason != want.Reason {
				t.Errorf("invalid partial answer %d reported as %+v", reported, e)
			}
			reported++
			continue
		}
		if opened >= len(c.Expect.Opened) {
			t.Fatal("unexpected result")
		}
		want := c.Expect.Opened[opened]
		if !result.Partial || result.Index != want.Index || result.Run != want.Run || string(result.Plaintext) != want.Plaintext {
			t.Errorf("different partial answer %d", opened)
		}
		opened++
	}
	if opened != len(c.Expect.Opened) || reported != len(c.Expect.Reported) || (readJob(t, path).State == SealedStateAccepted) != c.Expect.Accepted {
		t.Fatalf("opened %d, reported %d, state %s", opened, reported, readJob(t, path).State)
	}
}

func TestCreateReplyVectors(t *testing.T) {
	var file struct {
		Set               string          `json:"set"`
		About             string          `json:"about"`
		Cases             json.RawMessage `json:"cases"`
		DetailPlaintexts  json.RawMessage `json:"detail_plaintexts"`
		AnswersAsReceived json.RawMessage `json:"answers_as_received"`
		Replies           []struct {
			Variant string `json:"variant"`
			Case    string `json:"case"`
			Status  int    `json:"status"`
			Answer  string `json:"answer"`
			Body    string `json:"body_b64"`
			Expect  struct {
				Accepted bool   `json:"accepted"`
				Reason   string `json:"reason"`
				Code     string `json:"code"`
			} `json:"expect"`
		} `json:"replies_as_received"`
	}
	readBatchVector(t, "receipt-refusal-detail.json", &file)
	view, err := viewOf(sharedJob(t, "x25519_sealed"))
	if err != nil {
		t.Fatal(err)
	}
	if file.Set != "receipt, refusal, detail" || len(file.Replies) < 8 {
		t.Fatal("missing create reply cases")
	}
	for _, c := range file.Replies {
		t.Run(c.Variant, func(t *testing.T) {
			if c.Case != "managed-x25519" {
				t.Fatal("unrecognized batch")
			}
			body, err := base64.StdEncoding.DecodeString(c.Body)
			if err != nil {
				t.Fatal(err)
			}
			reply := classifyCreate(&sealedReply{status: c.Status, body: body}, view)
			switch c.Answer {
			case "create_reply":
				_, err = sealedfmt.CheckCreateReply(body, view.batch, view.signingKey)
				if (c.Status != 200 && c.Status != 202) || (err == nil) != c.Expect.Accepted || (err != nil && formatReason(err) != c.Expect.Reason) || (reply.kind == outcomeAccepted) != c.Expect.Accepted {
					t.Fatalf("classified %s, receipt check %v", reply.kind, err)
				}
			case "other_400":
				want := c.Expect.Reason
				if c.Expect.Accepted {
					want = c.Expect.Code
				}
				if c.Status != 400 || reply.kind != outcomeStopped || reply.reason != want {
					t.Fatalf("got %s, %s", reply.kind, reply.reason)
				}
			default:
				t.Fatal("unknown reply kind")
			}
		})
	}
}

type toolReadSet struct {
	Args  []string `json:"args"`
	Job   string   `json:"job_file_json"`
	Cases []struct {
		Variant string `json:"variant"`
		Read    string `json:"read_response_json"`
		Saved   string `json:"saved_response_json"`
		Expect  struct {
			Exit    int     `json:"exit_code"`
			Stdout  string  `json:"stdout"`
			Answers *string `json:"answers_jsonl"`
		} `json:"expect"`
	} `json:"cases"`
}

// The batch command is separate work. Check the files a tool hands to the
// SDK and the outcomes of its reads here, without running a command.
func TestSharedToolFiles(t *testing.T) {
	var file struct {
		Set   string `json:"set"`
		About string `json:"about"`
		Dry   []struct {
			Variant     string   `json:"variant"`
			Args        []string `json:"args"`
			Caller      string   `json:"api_key"`
			Requests    string   `json:"requests_jsonl"`
			Suite       string   `json:"suite"`
			ResultSuite string   `json:"result_suite"`
			Randomness  struct {
				Seed string `json:"result_seed_hex"`
				ID   string `json:"seal_id_hex"`
				IKM  string `json:"ikm_e_hex"`
			} `json:"randomness"`
			Expect struct {
				Exit       int      `json:"exit_code"`
				Stdout     string   `json:"stdout"`
				Job        string   `json:"job_file_json"`
				Body       string   `json:"body_file"`
				Plaintexts []string `json:"plaintexts"`
			} `json:"expect"`
		} `json:"create_dry_run"`
		Results toolReadSet `json:"results"`
		Verify  toolReadSet `json:"verify"`
	}

	readBatchVector(t, "tool.json", &file)
	if file.Set != "tool" || len(file.Dry) < 5 {
		t.Fatal("missing tool cases")
	}
	for _, c := range file.Dry {
		t.Run(c.Variant, func(t *testing.T) {
			job, err := decodeJobFile([]byte(c.Expect.Job))
			if err != nil {
				t.Fatal(err)
			}
			view, err := viewOf(job)
			if err != nil {
				t.Fatal(err)
			}
			if string(encodeJobFile(job)) != c.Expect.Job || view.batch.Header.Suite != c.Suite || job.ResultKey.Suite != c.ResultSuite ||
				view.batch.Header.Owner != hexOwner(c.Caller) || job.State != SealedStateSealed {
				t.Fatal("tool job does not match its create")
			}
			var printed struct {
				DryRun      bool   `json:"dry_run"`
				ID          string `json:"batch_id"`
				Count       int64  `json:"count"`
				Suite       string `json:"suite"`
				ResultSuite string `json:"result_suite"`
				Job         string `json:"job_file"`
				Body        string `json:"body_file"`
			}
			if c.Expect.Exit != 0 || json.Unmarshal([]byte(c.Expect.Stdout), &printed) != nil || !printed.DryRun ||
				printed.ID != job.BatchID || printed.Count != job.Count || printed.Suite != c.Suite || printed.ResultSuite != c.ResultSuite ||
				printed.Body != job.Body || bodyFileName(printed.Job) != job.Body ||
				len(c.Args) != 10 || c.Args[4] != job.Endpoint || c.Args[6] != job.Model || c.Args[8] != printed.Job || c.Args[9] != "--dry-run" {
				t.Fatal("dry run disagrees with its saved files")
			}
			if err := checkStoredBody([]byte(c.Expect.Body), job, view); err != nil {
				t.Fatal(err)
			}
			held := newWorld(t).s.openCreate([]byte(c.Expect.Body), hexOwner(c.Caller))
			records := strings.ReplaceAll(c.Requests, "\r\n", "\n")
			if held.batch.ID != job.BatchID || !bytes.Equal(view.batch.Header.SealID[:], mustHex(t, c.Randomness.ID)) ||
				!bytes.Equal(mustHex(t, c.Randomness.Seed), job.ResultKey.Seed[:]) ||
				len(held.requests) != len(c.Expect.Plaintexts) || strings.Join(c.Expect.Plaintexts, "\n") != strings.TrimSuffix(records, "\n") {
				t.Fatal("inconsistent dry run files")
			}
			for i, request := range held.requests {
				if string(request) != c.Expect.Plaintexts[i] {
					t.Fatalf("request %d differs", i)
				}
			}
		})
	}
	for name, set := range map[string]toolReadSet{"results": file.Results, "verify": file.Verify} {
		if len(set.Cases) < 4 || len(set.Args) < 3 || set.Args[1] != name || set.Args[2] != "orders.sealed.json" {
			t.Fatal("missing read cases")
		}
		for _, c := range set.Cases {
			t.Run(name+"/"+c.Variant, func(t *testing.T) {
				w := newWorld(t)
				path := w.path("orders.sealed.json")
				if err := os.WriteFile(path, []byte(set.Job), 0o600); err != nil {
					t.Fatal(err)
				}
				job, err := w.batches().Open(path, nil)
				if err != nil {
					t.Fatal(err)
				}
				body := c.Read
				if name == "verify" {
					body = c.Saved
				}
				w.s.queue(&w.s.reads, answerWith(200, []byte(body)))
				results, err := collect(job.Results(context.Background(), nil))
				var verdict struct {
					ID       string `json:"batch_id"`
					Count    int    `json:"count"`
					Status   string `json:"status"`
					Written  *int   `json:"written"`
					Verified bool   `json:"verified"`
					Check    int    `json:"check"`
				}
				if json.Unmarshal([]byte(c.Expect.Stdout), &verdict) != nil || verdict.Verified != (c.Expect.Exit == 0) || verdict.Verified != (err == nil) {
					t.Fatalf("read disagrees with tool: %v", err)
				}
				if err != nil {
					if asSealedError(t, err).Check != verdict.Check || len(results) != 0 || c.Expect.Answers != nil || c.Expect.Exit != 1 {
						t.Fatalf("unexpected read outcome: %v", err)
					}
					return
				}
				if verdict.ID != job.ID || verdict.Count != len(results) || verdict.Status != "completed" {
					t.Fatal("tool summary and SDK results differ")
				}
				if name == "results" {
					if verdict.Written == nil || *verdict.Written != len(results) {
						t.Fatal("tool and SDK answer counts differ")
					}
					var lines bytes.Buffer
					for _, result := range results {
						lines.Write(result.Plaintext)
						lines.WriteByte('\n')
					}
					if c.Expect.Answers == nil || lines.String() != *c.Expect.Answers {
						t.Fatal("tool and SDK answer bytes differ")
					}
				}
			})
		}
	}
}

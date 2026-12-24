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
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

// gatewayPoolJob is a case of gateway/pool-job.json: a Pool job that the
// gateway's own code made, from its create to the read of its answers.
type gatewayPoolJob struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	BatchID    string `json:"batch_id"`
	Header     string `json:"header_b64"`
	HeaderHash string `json:"header_hash_hex"`
	Enc        string `json:"enc_b64"`
	Count      int64  `json:"count"`
	Epoch      string `json:"epoch"`
	SigningKey string `json:"signing_key"`
	ResultKey  struct {
		Suite   string `json:"suite"`
		Public  string `json:"public_b64"`
		Private string `json:"private_hex"`
		Seed    string `json:"seed_hex"`
	} `json:"result_key"`
	APIKey      string     `json:"api_key_preimage"`
	CustomIDs   []string   `json:"custom_ids"`
	Create      string     `json:"create_body_json"`
	Created     string     `json:"create_response_json"`
	Running     string     `json:"running_response_json"`
	Read        string     `json:"read_response_json"`
	RunsInStore [][]string `json:"runs_in_store"`
	Expect      struct {
		Running struct {
			Status    string `json:"status"`
			Completed int64  `json:"completed"`
			Failed    int64  `json:"failed"`
		} `json:"running"`
		Status    string `json:"status"`
		Completed int64  `json:"completed"`
		Failed    int64  `json:"failed"`
		Usage     struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			CostMicrodollars int64 `json:"cost_microdollars"`
		} `json:"usage"`
		CreatedAt   int64 `json:"created_at"`
		FinalizedAt int64 `json:"finalized_at"`
		EndedAt     int64 `json:"ended_at"`
		Answers     []struct {
			Index     int64  `json:"index"`
			CustomID  string `json:"custom_id"`
			Run       string `json:"run"`
			Plaintext string `json:"plaintext"`
		} `json:"answers"`
	} `json:"expect"`
}

func gatewayPoolJobs(t *testing.T) []gatewayPoolJob {
	t.Helper()
	var file struct {
		Set   string           `json:"set"`
		About string           `json:"about"`
		Cases []gatewayPoolJob `json:"cases"`
	}
	readBatchVector(t, "gateway/pool-job.json", &file)
	if file.Set != "gateway's Pool jobs" || len(file.Cases) != 2 ||
		file.Cases[0].Name != "pool-x25519-expired" || file.Cases[1].Name != "pool-xwing-refused" {
		t.Fatal("missing the gateway's Pool jobs")
	}
	return file.Cases
}

// sealed writes the two files that the job's create leaves before it is sent:
// what its client knows, and the stand-in's evidence for the epoch's key. It
// returns the job file's path and the batch API of the job's API key.
func (c gatewayPoolJob) sealed(t *testing.T, w *world) (string, *Batches) {
	t.Helper()
	decode := func(text string) []byte {
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	batch, err := sealedfmt.NewBatch(decode(c.Header), decode(c.Enc))
	if err != nil {
		t.Fatal(err)
	}
	epoch, seed := w.s.epochs[c.SigningKey], new(resultSeed)
	copy(seed[:], mustHex(t, c.ResultKey.Seed))
	path := w.path("order.sealed.json")
	if err := saveJob(path, jobFile{
		BatchID: c.BatchID, Endpoint: batch.Header.Endpoint, Model: batch.Header.Model, Count: c.Count,
		Header: decode(c.Header), Enc: decode(c.Enc),
		ResultKey: jobResultKey{Suite: c.ResultKey.Suite, PublicKey: decode(c.ResultKey.Public), Seed: seed},
		Epoch: jobEpoch{ID: c.Epoch, ResultSigningKey: epoch.signingPublic(),
			SealNotAfter: epoch.sealNotAfter, OpenNotAfter: epoch.openNotAfter},
		KeyEvidence: epoch.checked([]string{batch.Header.Suite}).Evidence,
		State:       SealedStateSealed, Body: bodyFileName(path), CustomIDs: c.CustomIDs,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bodyPathOf(path), []byte(c.Create), 0o600); err != nil {
		t.Fatal(err)
	}
	r := w.runtime(c.APIKey)
	return path, &Batches{client: r.client, runtime: r}
}

func TestAClientReadsThePoolJobsThatTheGatewayMade(t *testing.T) {
	// The code of each request's error, if it has one.
	errorCodes := map[string][]string{
		"pool-x25519-expired": {"", "", "batch_item_not_run"},
		"pool-xwing-refused":  {"pool_insufficient_balance", "pool_insufficient_balance"},
	}
	// A result leaves a member that is null out.
	asJSON := func(member json.RawMessage) string {
		if member == nil {
			return "null"
		}
		return string(member)
	}
	for _, c := range gatewayPoolJobs(t) {
		t.Run(c.Name, func(t *testing.T) {
			w, ctx, expect, codes := newWorld(t), context.Background(), c.Expect, errorCodes[c.Name]
			path, batches := c.sealed(t, w)
			says := func(read string) standInAnswer { return answerWith(200, []byte(read)) }

			// The create goes as the gateway got it, for the header that the
			// gateway made of it, and its answer is one that the client takes.
			w.s.queue(&w.s.creates, answerWith(202, []byte(c.Created)))
			job, err := batches.Resend(ctx, path, nil)
			if err != nil {
				t.Fatal(err)
			}
			var created struct {
				Seal struct {
					HeaderHash string `json:"header_hash"`
					Receipt    []byte `json:"receipt"`
				} `json:"seal"`
			}
			if json.Unmarshal([]byte(c.Created), &created) != nil || created.Seal.HeaderHash != c.HeaderHash {
				t.Fatal("the create's answer is about another header")
			}
			if saved := readJob(t, path); saved.State != SealedStateAccepted || !bytes.Equal(saved.Receipt, created.Seal.Receipt) || fileExists(bodyPathOf(path)) {
				t.Fatalf("after the create the job is %s", saved.State)
			}
			if posts := w.s.posts(); job.ID != c.BatchID || c.Kind != "pool" || len(posts) != 1 || string(posts[0]) != c.Create {
				t.Fatal("another create was sent")
			}

			// While it runs: the gateway's status and counts, and no summary.
			w.s.queue(&w.s.reads, says(c.Running))
			status, err := job.Refresh(ctx, nil)
			if err != nil || status.Status != expect.Running.Status || status.Ended || status.Summary != nil || !status.ReceiptVerified {
				t.Fatalf("a running job: %+v %v", status, err)
			}
			for name, count := range map[string]int64{"total": c.Count, "completed": expect.Running.Completed, "failed": expect.Running.Failed} {
				if status.RequestCounts[name] != float64(count) {
					t.Errorf("%s: %v requests, not %d", name, status.RequestCounts[name], count)
				}
			}

			// Wait goes on past such a read, and ends on the signed summary.
			w.s.queue(&w.s.reads, says(c.Running), says(c.Read))
			status, err = job.Wait(ctx, time.Hour)
			if err != nil || !status.Ended || status.Status != expect.Status || len(w.clock.slept()) != 1 {
				t.Fatalf("an ended job: %+v %v", status, err)
			}
			if *status.Summary != (SealedBatchSummary{Status: expect.Status, Count: c.Count, Completed: expect.Completed, Failed: expect.Failed,
				CreatedAt: expect.CreatedAt, FinalizedAt: expect.FinalizedAt, EndedAt: expect.EndedAt,
				Usage: SealedBatchUsage{PromptTokens: expect.Usage.PromptTokens, CompletionTokens: expect.Usage.CompletionTokens,
					CostMicrodollars: expect.Usage.CostMicrodollars}}) {
				t.Errorf("the summary is %+v", *status.Summary)
			}

			// One answer for each request, in the requests' order whatever the
			// order they come in, from the run that the summary names for it.
			for _, read := range []string{c.Read, c.read(t, func(answers []json.RawMessage) []json.RawMessage {
				slices.Reverse(answers)
				return answers
			})} {
				w.s.queue(&w.s.reads, says(read))
				results, err := collect(job.Results(ctx, nil))
				if err != nil || len(results) != len(expect.Answers) || int64(len(results)) != c.Count {
					t.Fatalf("%d results: %v", len(results), err)
				}
				var failed int64
				for i, r := range results {
					want := expect.Answers[i]
					var fields struct {
						Response, Error json.RawMessage
					}
					if err := json.Unmarshal([]byte(want.Plaintext), &fields); err != nil {
						t.Fatal(err)
					}
					if asJSON(r.Response) != string(fields.Response) || asJSON(r.Error) != string(fields.Error) {
						t.Errorf("result %d: the response %s and the error %s", i, r.Response, r.Error)
					}
					var failure struct{ Code string }
					if r.Error != nil && json.Unmarshal(r.Error, &failure) != nil || failure.Code != codes[i] {
						t.Errorf("result %d has the error %q, not %q", i, failure.Code, codes[i])
					}
					if r.Index != int64(i) || r.Index != want.Index || r.CustomID != want.CustomID || r.CustomID != c.CustomIDs[i] ||
						r.Run != want.Run || !slices.Contains(c.RunsInStore[i], r.Run) || string(r.Plaintext) != want.Plaintext || (r.Response == nil) == (r.Error == nil) {
						t.Errorf("result %d: %+v", i, r)
					}
					if r.Error != nil {
						failed++
					}
				}
				if failed != expect.Failed {
					t.Errorf("%d results have an error", failed)
				}
			}

			// Every read named the batch in its path and in both headers.
			var reads int
			for _, r := range w.s.requests() {
				if r.method != http.MethodGet {
					continue
				}
				reads++
				if r.path != batchesPath+"/"+c.BatchID || r.header.Get("TR-Sealed-Header") != c.Header || r.header.Get("TR-Sealed-Enc") != c.Enc {
					t.Errorf("read %d named another batch", reads)
				}
			}
			if reads != 5 {
				t.Errorf("%d reads", reads)
			}
		})
	}
}

// read is the job's finished read with its answers changed.
func (c gatewayPoolJob) read(t *testing.T, change func([]json.RawMessage) []json.RawMessage) string {
	t.Helper()
	var document map[string]json.RawMessage
	var answers []json.RawMessage
	if err := json.Unmarshal([]byte(c.Read), &document); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(document["results"], &answers); err != nil {
		t.Fatal(err)
	}
	var err error
	if document["results"], err = json.Marshal(change(answers)); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// The job whose request 1 was run twice: its finished read is taken only as the
// gateway signed it, with the run that the summary names.
func TestAChangedReadOfTheGatewaysPoolJobIsRefused(t *testing.T) {
	jobs := gatewayPoolJobs(t)
	c := jobs[0]
	first, second := `"run":"`+c.RunsInStore[1][0]+`"`, `"run":"`+c.RunsInStore[1][1]+`"`
	instead := func(old, changed string, times int) string {
		if got := strings.Count(c.Read, old); got != times {
			t.Fatalf("the read has %s %d times, not %d", old, got, times)
		}
		return strings.ReplaceAll(c.Read, old, changed)
	}
	for _, test := range []struct {
		name, read string
		check      int
		reason     string
		index      int64
	}{
		{"an answer that names the first run", instead(`"index":1,`+second, `"index":1,`+first, 1), 3, "answer_run", 1},
		{"a summary and an answer that name the first run", instead(second, first, 2), 1, "summary_signature", -1},
		{"a summary of another cost", instead(`"cost_microdollars":2040`, `"cost_microdollars":2039`, 1), 1, "summary_signature", -1},
		{"a summary of another end", instead(`"status":"expired","count"`, `"status":"failed","count"`, 1), 1, "summary_signature", -1},
		{"the other job's read", jobs[1].Read, 1, "summary_batch_id", -1},
		{"an answer left out", c.read(t, func(a []json.RawMessage) []json.RawMessage { return a[:2] }), 2, "answer_set", -1},
		{"an answer twice", c.read(t, func(a []json.RawMessage) []json.RawMessage { return []json.RawMessage{a[0], a[1], a[1]} }), 2, "answer_set", -1},
		{"an answer with another's ciphertext", c.read(t, func(a []json.RawMessage) []json.RawMessage {
			var from, to map[string]json.RawMessage
			if json.Unmarshal(a[0], &from) != nil || json.Unmarshal(a[2], &to) != nil {
				t.Fatal("an answer is no object")
			}
			a[2] = json.RawMessage(strings.Replace(string(a[2]), string(to["ciphertext"]), string(from["ciphertext"]), 1))
			return a
		}), 3, "answer_signature", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newWorld(t)
			path, batches := c.sealed(t, w)
			job, err := batches.Open(path, nil)
			if err != nil {
				t.Fatal(err)
			}
			w.s.queue(&w.s.reads, answerWith(200, []byte(test.read)))
			results, err := collect(job.Results(context.Background(), nil))
			if e := asSealedError(t, err); len(results) != 0 || e.Kind != SealedErrorCheck || e.Check != test.check || e.Reason != test.reason || e.Index != test.index {
				t.Fatalf("%d results, %+v", len(results), e)
			}
		})
	}
}

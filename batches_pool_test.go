//go:build go1.26

package trustedrouter

import (
	"bytes"
	"context"
	stdfmt "fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Sealed Pool orders, as a caller meets them: the README's example, and what
// the client's errors say of an order. How its terms are bound and its answers
// of several runs are read is in the tests of the shared vectors.

// poolOrder is a request for a sealed Pool order, with terms that the gateway
// takes.
func (w *world) poolOrder(jobFile string) SealedBatchRequest {
	req := w.request(jobFile)
	req.Model = "professional"
	req.Pool = &BatchPoolTerms{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel"}
	return req
}

func TestAClosedReadWindowIsToldByTheKindOfBatch(t *testing.T) {
	closed := answerWith(http.StatusGone, errorBody("batch_expired", nil))
	for _, c := range []struct {
		kind, days string
		order      func(*world, string) SealedBatchRequest
	}{
		{"managed", "28", (*world).request},
		{"pool", "25", (*world).poolOrder},
	} {
		t.Run(c.kind, func(t *testing.T) {
			w, ctx := newWorld(t), context.Background()
			job, err := w.batches().Create(ctx, c.order(w, w.path("a.sealed.json")))
			if err != nil {
				t.Fatal(err)
			}
			w.s.queue(&w.s.reads, closed, closed, closed)
			_, refreshed := job.Refresh(ctx, nil)
			_, waited := job.Wait(ctx, time.Minute)
			_, read := collect(job.Results(ctx, nil))
			w.s.queue(&w.s.creates, closed)
			_, created := w.batches().Create(ctx, c.order(w, w.path("b.sealed.json")))
			for _, got := range []struct {
				err     error
				outcome string
			}{{refreshed, SealedOutcomeExpired}, {waited, SealedOutcomeExpired}, {read, SealedOutcomeExpired}, {created, SealedOutcomeGone}} {
				e := asSealedError(t, got.err)
				if e.Outcome != got.outcome || e.Reason != "batch_expired" || e.StatusCode != http.StatusGone {
					t.Errorf("%+v", e)
				}
				if !strings.Contains(e.Error(), "The "+c.days+"-day read window from ended_at has closed") || strings.Count(e.Error(), "-day") != 1 {
					t.Errorf("the message says %q", e.Error())
				}
			}
		})
	}
}

// readmeClient stands for the README's client, and printer for the fmt that
// its examples print with.
type (
	readmeClient struct{ batches *Batches }
	printer      struct{ strings.Builder }
)

func (c readmeClient) Batches() *Batches { return c.batches }

func (p *printer) Println(args ...any) { stdfmt.Fprintln(p, args...) }

// readmePoolOrder is the README's example of a sealed Pool order, as it stands
// there but for the package's name.
func readmePoolOrder(ctx context.Context, client readmeClient, fmt *printer) {
	job, err := client.Batches().Create(ctx, SealedBatchRequest{
		Endpoint: "/v1/chat/completions", // or /v1/responses, or /v1/messages
		Model:    "professional",         // the grade: advanced, professional or efficient
		Pool:     &BatchPoolTerms{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel"},
		Requests: []BatchRequest{{CustomID: "a", Body: map[string]any{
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
}

func TestTheREADMEsPoolOrderCanBeRunAsItStands(t *testing.T) {
	part := func(name, start, end string) string {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(string(text), start)
		found, _, ok := strings.Cut(after, end)
		if !ok {
			t.Fatalf("%s has no example", name)
		}
		return found
	}
	section := part("README.md", "\n### Sealed Pool orders\n", "\n### ")
	_, shown, _ := strings.Cut(section, "\n```go\n")
	shown, _, _ = strings.Cut(shown, "```\n")
	run := part("batches_pool_test.go", "\nfunc readmePoolOrder(ctx context.Context, client readmeClient, fmt *printer) {\n", "\n}\n") + "\n"
	if strings.ReplaceAll(shown, "trustedrouter.", "") != strings.ReplaceAll(strings.TrimPrefix(run, "\t"), "\n\t", "\n") {
		t.Fatal("the README's example is not the one that this test runs")
	}

	w := newWorld(t)
	w.s.queue(&w.s.reads, func(rw http.ResponseWriter, r *http.Request, _ []byte) {
		// As late as such an order can still run: 25 hours after its 4 hours.
		_ = w.clock.sleep(r.Context(), 29*time.Hour)
		order := w.s.job(strings.TrimPrefix(r.URL.Path, batchesPath+"/"))
		w.s.end(order)
		writeJSON(rw, http.StatusOK, w.s.runningRead(order, nil))
	})
	t.Chdir(w.dir)
	var printed printer
	readmePoolOrder(context.Background(), readmeClient{w.batches()}, &printed)
	if posts := w.s.posts(); len(posts) != 1 || !bytes.Contains(posts[0], []byte(`"model":"professional","seal":`)) ||
		!bytes.Contains(posts[0], []byte(`,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel"},"requests":[`)) {
		t.Error("the create does not have the example's terms")
	}
	lines := strings.Split(printed.String(), "\n")
	if len(lines) != 3 || lines[0] != "completed 30" || !strings.HasPrefix(lines[1], `a {"body":`) || !strings.HasSuffix(lines[1], "} ") {
		t.Errorf("the example printed %q", lines)
	}
	if readJob(t, "summary.sealed.json").State != SealedStateAccepted {
		t.Error("the example's job is not accepted")
	}
}

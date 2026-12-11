package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The unsealed batch calls, which every Go builds: today's API, by name.

type unsealedSeen struct {
	method, path string
	header       http.Header
	body         []byte
}

func unsealedServer(t *testing.T) (*Client, func() []unsealedSeen) {
	t.Helper()
	var mu sync.Mutex
	var seen []unsealedSeen
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, unsealedSeen{method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: body})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			_, _ = w.Write([]byte(`{"id":"batch_00112233445566778899aabbccddeeff","object":"batch","status":"validating","sealed":false}`))
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"id":"batch_00112233445566778899aabbccddeeff","status":"completed","sealed":false,"results":[]}`))
		default:
			_, _ = w.Write([]byte(`{"id":"batch_00112233445566778899aabbccddeeff","deleted":true}`))
		}
	}))
	t.Cleanup(server.Close)
	telemetry := false
	client, err := NewClient(Options{APIKey: "tr-test-unsealed", BaseURL: server.URL + "/v1", Telemetry: &telemetry, WorkspaceID: "ws_1"})
	if err != nil {
		t.Fatal(err)
	}
	return client, func() []unsealedSeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]unsealedSeen(nil), seen...)
	}
}

func TestUnsealedBatchesNeverWriteAJobFileOrSendASealBlock(t *testing.T) {
	client, seen := unsealedServer(t)
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatal(err)
		}
	})
	batch, err := client.Batches().CreateUnsealed(context.Background(), UnsealedBatchRequest{
		Endpoint: "/v1/chat/completions", Model: "vendor/model-1",
		Requests: []BatchRequest{{CustomID: "a", Body: map[string]any{"messages": []any{}}}},
		Pool:     &BatchPoolTerms{MaxPrice: "50%", FinishWithin: "2d"},
	})
	if err != nil || batch["sealed"] != false || batch["id"] != "batch_00112233445566778899aabbccddeeff" {
		t.Fatalf("%v %v", batch, err)
	}
	if _, err := client.Batches().RetrieveUnsealed(context.Background(), "batch_00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Batches().DeleteUnsealed(context.Background(), "batch_pool_00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	requests := seen()
	if len(requests) != 3 {
		t.Fatalf("%d requests", len(requests))
	}
	create := requests[0]
	if create.method != http.MethodPost || create.path != "/api/beta/batches" {
		t.Errorf("the create went to %s %s", create.method, create.path)
	}
	// Today's create, in its order: endpoint, model, pool, requests. No seal
	// block, ever.
	if string(create.body) != `{"endpoint":"/v1/chat/completions","model":"vendor/model-1","pool":{"max_price":"50%","finish_within":"2d"},"requests":[{"custom_id":"a","body":{"messages":[]}}]}` {
		t.Errorf("the create's body is %s", create.body)
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(create.body, &members) != nil || members["seal"] != nil || strings.Contains(string(create.body), `"seal"`) {
		t.Error("an unsealed create sends a seal block")
	}
	if requests[1].method != http.MethodGet || requests[1].path != "/api/beta/batches/batch_00112233445566778899aabbccddeeff" {
		t.Errorf("the read went to %s %s", requests[1].method, requests[1].path)
	}
	if requests[2].method != http.MethodDelete || requests[2].path != "/api/beta/batches/batch_pool_00112233445566778899aabbccddeeff" {
		t.Errorf("the delete went to %s %s", requests[2].method, requests[2].path)
	}
	for _, r := range requests {
		if r.header.Get("Authorization") != "Bearer tr-test-unsealed" || r.header.Get("x-trustedrouter-workspace") != "ws_1" ||
			r.header.Get("TR-Sealed-Header") != "" || r.header.Get("TR-Sealed-Enc") != "" {
			t.Errorf("%s %s carries %v", r.method, r.path, r.header)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("an unsealed batch wrote %d files", len(entries))
	}
	for _, id := range []string{"", "batch_", "batch_X0112233445566778899aabbccddeeff", "batch_00112233445566778899aabbccddeeff/../x", "../etc"} {
		if _, err := client.Batches().RetrieveUnsealed(context.Background(), id); err == nil {
			t.Errorf("the id %q was read", id)
		}
	}
	if len(seen()) != 3 {
		t.Error("a malformed id was sent")
	}
}

func TestAnUnsealedBatchForAPrivateModelNeedsTheVerifiedTransport(t *testing.T) {
	client, seen := unsealedServer(t)
	_, err := client.Batches().CreateUnsealed(context.Background(), UnsealedBatchRequest{
		Endpoint: "/v1/chat/completions", Model: E2EModel,
		Requests: []BatchRequest{{CustomID: "a", Body: map[string]any{}}},
	})
	var attestation *AttestationVerificationError
	if !errors.As(err, &attestation) {
		t.Fatalf("an unsealed batch for %s without a GatewayPolicy: %v", E2EModel, err)
	}
	if len(seen()) != 0 {
		t.Error("it was sent")
	}
}

func TestTheBatchRoutesAreAtTheAPIHostsRoot(t *testing.T) {
	for base, root := range map[string]string{
		"https://api.trustedrouter.com/v1":  "https://api.trustedrouter.com",
		"https://api.trustedrouter.com/v1/": "https://api.trustedrouter.com",
		"http://127.0.0.1:8080":             "http://127.0.0.1:8080",
	} {
		client, err := NewClient(Options{BaseURL: base})
		if err != nil {
			t.Fatal(err)
		}
		if got := client.apiRoot(); got != root {
			t.Errorf("%s: %s", base, got)
		}
	}
	if _, err := unsealedBatchPath("batch_pool_" + strings.Repeat("a", 32)); err != nil {
		t.Error(err)
	}
	if got, _ := unsealedBatchPath("batch_" + strings.Repeat("0", 32)); got != filepath.ToSlash("/api/beta/batches/batch_"+strings.Repeat("0", 32)) {
		t.Errorf("the path %s", got)
	}
}

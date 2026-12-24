package sealed_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	trustedrouter "github.com/Lore-Hex/trusted-router-go"
	_ "github.com/Lore-Hex/trusted-router-go/sealed"
)

// A program that imports this module gets past the refusal for a missing
// verifier: the SDK then asks for the sealing key, and checks it. The answer
// here is not in its form, which is refused before any evidence is fetched,
// so that this test stays on this machine.
func TestAProgramWithThisModuleChecksTheKey(t *testing.T) {
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		_, _ = io.WriteString(w, "{}")
	}))
	defer server.Close()
	telemetry := false
	client, err := trustedrouter.NewClient(trustedrouter.Options{APIKey: "test-key", BaseURL: server.URL + "/v1", Telemetry: &telemetry})
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	_, err = client.Batches().Create(context.Background(), trustedrouter.SealedBatchRequest{
		Endpoint: "/v1/chat/completions", Model: "vendor/model", JobFile: directory + "/batch.sealed.json",
		Requests: []trustedrouter.BatchRequest{{CustomID: "one", Body: map[string]any{"messages": []any{}}}},
	})
	var refused *trustedrouter.SealedBatchError
	if !errors.As(err, &refused) || refused.Kind != trustedrouter.SealedErrorSealingKey || refused.Step != 1 || refused.Reason != "invalid_envelope" {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(refused.Error(), "Nothing was sealed") {
		t.Errorf("the error does not say that nothing was sealed: %v", refused)
	}
	if !slices.Equal(asked, []string{"GET /sealing-key"}) {
		t.Errorf("the SDK sent %v", asked)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Errorf("the create left %v behind, %v", entries, err)
	}
}

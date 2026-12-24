package sealed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
	"github.com/Lore-Hex/trusted-router-go/internal/sealedtrust"
	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
)

// The shared vectors of the sealing key's checks: one whole answer with its
// evidence, signed under a test root of Sigstore, and one case for each rule,
// which breaks that rule alone. Here every case is judged by all six checks,
// with Sigstore's own library.

type sealingEvidence struct {
	AnswerJSON        string `json:"answer_json"`
	CustodyListJSON   string `json:"custody_list_json"`
	CustodyBundleJSON string `json:"custody_bundle_json"`
}

type sealingVectors struct {
	Now             int64
	JWKSJSON        string `json:"jwks_json"`
	TrustedRootJSON string `json:"trusted_root_json"`
	Valid           sealingEvidence
	Cases           []struct {
		Variant           string
		AnswerJSON        *string `json:"answer_json"`
		CustodyListJSON   *string `json:"custody_list_json"`
		CustodyBundleJSON *string `json:"custody_bundle_json"`
		Expect            struct {
			Accepted       bool
			Check          int
			Rule, Reason   string
			EpochID        string `json:"epoch_id"`
			ListIssuedAt   int64  `json:"list_issued_at"`
			IntegratedTime int64  `json:"integrated_time"`
		}
	}
}

func readSealingVectors(t *testing.T) sealingVectors {
	t.Helper()
	raw, err := os.ReadFile("../testdata/sealed-batches/sealing-document.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors sealingVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

// The reasons that this client, like the Python one, words in another way
// than the vectors do. A bundle that is not in its form has a reason of its
// own.
var clientReasons = map[string]string{
	"envelope_unknown_field":         "invalid_envelope",
	"envelope_missing_field":         "invalid_envelope",
	"custody_list_signature_invalid": "custody_signature_invalid",
	"custody_list_unsorted_digests":  "invalid_custody_list",
	"seal_window_margin":             "seal_window",
}

const (
	primaryHost = "https://trust.trustedrouter.com"
	mirrorHost  = "https://trust.quill.lorehex.co"
	listPath    = "/gcp/custody-accepted.json"
)

// pages answers GET requests from memory: a URL that is not in it is a 404.
type pages map[string]string

func (p pages) RoundTrip(request *http.Request) (*http.Response, error) {
	body, ok := p[request.URL.String()]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{}, Request: request,
		Body: io.NopCloser(bytes.NewReader([]byte(body))), ContentLength: int64(len(body)),
	}, nil
}

func (p pages) transport() (http.RoundTripper, error) { return p, nil }

// fixedRoot is a Source with one root, which a refresh returns too.
type fixedRoot struct{ sigstorelink.Root }

func (r fixedRoot) Packaged() (sigstorelink.Root, error) { return r.Root, nil }

func (r fixedRoot) Refresh(context.Context, sigstorelink.Fetch) (sigstorelink.Root, error) {
	return r.Root, nil
}

func rootOf(t *testing.T, trustedRootJSON string) fixedRoot {
	t.Helper()
	root, err := newTrustedRoot([]byte(trustedRootJSON))
	if err != nil {
		t.Fatal(err)
	}
	return fixedRoot{root}
}

func TestEverySharedCaseIsJudgedByAllSixChecks(t *testing.T) {
	vectors := readSealingVectors(t)
	source := rootOf(t, vectors.TrustedRootJSON)
	if len(vectors.Cases) < 50 {
		t.Fatalf("only %d cases were read", len(vectors.Cases))
	}
	for _, c := range vectors.Cases {
		t.Run(c.Variant, func(t *testing.T) {
			answer, list, bundle := vectors.Valid.AnswerJSON, vectors.Valid.CustodyListJSON, vectors.Valid.CustodyBundleJSON
			for given, use := range map[*string]*string{c.AnswerJSON: &answer, c.CustodyListJSON: &list, c.CustodyBundleJSON: &bundle} {
				if given != nil {
					*use = *given
				}
			}
			checker := sealedtrust.New(sealedtrust.Config{Source: source, Transport: pages{
				sealedtrust.KeySetURL:              vectors.JWKSJSON,
				primaryHost + listPath:             list,
				primaryHost + listPath + ".bundle": bundle,
			}.transport})
			now := time.Unix(vectors.Now, 0)
			key, err := checker.Check(context.Background(), []byte(answer), now, []string{sealedfmt.SuiteXWing, sealedfmt.SuiteX25519})
			if !c.Expect.Accepted {
				reason := c.Expect.Reason
				if ours, ok := clientReasons[reason]; ok {
					reason = ours
				}
				if c.Expect.Rule == "bundle_form" {
					reason = "invalid_custody_bundle"
				}
				var refusal *sealedtrust.Refusal
				if !errors.As(err, &refusal) || refusal.Step != c.Expect.Check || refusal.Reason != reason {
					t.Fatalf("got %v, want check %d to refuse with %s", err, c.Expect.Check, reason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if key.Epoch.ID != c.Expect.EpochID || string(key.Evidence.CustodyList) != list || string(key.Evidence.CustodyBundle) != bundle {
				t.Fatalf("the key is of epoch %s", key.Epoch.ID)
			}
			logTime, err := source.Verify([]byte(list), []byte(bundle), custodySigner, issuer)
			if err != nil || logTime != c.Expect.IntegratedTime {
				t.Fatalf("the log's time is %d (%v), want %d", logTime, err, c.Expect.IntegratedTime)
			}
			sealed := 0
			if err := checker.Decide(context.Background(), key, func() time.Time { return now }, func() error { sealed++; return nil }); err != nil || sealed != 1 {
				t.Fatalf("the decision sealed %d times: %v", sealed, err)
			}
		})
	}
}

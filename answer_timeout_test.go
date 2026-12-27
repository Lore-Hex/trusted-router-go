package trustedrouter

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// limitsOf makes the call and returns the time that each attempt may take, or 0. The
// Timeout of the caller's HTTP client reaches its transport as such a deadline too.
func limitsOf(t *testing.T, opts Options, call func(*Client) error) []time.Duration {
	t.Helper()
	var limits []time.Duration
	opts.APIKey, opts.BaseURL, opts.ControlBaseURL = "key", "http://gateway.test/v1", "http://control.test/v1"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var limit time.Duration
		if deadline, ok := req.Context().Deadline(); ok {
			limit = time.Until(deadline)
		}
		limits = append(limits, limit)
		return textResponse(http.StatusServiceUnavailable, `{"error":{"message":"enough"}}`, nil), nil
	})
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}
	opts.HTTPClient.Transport = transport
	client, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := call(client); err == nil {
		t.Fatal("a failed request expected")
	}
	return limits
}

// around says whether got is want, less the time that the test itself took.
func around(got, want time.Duration) bool { return got <= want && got >= want*9/10 }

func TestOnlyWholeAnswersMayTakeAnHour(t *testing.T) {
	ctx := context.Background()
	if DefaultAnswerTimeout != time.Hour || DefaultRequestTimeout != 2*time.Minute {
		t.Fatalf("defaults: %s and %s", DefaultAnswerTimeout, DefaultRequestTimeout)
	}
	once := 0
	seconds := func(n int) *time.Duration {
		value := time.Duration(n) * time.Second
		return &value
	}
	answers := map[string]func(*time.Duration) func(*Client) error{
		"messages": func(timeout *time.Duration) func(*Client) error {
			return func(c *Client) error {
				_, err := c.Messages(ctx, MessagesRequest{Model: "m", CallOptions: CallOptions{Timeout: timeout}})
				return err
			}
		},
		"responses": func(timeout *time.Duration) func(*Client) error {
			return func(c *Client) error {
				_, err := c.Responses(ctx, ResponsesRequest{Model: "m", Input: "hi", CallOptions: CallOptions{Timeout: timeout}})
				return err
			}
		},
	}
	for name, answer := range answers {
		for _, test := range []struct {
			client, call *time.Duration
			want         time.Duration
		}{
			{nil, nil, time.Hour},
			{seconds(7), nil, 7 * time.Second},
			{seconds(120), nil, 2 * time.Minute}, // the default's number, but asked for
			{seconds(0), nil, 0},
			{nil, seconds(9), 9 * time.Second},
			{nil, seconds(120), 2 * time.Minute},
			{seconds(7), seconds(9), 9 * time.Second},
			{nil, seconds(0), 0},
		} {
			got := limitsOf(t, Options{Timeout: test.client, MaxRetries: &once}, answer(test.call))
			if len(got) != 1 || !around(got[0], test.want) {
				t.Errorf("%s with %v and %v may take %s, not %s", name, test.client, test.call, got, test.want)
			}
		}
		twice := 1
		got := limitsOf(t, Options{MaxRetries: &twice}, answer(nil))
		if len(got) != 2 || !around(got[0], time.Hour) || !around(got[1], time.Hour) {
			t.Errorf("the attempts of %s may take %s, not an hour each", name, got)
		}
		theirs := &http.Client{Timeout: 11 * time.Second}
		got = limitsOf(t, Options{HTTPClient: theirs, MaxRetries: &once}, answer(nil))
		if len(got) != 1 || !around(got[0], 11*time.Second) {
			t.Errorf("%s over a client with a timeout of 11 s may take %s", name, got)
		}
	}
	others := map[string]func(*Client) error{
		"embeddings": func(c *Client) error {
			_, err := c.Embeddings(ctx, EmbeddingsRequest{Model: "m", Input: "hi"})
			return err
		},
		"input tokens": func(c *Client) error {
			_, err := c.ResponsesInputTokens(ctx, ResponsesRequest{Model: "m", Input: "hi"})
			return err
		},
		"models": func(c *Client) error { _, err := c.Models(ctx, nil); return err },
		"generic": func(c *Client) error {
			return c.Request(ctx, http.MethodPost, "/responses", map[string]any{}, nil, nil)
		},
	}
	for name, other := range others {
		got := limitsOf(t, Options{MaxRetries: &once}, other)
		if len(got) != 1 || !around(got[0], 2*time.Minute) {
			t.Errorf("%s may take %s, not two minutes", name, got)
		}
	}
}

type limitSink struct{ milliseconds []int64 }

func (s *limitSink) onRequest(event telemetryRequestEvent, _ []telemetryCounterIncrement) {
	s.milliseconds = append(s.milliseconds, event.configuredTimeoutMS)
}

// A stream has no deadline that its transport could see, since only its silences are
// limited. What the client says of a request that timed out names the limit.
func TestStreamsKeepTheirLimitOnSilence(t *testing.T) {
	ctx, none := context.Background(), 0
	calls := map[string]func(*Client) error{
		"chat": func(c *Client) error {
			_, err := c.ChatCompletionsRawStream(ctx, ChatRequest{Model: "m"})
			return err
		},
		"whole chat": func(c *Client) error {
			_, err := c.ChatCompletions(ctx, ChatRequest{Model: "m"})
			return err
		},
		"responses": func(c *Client) error {
			_, err := c.ResponsesRawStream(ctx, ResponsesRequest{Model: "m", Input: "hi"})
			return err
		},
	}
	for name, call := range calls {
		client, err := NewClient(Options{
			APIKey: "key", BaseURL: "http://gateway.test/v1", MaxRetries: &none, Telemetry: telemetryBool(true),
			HTTPClient: newRoundTripClient(func(*http.Request) (*http.Response, error) {
				return nil, os.ErrDeadlineExceeded
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		sink := &limitSink{}
		client.telemetrySink = sink
		if err := call(client); err == nil {
			t.Fatal("a failed request expected")
		}
		if len(sink.milliseconds) != 1 || sink.milliseconds[0] != 120_000 {
			t.Errorf("%s may be silent for %v ms, not two minutes", name, sink.milliseconds)
		}
	}
}

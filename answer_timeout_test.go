package trustedrouter

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// limitOf makes the call and returns the time that its request may take, or 0.
func limitOf(t *testing.T, opts Options, call func(*Client) error) time.Duration {
	t.Helper()
	var limits []time.Duration
	opts.APIKey, opts.BaseURL, opts.ControlBaseURL = "key", "http://gateway.test/v1", "http://control.test/v1"
	retries := 0
	opts.MaxRetries = &retries
	opts.HTTPClient = newRoundTripClient(func(req *http.Request) (*http.Response, error) {
		var limit time.Duration
		if deadline, ok := req.Context().Deadline(); ok {
			limit = time.Until(deadline)
		}
		limits = append(limits, limit)
		return textResponse(http.StatusTeapot, `{"error":{"message":"enough"}}`, nil), nil
	})
	client, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := call(client); err == nil || len(limits) != 1 {
		t.Fatalf("one failed request expected: %v, %v", err, limits)
	}
	return limits[0]
}

func TestOnlyWholeAnswersMayTakeAnHour(t *testing.T) {
	ctx := context.Background()
	if DefaultAnswerTimeout != time.Hour {
		t.Fatalf("DefaultAnswerTimeout = %s", DefaultAnswerTimeout)
	}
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
			{seconds(7), seconds(9), 9 * time.Second},
			{nil, seconds(0), 0},
		} {
			got := limitOf(t, Options{Timeout: test.client}, answer(test.call))
			if got > test.want || got < test.want*9/10 {
				t.Errorf("%s with %v and %v may take %s, not %s", name, test.client, test.call, got, test.want)
			}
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
	}
	for name, other := range others {
		got := limitOf(t, Options{}, other)
		if got > DefaultRequestTimeout || got < DefaultRequestTimeout*9/10 {
			t.Errorf("%s may take %s, not %s", name, got, DefaultRequestTimeout)
		}
	}
}

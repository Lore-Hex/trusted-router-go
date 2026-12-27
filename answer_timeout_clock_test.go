//go:build go1.25

package trustedrouter

import (
	"context"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// silence is a body that says nothing until its request ends.
type silence struct{ ctx context.Context }

func (s silence) Read([]byte) (int, error) { <-s.ctx.Done(); return 0, s.ctx.Err() }
func (s silence) Close() error             { return nil }

// How long each call really waits, on a clock that goes on whenever nothing else can happen:
// for a gateway that takes the request and says nothing, and for one that says only that an
// answer comes.
func TestHowLongACallWaits(t *testing.T) {
	ctx, minute := context.Background(), time.Minute
	drain := func(body io.ReadCloser, err error) error {
		if err == nil {
			_, err = io.Copy(io.Discard, body)
		}
		return err
	}
	messages := []map[string]any{{"role": "user", "content": "hi"}}
	calls := map[string]struct {
		want time.Duration
		call func(*Client) error
	}{
		"messages": {time.Hour, func(c *Client) error {
			_, err := c.Messages(ctx, MessagesRequest{Model: "m"})
			return err
		}},
		"responses": {time.Hour, func(c *Client) error {
			_, err := c.Responses(ctx, ResponsesRequest{Model: "m", Input: "hi"})
			return err
		}},
		"responses, timeout among the extras": {2 * minute, func(c *Client) error {
			_, err := c.Responses(ctx, ResponsesRequest{Model: "m", Input: "hi", Extra: map[string]any{"timeout": 120}})
			return err
		}},
		"chat": {2 * minute, func(c *Client) error {
			_, err := c.ChatCompletions(ctx, ChatRequest{Model: "m", Messages: messages})
			return err
		}},
		"chat stream": {2 * minute, func(c *Client) error {
			return drain(c.ChatCompletionsRawStream(ctx, ChatRequest{Model: "m", Messages: messages}))
		}},
		"responses stream": {2 * minute, func(c *Client) error {
			return drain(c.ResponsesRawStream(ctx, ResponsesRequest{Model: "m", Input: "hi"}))
		}},
		"fusion": {10 * minute, func(c *Client) error {
			_, err := c.Fusion(ctx, FusionRequest{Messages: messages})
			return err
		}},
	}
	for name, test := range calls {
		for _, begins := range []bool{false, true} {
			for _, retries := range []int{0, 2} {
				if begins && retries > 0 {
					continue // An answer that has begun is not asked for again.
				}
				synctest.Test(t, func(t *testing.T) {
					client := waiting(t, retries, func(req *http.Request) (*http.Response, error) {
						if !begins {
							<-req.Context().Done()
							return nil, req.Context().Err()
						}
						header := http.Header{"Content-Type": {"text/event-stream"}}
						return &http.Response{StatusCode: 200, Header: header, Body: silence{req.Context()}, Request: req}, nil
					})
					start := time.Now()
					if err := test.call(client); err == nil {
						t.Fatal("a call that gives up expected")
					}
					attempts := time.Duration(retries + 1)
					waited := time.Since(start) // with the pauses between the attempts
					if waited < attempts*test.want || waited > attempts*test.want+minute {
						t.Errorf("%s, begun: %t, %d retries: waited %s, not %s for each attempt", name, begins, retries, waited, test.want)
					}
				})
			}
		}
	}
}

func TestZeroIsNoLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := waiting(t, 0, func(req *http.Request) (*http.Response, error) {
			select {
			case <-time.After(100 * time.Hour):
				return textResponse(http.StatusOK, `{"id":"late"}`, nil), nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		})
		answer, err := client.Responses(context.Background(), ResponsesRequest{Model: "m", Input: "hi", Extra: map[string]any{"timeout": 0}})
		if err != nil || answer.ID != "late" {
			t.Errorf("got %v and %v", answer, err)
		}
	})
}

func waiting(t *testing.T, retries int, answer roundTripFunc) *Client {
	t.Helper()
	client, err := NewClient(Options{
		APIKey: "key", BaseURL: "http://gateway.test/v1", ControlBaseURL: "http://control.test/v1",
		MaxRetries: &retries, Telemetry: telemetryBool(false), HTTPClient: newRoundTripClient(answer),
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

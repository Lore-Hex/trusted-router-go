//go:build go1.26

package sealedtrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The tests of the package's own transport, over TLS to servers on this
// machine.

// host is a trust host of a test: a TLS server that speaks HTTP/2 too.
type host struct {
	*httptest.Server
	opened, closed atomic.Int64
}

func newHost(t *testing.T, handler http.HandlerFunc) *host {
	t.Helper()
	h := &host{Server: httptest.NewUnstartedServer(handler)}
	h.EnableHTTP2 = true
	h.Config.ErrorLog = log.New(io.Discard, "", 0) // Of the handshakes that a test has refused.
	h.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			h.opened.Add(1)
		case http.StateClosed:
			h.closed.Add(1)
		}
	}
	h.StartTLS()
	t.Cleanup(h.Close)
	return h
}

// fetcher is the package's own, except that it trusts this host's
// certificate.
func (h *host) fetcher(patience time.Duration) *fetcher {
	pool := x509.NewCertPool()
	pool.AddCert(h.Certificate())
	return newFetcher(transportTrusting(pool), patience)
}

func (h *host) get(limit int64) (int, []byte, error) {
	return h.fetcher(10*time.Second).get(context.Background(), h.URL+"/page", limit)
}

// unanswered checks that a fetch gave nothing, and no word of why.
func unanswered(t *testing.T, status int, body []byte, err error) {
	t.Helper()
	if status != 0 || body != nil || err != errUnanswered { //nolint:errorlint // The very error: one that wraps another would pass its text on.
		t.Errorf("the fetch returned %d, %q, %v", status, body, err)
	}
}

func TestAFetchSaysNothingOfTheCaller(t *testing.T) {
	var seen *http.Request
	h := newHost(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		_, _ = io.WriteString(w, "page")
	})
	fetcher := h.fetcher(10 * time.Second)
	for i := range 2 {
		status, body, err := fetcher.get(context.Background(), h.URL+"/page", 4)
		if status != http.StatusOK || string(body) != "page" || err != nil {
			t.Fatalf("the fetch returned %d, %q, %v", status, body, err)
		}
		if seen.Method != http.MethodGet || seen.ProtoMajor != 1 || !seen.Close {
			t.Errorf("the request was %s over %s, and closes its connection: %v", seen.Method, seen.Proto, seen.Close)
		}
		seen.Header.Del("Connection")
		if want := (http.Header{"Accept": {"application/json"}, "Accept-Encoding": {"identity"}, "User-Agent": {"trustedrouter-go"}}); len(seen.Header) != len(want) {
			t.Errorf("the request had the headers %v", seen.Header)
		} else {
			for name := range want {
				if seen.Header.Get(name) != want.Get(name) {
					t.Errorf("the request had the header %s: %s", name, seen.Header.Get(name))
				}
			}
		}
		// Each fetch has a connection of its own, which it closes.
		for deadline := time.Now().Add(5 * time.Second); h.closed.Load() != int64(i+1) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		if h.opened.Load() != int64(i+1) || h.closed.Load() != int64(i+1) {
			t.Errorf("%d connections were opened and %d closed after %d fetches", h.opened.Load(), h.closed.Load(), i+1)
		}
	}
}

func TestAnAnswerIsTakenAsItIsOrNotAtAll(t *testing.T) {
	answer := func(status int, headers map[string]string, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/page" {
				t.Errorf("the fetch went on to %s", r.URL.Path)
				return
			}
			for name, value := range headers {
				w.Header().Set(name, value)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	chunked := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			for _, c := range []byte(body) {
				_, _ = w.Write([]byte{c})
				w.(http.Flusher).Flush()
			}
		}
	}
	broken := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4")
		_, _ = io.WriteString(w, "pag")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		status  int
		body    string
	}{
		{"at its limit", answer(200, nil, "page"), 200, "page"},
		{"at its limit in pieces", chunked("page"), 200, "page"},
		{"in the identity coding", answer(200, map[string]string{"Content-Encoding": "Identity"}, "page"), 200, "page"},
		{"empty", answer(200, nil, ""), 200, ""},
		{"not found", answer(404, nil, "page"), 404, ""},
		{"a redirect", answer(302, map[string]string{"Location": "/elsewhere"}, "page"), 302, ""},
		{"in part", answer(206, nil, "page"), 206, ""},
		{"past its limit", answer(200, nil, "pages"), 0, ""},
		{"past its limit in pieces", chunked("pages"), 0, ""},
		{"in another coding", answer(200, map[string]string{"Content-Encoding": "gzip"}, "page"), 0, ""},
		{"broken off", broken, 0, ""},
		{"with headers past their limit", answer(200, map[string]string{"X-Long": strings.Repeat("a", 70<<10)}, "page"), 0, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHost(t, test.handler)
			status, body, err := h.get(4)
			if test.status == 0 {
				unanswered(t, status, body, err)
			} else if status != test.status || string(body) != test.body || err != nil {
				t.Errorf("the fetch returned %d, %q, %v", status, body, err)
			}
			evidence, err := h.fetcher(10*time.Second).evidence(context.Background(), h.URL+"/page", 4)
			if test.status == 200 != (err == nil) || string(evidence) != test.body {
				t.Errorf("as evidence: %q, %v", evidence, err)
			}
		})
	}
}

// An answer names no coding, or identity once. An empty header is not none,
// and one given twice is read as a whole.
func TestEveryCodingOfAnAnswerCounts(t *testing.T) {
	var codings []string
	h := newHost(t, func(w http.ResponseWriter, _ *http.Request) {
		if codings != nil {
			w.Header()["Content-Encoding"] = codings
		}
		_, _ = io.WriteString(w, "page")
	})
	for _, test := range []struct {
		codings []string
		taken   bool
	}{
		{nil, true},
		{[]string{"identity"}, true},
		{[]string{"IDENTITY"}, true},
		{[]string{""}, false},
		{[]string{"identity", "identity"}, false},
		{[]string{"identity, identity"}, false},
		{[]string{"identity", ""}, false},
		{[]string{"identity", "gzip"}, false},
		{[]string{"gzip", "identity"}, false},
	} {
		codings = test.codings
		status, body, err := h.get(4)
		if !test.taken {
			unanswered(t, status, body, err)
		} else if status != http.StatusOK || string(body) != "page" || err != nil {
			t.Errorf("with the codings %q the fetch returned %d, %q, %v", test.codings, status, body, err)
		}
	}
}

func TestOnlyATrustedServerOverTLSIsAsked(t *testing.T) {
	asked := false
	handler := func(w http.ResponseWriter, _ *http.Request) { asked = true; _, _ = io.WriteString(w, "page") }
	h := newHost(t, handler)
	ctx := context.Background()
	check := func(name string, fetcher *fetcher, url string) {
		t.Helper()
		if status, body, err := fetcher.get(ctx, url, 4); asked || err == nil {
			t.Errorf("%s: the fetch returned %d, %q, %v", name, status, body, err)
		}
		asked = false
	}
	check("a server of no known authority", newFetcher(transportTrusting(x509.NewCertPool()), 10*time.Second), h.URL)
	check("another name", h.fetcher(10*time.Second), strings.Replace(h.URL, "127.0.0.1", "localhost", 1))
	check("a url with a user", h.fetcher(10*time.Second), strings.Replace(h.URL, "https://", "https://user@", 1))

	plain := httptest.NewServer(http.HandlerFunc(handler))
	defer plain.Close()
	check("no TLS", h.fetcher(10*time.Second), plain.URL)

	old := httptest.NewUnstartedServer(http.HandlerFunc(handler))
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11} //nolint:gosec // The old version is what the client has to refuse.
	old.Config.ErrorLog = log.New(io.Discard, "", 0)
	old.StartTLS()
	defer old.Close()
	pool := x509.NewCertPool()
	pool.AddCert(old.Certificate())
	check("TLS 1.1", newFetcher(transportTrusting(pool), 10*time.Second), old.URL)

	ended, cancel := context.WithCancel(ctx)
	cancel()
	opened := h.opened.Load()
	status, body, err := h.fetcher(10*time.Second).get(ended, h.URL, 4)
	if unanswered(t, status, body, err); h.opened.Load() != opened {
		t.Error("an ended call opened a connection")
	}

	// The same server is asked where nothing is wrong.
	if status, _, err := h.get(4); status != http.StatusOK || err != nil || !asked {
		t.Errorf("the fetch returned %d, %v", status, err)
	}
}

// A call whose caller has left sends nothing, whatever its transport would do.
func TestAnEndedCallSendsNothing(t *testing.T) {
	ctx, leave := context.WithCancel(context.Background())
	leave()
	n := new(network)
	status, body, err := newFetcher(n, time.Minute).get(ctx, KeySetURL, 4)
	if unanswered(t, status, body, err); len(n.fetched()) != 0 {
		t.Errorf("the fetches were %v", n.fetched())
	}
}

func TestATransportOfItsOwn(t *testing.T) {
	transport := transportTrusting(nil)
	if transport.Proxy != nil || transport.TLSClientConfig.KeyLogWriter != nil || transport.TLSClientConfig.InsecureSkipVerify ||
		transport.ForceAttemptHTTP2 || !transport.DisableKeepAlives || !transport.DisableCompression {
		t.Errorf("%+v", transport)
	}
	if transport.MaxResponseHeaderBytes != 64<<10 {
		t.Errorf("the headers of an answer have the limit %d", transport.MaxResponseHeaderBytes)
	}
	if dialer.Timeout != 10*time.Second || transport.TLSHandshakeTimeout != 10*time.Second {
		t.Errorf("a connection has %v to be opened, and %v for its handshake", dialer.Timeout, transport.TLSHandshakeTimeout)
	}
	if newFetcher(transport, time.Second).client(context.Background()).Jar != nil {
		t.Error("the fetches keep cookies")
	}
}

// Whatever a server does, a fetch ends when its time is up or its caller
// leaves.
func TestAFetchThatStallsIsGivenUp(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	wait := func(r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}
	headers := newHost(t, func(_ http.ResponseWriter, r *http.Request) { wait(r) })
	body := newHost(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pa")
		w.(http.Flusher).Flush()
		wait(r)
	})
	drip := newHost(t, func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, "p"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
		}
	})
	// A name server that never answers.
	resolver := net.DefaultResolver
	defer func() { net.DefaultResolver = resolver }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	for _, test := range []struct{ name, url string }{
		{"the lookup", "https://trust.example.invalid"},
		{"the handshake", "https://" + silent.Addr().String()},
		{"the headers", headers.URL},
		{"the body", body.URL},
		{"a body that never ends", drip.URL},
	} {
		t.Run(test.name, func(t *testing.T) {
			pool := x509.NewCertPool()
			for _, h := range []*host{headers, body, drip} {
				pool.AddCert(h.Certificate())
			}
			const patience = 100 * time.Millisecond
			started := time.Now()
			status, got, err := newFetcher(transportTrusting(pool), patience).get(context.Background(), test.url, 1<<20)
			unanswered(t, status, got, err)
			if took := time.Since(started); took < patience || took > patience+3*time.Second {
				t.Errorf("the fetch took %v", took)
			}

			ctx, cancel := context.WithTimeout(context.Background(), patience)
			defer cancel()
			started = time.Now()
			status, got, err = newFetcher(transportTrusting(pool), time.Minute).get(ctx, test.url, 1<<20)
			unanswered(t, status, got, err)
			if took := time.Since(started); took > patience+3*time.Second {
				t.Errorf("the fetch went on for %v after its caller left", took)
			}
		})
	}
}

// A fetch that has stalled ends in one of two ways: its time is up, or its
// caller leaves.
var endings = []struct {
	name     string
	patience time.Duration
	leaves   bool
}{
	{"its time is up", 300 * time.Millisecond, false},
	{"its caller leaves", time.Minute, true},
}

// Nothing of a fetch goes on after it. A server that accepts and then says
// nothing sees the connection closed.
func TestAStalledHandshakeEndsWithItsFetch(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for _, test := range endings {
		t.Run(test.name, func(t *testing.T) {
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			closed := make(chan error, 1)
			go func() {
				connection, err := silent.Accept()
				if err != nil {
					closed <- err
					return
				}
				defer connection.Close()
				_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, err = connection.Read(make([]byte, 1))
				if test.leaves {
					leave()
				}
				if err == nil {
					_, err = io.Copy(io.Discard, connection)
				}
				closed <- err
			}()
			status, body, err := newFetcher(transportTrusting(x509.NewCertPool()), test.patience).get(ctx, "https://"+silent.Addr().String(), 4)
			unanswered(t, status, body, err)
			select {
			case err := <-closed:
				if errors.Is(err, os.ErrDeadlineExceeded) {
					t.Error("the connection was still open 5 seconds later")
				}
			case <-time.After(10 * time.Second):
				t.Error("the server saw no connection")
			}
		})
	}
}

// Neither does a connection that is still being opened.
func TestAStalledDialEndsWithItsFetch(t *testing.T) {
	for _, test := range endings {
		t.Run(test.name, func(t *testing.T) {
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			ended := make(chan struct{})
			transport := transportTrusting(x509.NewCertPool())
			transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				if test.leaves {
					leave()
				}
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			}
			status, body, err := newFetcher(transport, test.patience).get(ctx, "https://trust.example.invalid", 4)
			unanswered(t, status, body, err)
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Error("the connection was still being opened 5 seconds later")
			}
		})
	}
}

// counted is a body that never ends, and counts what is read of it.
type counted struct{ read int64 }

func (c *counted) Read(p []byte) (int, error) { c.read += int64(len(p)); return len(p), nil }
func (c *counted) Close() error               { return nil }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestABodyPastItsLimitIsReadNoFurther(t *testing.T) {
	const limit = 1000
	for _, test := range []struct{ stated, read int64 }{{-1, limit + 1}, {limit, limit + 1}, {limit + 1, 0}} {
		body := &counted{}
		fetcher := newFetcher(roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body, ContentLength: test.stated, Request: r}, nil
		}), time.Second)
		status, got, err := fetcher.get(context.Background(), "https://trust.example.invalid", limit)
		if unanswered(t, status, got, err); body.read != test.read {
			t.Errorf("read %d bytes of a body of %d", body.read, test.stated)
		}
	}
}

// What a fetch returns was there before its time was up: a body whose last
// byte came later is not used.
func TestABodyThatEndsTooLateIsNotUsed(t *testing.T) {
	const patience = 200 * time.Millisecond
	late := func(wait time.Duration) *fetcher {
		return newFetcher(roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: -1, Request: r,
				Body: io.NopCloser(&slowReader{Reader: strings.NewReader("page"), wait: wait})}, nil
		}), patience)
	}
	status, body, err := late(2*patience).get(context.Background(), "https://trust.example.invalid", 4)
	unanswered(t, status, body, err)
	if status, body, err := late(0).get(context.Background(), "https://trust.example.invalid", 4); status != 200 || string(body) != "page" || err != nil {
		t.Errorf("the fetch returned %d, %q, %v", status, body, err)
	}
}

// slowReader waits before it reports the end, whatever the context says.
type slowReader struct {
	io.Reader
	wait time.Duration
}

func (s *slowReader) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		time.Sleep(s.wait)
	}
	return n, err
}

// The limits of the evidence, at the checker: what is one byte longer is not
// used.
func TestTheLimitsOfTheEvidence(t *testing.T) {
	limits := map[string]int64{}
	recording := newFetcher(roundTrip(func(r *http.Request) (*http.Response, error) {
		body := &counted{}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: -1, Request: r,
			Body: struct {
				io.Reader
				io.Closer
			}{body, closer(func() { limits[r.URL.String()] = body.read - 1 })}}, nil
	}), 10*time.Second)
	if _, err := fetchKeySet(context.Background(), recording); err == nil {
		t.Error("an endless key set was read")
	}
	// The list is over its limit, so that its bundle is not asked for.
	if lists, err := fetchLists(context.Background(), recording); len(lists) != 0 || err != nil {
		t.Errorf("got %d lists, %v", len(lists), err)
	}
	want := map[string]int64{KeySetURL: 256 << 10, trustHosts[0] + listPath: 16 << 10, trustHosts[1] + listPath: 16 << 10}
	for url, limit := range want {
		if limits[url] != limit {
			t.Errorf("%s has the limit %d", url, limits[url])
		}
	}
	if len(limits) != len(want) {
		t.Errorf("the fetches were %v", limits)
	}
	if maxBundleBytes != 64<<10 {
		t.Errorf("a bundle has the limit %s", strconv.Itoa(maxBundleBytes))
	}
}

type closer func()

func (c closer) Close() error { c(); return nil }

func TestAKeySetThatCannotBeUsed(t *testing.T) {
	for name, page := range map[string][]byte{
		"missing":               nil,
		"not JSON":              []byte("keys"),
		"a list":                []byte("[]"),
		"without keys":          []byte("{}"),
		"keys that are no list": []byte(`{"keys":{}}`),
		"a member twice":        []byte(`{"keys":[],"keys":[]}`),
		"over its limit":        bytes.Repeat([]byte{' '}, 256<<10+1),
	} {
		b := newBench(t)
		answer := b.serve(newEvidence())
		if delete(b.network.pages, KeySetURL); page != nil {
			b.network.pages[KeySetURL] = page
		}
		_, err := b.checkAt(answer, testNow)
		wantRefusal(t, err, 2, "attestation_keys_unavailable")
		if fetched := b.network.fetched(); len(fetched) != 1 {
			t.Errorf("%s: the fetches were %v", name, fetched)
		}
	}
}

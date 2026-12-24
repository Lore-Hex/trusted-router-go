//go:build go1.26

package sealedtrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	// fetchPatience is the time of one fetch in all, from the lookup of the
	// host's name to the last byte of the body.
	fetchPatience = 10 * time.Second

	// maxFetchHeaderBytes bounds the headers of an answer.
	maxFetchHeaderBytes = 64 << 10

	// userAgent says no more than which client this is.
	userAgent = "trustedrouter-go"
)

// errUnanswered is every failure of a fetch. It holds no detail of the
// network or of the answer.
var errUnanswered = errors.New("no answer to use")

// dialer opens the connections of the fetches.
var dialer = net.Dialer{Timeout: fetchPatience}

// newTransport is the transport for the evidence of checks 2 and 4, which is
// this package's own and never the caller's. It trusts the system's own
// certificate authorities.
func newTransport() (http.RoundTripper, error) {
	authorities, err := systemAuthorities()
	if err != nil {
		return nil, err
	}
	return transportTrusting(authorities), nil
}

// transportTrusting speaks HTTP/1.1 over TLS, to servers whose certificates
// verify by authorities (nil is the system's own verifier), with no proxy and
// no log of keys, on a new connection for each request.
func transportTrusting(authorities *x509.CertPool) *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy:                  nil, // Not http.ProxyFromEnvironment.
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    fetchPatience,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: authorities},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxFetchHeaderBytes,
		Protocols:              protocols,
	}
}

// A fetcher makes the requests for evidence.
type fetcher struct {
	transport http.RoundTripper
	patience  time.Duration
}

// newFetcher makes requests over transport, each with this much time.
func newFetcher(transport http.RoundTripper, patience time.Duration) *fetcher {
	return &fetcher{transport: transport, patience: patience}
}

// client makes the one request of a fetch, whose context is ctx. It follows
// no redirect, keeps no cookie and carries no credential.
//
// Its connection ends with the fetch. net/http alone goes on to open one
// after the request has ended, for a later request to use, and a server that
// accepts and then says nothing could hold it. No request here uses the
// connection of another.
func (f *fetcher) client(ctx context.Context) *http.Client {
	transport := f.transport
	if own, ok := transport.(*http.Transport); ok {
		dial := own.DialContext
		own = own.Clone()
		own.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
			connection, err := dial(ctx, network, address)
			if err == nil {
				context.AfterFunc(ctx, func() {
					_ = connection.Close() //nolint:errcheck // Close is best-effort cleanup; the fetch is over.
				})
			}
			return connection, err
		}
		transport = own
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// get makes one GET request over HTTPS and returns the answer's status and,
// for a 200, its body as sent, of at most limit bytes. It gives up when ctx
// ends or the fetch's time is up; what arrives later is not used.
func (f *fetcher) get(ctx context.Context, url string, limit int64) (int, []byte, error) {
	if ctx.Err() != nil {
		return 0, nil, errUnanswered // An ended call sends nothing.
	}
	ctx, cancel := context.WithTimeout(ctx, f.patience)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil || request.URL.Scheme != "https" || request.URL.User != nil {
		return 0, nil, errUnanswered
	}
	// Identity is the only coding it takes, so that limit counts the bytes
	// sent.
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", userAgent)
	response, err := f.client(ctx).Do(request)
	if err != nil {
		return 0, nil, errUnanswered
	}
	defer response.Body.Close() //nolint:errcheck // Close is best-effort cleanup; the body was read or is not used.
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil, nil
	}
	if !asItIs(response.Header.Values("Content-Encoding")) || response.ContentLength > limit {
		return 0, nil, errUnanswered
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(body)) > limit || ctx.Err() != nil {
		return 0, nil, errUnanswered
	}
	return http.StatusOK, body, nil
}

// asItIs reports whether an answer with these Content-Encoding headers has its
// body as it is: none, or one that says identity. An empty one says nothing
// that a client could go by.
func asItIs(codings []string) bool {
	return len(codings) == 0 || len(codings) == 1 && strings.EqualFold(codings[0], "identity")
}

// evidence is the body of a 200 answer to get, or errUnanswered.
func (f *fetcher) evidence(ctx context.Context, url string, limit int64) ([]byte, error) {
	status, body, err := f.get(ctx, url, limit)
	if err != nil || status != http.StatusOK {
		return nil, errUnanswered
	}
	return body, nil
}

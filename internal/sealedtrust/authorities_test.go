//go:build go1.26

package sealedtrust

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// childURL, in the environment of this test binary's own second run, is the
// server that only the environment names an authority for.
const childURL = "SEALEDTRUST_TEST_URL"

// Whoever can write to a program's environment does not choose who can answer
// for Google or for a trust host: no proxy and no certificate authority is
// taken from there. The environment has to be there as the process starts, so
// this test runs itself again with it.
func TestTheEnvironmentGivesNoProxyAndNoAuthority(t *testing.T) {
	if url := os.Getenv(childURL); url != "" {
		withTheEnvironment(t, url)
		return
	}
	var asked atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, "page")
	}))
	defer server.Close()
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	var mu sync.Mutex
	var proxied []string
	go func() {
		for {
			connection, err := proxy.Accept()
			if err != nil {
				return
			}
			line, err := bufio.NewReader(connection).ReadString('\n')
			mu.Lock()
			proxied = append(proxied, strings.TrimSpace(line))
			mu.Unlock()
			if err == nil {
				_, _ = io.WriteString(connection, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			}
			_ = connection.Close()
		}
	}()
	directory := t.TempDir()
	file := filepath.Join(directory, "authority.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestTheEnvironmentGivesNoProxyAndNoAuthority$", "-test.v") //nolint:gosec,noctx // This test binary itself.
	child.Env = append(os.Environ(), childURL+"="+server.URL, "SSL_CERT_FILE="+file, "SSL_CERT_DIR="+directory, "NO_PROXY=", "no_proxy=")
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		value := "=http://" + proxy.Addr().String()
		child.Env = append(child.Env, name+value, strings.ToLower(name)+value)
	}
	output, err := child.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestTheEnvironmentGivesNoProxyAndNoAuthority") {
		t.Fatalf("%v\n%s", err, output)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(proxied) != 1 || !strings.HasPrefix(proxied[0], "CONNECT control.example.invalid") || asked.Load() != 1 {
		t.Errorf("the proxy was asked %q, and the server %d times", proxied, asked.Load())
	}
}

func withTheEnvironment(t *testing.T, url string) {
	// No name is looked up on the network.
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no network")
	}}
	ctx := context.Background()
	fetcher, err := New(Config{Source: &rootSource{}}).ownFetcher(ctx)
	if err != nil {
		// Since Go 1.27 the variables replace the system's own verifier on
		// these systems too, and there is no other way to it.
		if wantRefusal(t, err, 2, "trust_client_unavailable"); runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
			t.Error("the system's own certificate authorities were not found")
		}
	} else {
		for _, page := range []string{url, "https://trust.example.invalid"} {
			if status, body, err := fetcher.get(ctx, page, 1<<10); err == nil {
				t.Errorf("%s was fetched: %d, %q", page, status, body)
			}
		}
	}

	// The environment does name both: a client that takes them from there
	// reaches the server, and the proxy.
	named, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(named)
	control := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	for page, reached := range map[string]bool{url: true, "https://control.example.invalid": false} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := control.Do(request)
		if (err == nil) != reached {
			t.Errorf("the other client got %v from %s", err, page)
		}
		if err == nil {
			_ = response.Body.Close()
		}
	}
}

func TestTheSystemsAuthoritiesAreReadFromItsOwnPlaces(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	directory := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bundle, other := write("bundle.pem", string(certificate)), write("other.pem", "no certificate")
	missing := filepath.Join(directory, "missing")
	write("each/one.pem", string(certificate))
	write("each/readme", "no certificate")
	write("none/readme", "no certificate")
	each, none := filepath.Join(directory, "each"), filepath.Join(directory, "none")
	want := x509.NewCertPool()
	want.AddCert(server.Certificate())
	for _, test := range []struct {
		name               string
		files, directories []string
		found              bool
	}{
		{"the first file that is there", []string{missing, bundle, other}, nil, true},
		{"no file after the first", []string{other, bundle}, nil, false},
		{"every file of a directory", nil, []string{missing, each}, true},
		{"a file without a certificate and a directory with one", []string{other}, []string{each}, true},
		{"nothing", []string{missing}, []string{missing, none}, false},
	} {
		pool, err := readAuthorities(test.files, test.directories)
		if test.found && (err != nil || !pool.Equal(want)) || !test.found && (pool != nil || !errors.Is(err, errNoAuthorities)) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	for _, system := range []string{"linux", "android", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris", "illumos", "aix", "plan9"} {
		if files, directories := authorityPlaces(system); len(files)+len(directories) == 0 {
			t.Errorf("no place is known for %s", system)
		}
	}
	if files, directories := authorityPlaces("another"); len(files)+len(directories) != 0 {
		t.Error("a system it does not know has places")
	}
}

func TestOnlyTheSystemsOwnVerifierStandsForItself(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	read := x509.NewCertPool()
	read.AddCert(server.Certificate())
	if verifiesItself(read) || verifiesItself(x509.NewCertPool()) {
		t.Error("a pool of certificates was taken for the system's own verifier")
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		if os.Getenv("SSL_CERT_FILE") != "" || os.Getenv("SSL_CERT_DIR") != "" {
			t.Skip("this environment names certificate authorities")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || !verifiesItself(pool) {
			t.Errorf("this system's verifier was not recognized: %v", err)
		}
		if authorities, err := systemAuthorities(); authorities != nil || err != nil {
			t.Errorf("got %v, %v", authorities, err)
		}
	}
}

// Without authorities there is no client, and so no fetch. It is tried again
// at the next check.
func TestAClientThatCannotBeMadeRefusesCheck2(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	transport := b.config.Transport
	b.config.Transport = func() (http.RoundTripper, error) { return nil, errors.New(unspeakable) }
	_, err := b.checkAt(answer, testNow)
	wantRefusal(t, err, 2, "trust_client_unavailable")
	b.config.Transport = transport
	b.passed(answer, testNow)
	if n := len(b.network.fetched()); n != 5 {
		t.Errorf("%d fetches", n)
	}
	if config := New(Config{}).config; config.FetchPatience != 10*time.Second || config.RefreshPatience != 30*time.Second {
		t.Errorf("a fetch has %v, and a refresh %v", config.FetchPatience, config.RefreshPatience)
	}
}

// All checks share one start of the client, which reads the certificate
// authorities. None waits for it longer than its own context allows, the one
// that made it included.
func TestNoCheckWaitsForTheStartAfterItsCallerLeft(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	const checks = 2
	var starts atomic.Int64
	started, goOn := make(chan struct{}, checks+1), make(chan struct{})
	b.config.Transport = func() (http.RoundTripper, error) {
		starts.Add(1)
		started <- struct{}{}
		<-goOn
		return b.network, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left := make(chan error, checks)
	for i := range checks {
		go func() { _, err := b.Check(ctx, answer, time.Unix(testNow, 0), testSuites); left <- err }()
		if i == 0 {
			<-started
		}
	}
	cancel()
	for range checks {
		select {
		case err := <-left:
			if wantRefusal(t, err, 2, "canceled"); !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a check waited on after its context had ended")
		}
	}
	if len(b.network.fetched()) != 0 {
		t.Error("evidence was fetched")
	}
	// The start goes on, and the next check uses what it made.
	close(goOn)
	b.passed(answer, testNow)
	if n := starts.Load(); n != 1 {
		t.Errorf("the client was made %d times", n)
	}
}

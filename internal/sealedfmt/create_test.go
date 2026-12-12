//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// unknownSuite names a suite the gateway does not offer.
const unknownSuite = "x448-hkdf-sha512-aes-256-gcm"

// The create, the header and the result key, beyond the vectors: a round
// trip through the client's sealing and the gateway's opening, what a create
// may and may not be, and that nothing of a create is in an error.

// testHeader is a managed header for a fresh sealing key and result key of
// the given suites.
func testHeader(t *testing.T, sealing, result string, count int64) (Header, hpke.PrivateKey, hpke.PrivateKey) {
	t.Helper()
	sealingSuite, _ := suiteNamed(sealing)
	resultSuite, _ := suiteNamed(result)
	sealingKey := must[hpke.PrivateKey](t)(sealingSuite.kem.GenerateKey())
	resultKey := must[hpke.PrivateKey](t)(resultSuite.kem.GenerateKey())
	h := Header{
		Suite:       sealing,
		KeyID:       testKeyID(t, sealing, sealingKey.PublicKey().Bytes()),
		Endpoint:    "/v1/chat/completions",
		Model:       "vendor/model-1",
		Count:       count,
		Owner:       strings.Repeat("ab", 32),
		ResultSuite: result,
		ResultKey:   resultKey.PublicKey().Bytes(),
	}
	copy(h.SealID[:], "0123456789abcdef")
	return h, sealingKey, resultKey
}

// sealedBody seals requests under h and returns the create's body.
func sealedBody(t *testing.T, h Header, sealingKey hpke.PrivateKey, pool []byte, requests [][]byte) []byte {
	t.Helper()
	enc, ciphertexts := mustSealed(t)(SealCreate(h, sealingKey.PublicKey().Bytes(), requests))
	block := SealBlock{Suite: h.Suite, KeyID: h.KeyID, Enc: enc, SealID: h.SealID, ResultSuite: h.ResultSuite,
		ResultKey: h.ResultKey, Count: h.Count}
	return must[[]byte](t)(EncodeCreate(h.Endpoint, h.Model, block, pool, ciphertexts))
}

func mustSealed(t *testing.T) func([]byte, [][]byte, error) ([]byte, [][]byte) {
	return func(a []byte, b [][]byte, err error) ([]byte, [][]byte) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
}

// gatewayOpens reads and opens a create as the gateway does, for the caller
// whose key hash is owner.
func gatewayOpens(t *testing.T, body []byte, owner string, key hpke.PrivateKey) ([][]byte, error) {
	t.Helper()
	c, err := ParseCreate(body)
	if err != nil {
		return nil, err
	}
	h, err := c.Header(owner)
	if err != nil {
		return nil, err
	}
	header := must[[]byte](t)(h.Encode())
	recipient, err := NewCreateRecipient(c.Seal.Suite, key, c.Seal.Enc, header)
	if err != nil {
		return nil, &RequestError{Index: 0}
	}
	return OpenRequests(recipient, c.Requests)
}

func TestACreateSealedByTheClientOpensAtTheGateway(t *testing.T) {
	for _, suites := range [][2]string{{SuiteX25519, SuiteX25519}, {SuiteXWing, SuiteXWing}, {SuiteXWing, SuiteX25519}, {SuiteX25519, SuiteXWing}} {
		h, sealingKey, _ := testHeader(t, suites[0], suites[1], 3)
		requests := [][]byte{[]byte(`{"custom_id":"a","body":{}}`), []byte(`{"custom_id":"b","body":{}}`), []byte(`{"custom_id":"c","body":{}}`)}
		body := sealedBody(t, h, sealingKey, nil, requests)
		opened, err := gatewayOpens(t, body, h.Owner, sealingKey)
		if err != nil {
			t.Fatalf("%v: %v", suites, err)
		}
		for i := range requests {
			mustEqual(t, "opened", opened[i], requests[i])
		}
		// Another owner builds another header, and nothing opens.
		_, err = gatewayOpens(t, body, strings.Repeat("cd", 32), sealingKey)
		var requestErr *RequestError
		if !errors.As(err, &requestErr) || requestErr.Index != 0 {
			t.Errorf("%v: another owner: %v", suites, err)
		}
		// The same requests sealed again are another batch.
		again := sealedBody(t, h, sealingKey, nil, requests)
		first, second := must[Create](t)(ParseCreate(body)), must[Create](t)(ParseCreate(again))
		header := must[[]byte](t)(h.Encode())
		if must[string](t)(BatchID(header, first.Seal.Enc)) == must[string](t)(BatchID(header, second.Seal.Enc)) {
			t.Errorf("%v: two sealings are one batch", suites)
		}
	}
}

func TestOpenRequestsCountsTheMessages(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 4)
	requests := [][]byte{[]byte("request zero, long enough"), []byte("request one"), []byte("request two"), []byte("request three")}
	enc, ciphertexts := mustSealed(t)(SealCreate(h, sealingKey.PublicKey().Bytes(), requests))
	header := must[[]byte](t)(h.Encode())
	open := func(order []int) error {
		recipient := must[*hpke.Recipient](t)(NewCreateRecipient(h.Suite, sealingKey, enc, header))
		set := make([][]byte, 0, len(order))
		for _, i := range order {
			set = append(set, ciphertexts[i])
		}
		opened, err := OpenRequests(recipient, set)
		if err == nil && len(opened) != len(order) {
			t.Fatalf("%d opened of %d", len(opened), len(order))
		}
		return err
	}
	if err := open([]int{0, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		order []int
		index int
	}{
		{[]int{0, 2, 3}, 1},
		{[]int{0, 0, 1, 2}, 1},
		{[]int{1, 0, 2, 3}, 0},
		{[]int{0, 1, 3, 2}, 2},
	} {
		var requestErr *RequestError
		if err := open(c.order); !errors.As(err, &requestErr) || requestErr.Index != c.index {
			t.Errorf("%v: %v, want index %d", c.order, err, c.index)
		}
	}
	if _, err := OpenRequests(nil, ciphertexts); !errors.Is(err, ErrRequest) {
		t.Errorf("no opener: %v", err)
	}
	if _, err := OpenRequests(must[*hpke.Recipient](t)(NewCreateRecipient(h.Suite, sealingKey, enc, header)), nil); !errors.Is(err, ErrRequest) {
		t.Errorf("no requests: %v", err)
	}
}

// clearingOpener opens three messages and refuses the fourth, and keeps
// what it gave out, to see that OpenRequests clears it on a refusal.
type clearingOpener struct{ given [][]byte }

func (o *clearingOpener) Open(_, ciphertext []byte) ([]byte, error) {
	if len(o.given) == 3 {
		return nil, errors.New("the opener's own words")
	}
	plaintext := bytes.Clone(ciphertext)
	o.given = append(o.given, plaintext)
	return plaintext, nil
}

func TestOpenRequestsClearsWhatItOpenedWhenOneDoesNotOpen(t *testing.T) {
	opener := &clearingOpener{}
	_, err := OpenRequests(opener, [][]byte{[]byte("first plaintext"), []byte("second plaintext"), []byte("third plaintext"), []byte("fourth")})
	var requestErr *RequestError
	if !errors.As(err, &requestErr) || requestErr.Index != 3 || !errors.Is(err, ErrOpen) || requestErr.Opener == nil {
		t.Fatalf("%v", err)
	}
	if requestErr.Opener.Error() != "the opener's own words" || strings.Contains(err.Error(), "own words") {
		t.Errorf("the opener's error is %v, and the refusal says %q", requestErr.Opener, err.Error())
	}
	for i, given := range opener.given {
		if !bytes.Equal(given, make([]byte, len(given))) {
			t.Errorf("opened request %d is still there: %q", i, given)
		}
	}
	if strings.Contains(err.Error(), "plaintext") || strings.Contains(err.Error(), "3") {
		t.Errorf("the error says %q", err.Error())
	}
}

func TestCheckResultKey(t *testing.T) {
	x25519 := must[hpke.PrivateKey](t)(hpke.DHKEM(ecdh.X25519()).GenerateKey()).PublicKey().Bytes()
	xwing := must[hpke.PrivateKey](t)(hpke.MLKEM768X25519().GenerateKey()).PublicKey().Bytes()
	orderEight := unhex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
	unreduced := append([]byte{0x01, 0xfd}, xwing[2:]...)
	for _, c := range []struct {
		name   string
		suite  string
		key    []byte
		usable bool
	}{
		{"an X25519 key", SuiteX25519, x25519, true},
		{"an X-Wing key", SuiteXWing, xwing, true},
		{"the all-zero X25519 key", SuiteX25519, make([]byte, 32), false},
		{"an X25519 key of order eight", SuiteX25519, orderEight, false},
		{"an X-Wing key whose ML-KEM part is not reduced", SuiteXWing, unreduced, false},
		{"an X-Wing key whose X25519 half is zero", SuiteXWing, append(bytes.Clone(xwing[:1184]), make([]byte, 32)...), false},
		{"an X-Wing key whose X25519 half is of order eight", SuiteXWing, append(bytes.Clone(xwing[:1184]), orderEight...), false},
		{"an X25519 key under the X-Wing suite", SuiteXWing, x25519, false},
		{"an X-Wing key under the X25519 suite", SuiteX25519, xwing, false},
		{"an unknown suite", unknownSuite, x25519, false},
	} {
		err := CheckResultKey(c.suite, c.key)
		if c.usable != (err == nil) || (err != nil && !errors.Is(err, ErrResultKeyUnusable)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestParseCreateReadsTheCreateStrictly(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 2)
	requests := [][]byte{[]byte("request zero"), []byte("request one")}
	body := sealedBody(t, h, sealingKey, nil, requests)
	text := string(body)
	pool := []byte(`{"finish_within":"2d","max_price":"150%"}`)
	poolHeader := h
	poolHeader.Pool = &PoolTerms{MaxPrice: "150%", FinishWithin: "2d", OnDeadline: DefaultOnDeadline, MinPrivacy: DefaultMinPrivacy}
	poolBody := sealedBody(t, poolHeader, sealingKey, pool, requests)
	if opened, err := gatewayOpens(t, poolBody, h.Owner, sealingKey); err != nil || len(opened) != 2 {
		t.Fatalf("a Pool create: %v", err)
	}
	if c := must[Create](t)(ParseCreate(poolBody)); !bytes.Equal(c.PoolObject, pool) || *c.Pool != *poolHeader.Pool {
		t.Errorf("the Pool create reads as %+v", c)
	}
	spaced := strings.NewReplacer(`{"endpoint":`, "{ \"endpoint\" :\n", `,"requests":[`, " ,\t\"requests\" : [ ", `"]}`, "\" ] }\r\n").Replace(text)
	if opened, err := gatewayOpens(t, []byte(spaced), h.Owner, sealingKey); err != nil || len(opened) != 2 {
		t.Errorf("white space between the create's tokens: %v", err)
	}
	escaped := strings.Replace(text, `"model":"vendor/model-1"`, `"model":"vendor`+"\\"+`/model-1"`, 1)
	if opened, err := gatewayOpens(t, []byte(escaped), h.Owner, sealingKey); err != nil || len(opened) != 2 {
		t.Errorf("the model as a JSON string with an escape is the model as decoded: %v", err)
	}
	for _, c := range []struct {
		name string
		body string
		want error
	}{
		{"a byte order mark", "\xef\xbb\xbf" + text, ErrNotJSON},
		{"a byte that is not UTF-8", strings.Replace(text, `"model":"vendor/model-1"`, "\"model\":\"vendor/model-\xff\"", 1), ErrNotJSON},
		{"two values", text + " {}", ErrNotJSON},
		{"an array", "[" + text + "]", ErrFields},
		{"no seal block", strings.Replace(text, `"seal":`, `"sealed":`, 1), ErrFields},
		{"a pool after the requests", text[:len(text)-1] + `,"pool":{"max_price":"1%","finish_within":"1d"}}`, ErrFields},
		{"requests that are not a list", strings.Split(text, `"requests":`)[0] + `"requests":{"a":1}}`, ErrFields},
		{"a member after the model", strings.Replace(text, `"model":"vendor/model-1"`, `"model":"vendor/model-1","x":"y"`, 1), ErrFields},
		{"a model that is a number", strings.Replace(text, `"model":"vendor/model-1"`, `"model":1`, 1), ErrValue},
		{"an empty model", strings.Replace(text, `"model":"vendor/model-1"`, `"model":""`, 1), ErrValue},
		{"a model with a quotation mark", strings.Replace(text, `"model":"vendor/model-1"`, `"model":"vendor`+"\\"+`"model"`, 1), ErrValue},
		{"a request that is too short", strings.Replace(text, `,"requests":["`, `,"requests":["AAAA","`, 1), ErrRequest},
		{"a request that is not base64", strings.Replace(text, `,"requests":["`, `,"requests":["*`, 1), ErrRequest},
		{"a pool with a number", strings.Replace(string(poolBody), `"max_price":"150%"`, `"max_price":150`, 1), ErrValue},
		{"a pool with a member twice", strings.Replace(string(poolBody), `"max_price":"150%"`, `"max_price":"150%","max_price":"150%"`, 1), ErrDuplicate},
		{"a member twice in a request", strings.Replace(text, `,"requests":["`, `,"requests":[{"a":1,"a":2},"`, 1), ErrDuplicate},
	} {
		_, err := ParseCreate([]byte(c.body))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := ParseCreate(make([]byte, MaxCreateBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a create over its limit: %v", err)
	}
}

func TestParseCreateTakesAtMost50000Requests(t *testing.T) {
	element := `"` + strings.Repeat("A", 24) + `"`
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	one := string(sealedBody(t, h, sealingKey, nil, [][]byte{[]byte("one request")}))
	build := func(n int) []byte {
		body := strings.Replace(one, `"count":1}`, `"count":`+strconv.Itoa(n)+`}`, 1)
		at := strings.Index(body, `,"requests":[`) + len(`,"requests":[`)
		return []byte(body[:at] + strings.TrimSuffix(strings.Repeat(element+",", n), ",") + "]}")
	}
	if c, err := ParseCreate(build(MaxRequests)); err != nil || len(c.Requests) != MaxRequests {
		t.Fatalf("50,000 requests: %v", err)
	}
	if _, err := ParseCreate(build(MaxRequests + 1)); !errors.Is(err, ErrRequest) {
		t.Errorf("50,001 requests: %v", err)
	}
}

func TestHeaderIsBuiltOnlyForValuesOfItsForms(t *testing.T) {
	h, _, _ := testHeader(t, SuiteX25519, SuiteX25519, 2)
	header := must[[]byte](t)(h.Encode())
	if back := must[Header](t)(ParseHeader(header)); back.Model != h.Model || back.Count != h.Count {
		t.Fatalf("the header reads as %+v", back)
	}
	for name, change := range map[string]func(*Header){
		"a key id in upper case": func(h *Header) { h.KeyID = strings.ToUpper(h.KeyID) },
		"a count of 0":           func(h *Header) { h.Count = 0 },
		"a count of 50,001":      func(h *Header) { h.Count = MaxRequests + 1 },
		"an owner of 63 digits":  func(h *Header) { h.Owner = h.Owner[1:] },
		"an endpoint with a tab": func(h *Header) { h.Endpoint = "/v1/\tchat" },
		"a result key too short": func(h *Header) { h.ResultKey = h.ResultKey[1:] },
		"an unknown result suite": func(h *Header) {
			h.ResultSuite = "x448-hkdf-sha512-aes-256-gcm"
		},
		"an empty Pool term": func(h *Header) {
			h.Pool = &PoolTerms{MaxPrice: "1%", FinishWithin: "", OnDeadline: "spot", MinPrivacy: "open"}
		},
	} {
		changed := h
		change(&changed)
		if _, err := changed.Encode(); !errors.Is(err, ErrValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{
		"a byte after the header": append(bytes.Clone(header), 0),
		"another label":           append([]byte("trustedrouter-sealed-v1/batch-headex"), header[len(labelHeader):]...),
		"a header cut short":      header[:len(header)-1],
		"no pool block field":     header[:len(header)-4],
		"version 2": func() []byte {
			changed := bytes.Clone(header)
			changed[len(labelHeader)+1+4+7] = 2
			return changed
		}(),
		"over its limit": make([]byte, MaxHeaderBytes+1),
	} {
		if _, err := ParseHeader(raw); err == nil {
			t.Errorf("%s: the header reads", name)
		}
	}
	// A pool block of another label inside the header.
	pooled := h
	pooled.Pool = &PoolTerms{MaxPrice: "1%", FinishWithin: "1d", OnDeadline: "spot", MinPrivacy: "open"}
	raw := must[[]byte](t)(pooled.Encode())
	at := bytes.Index(raw, []byte(labelHeaderPool))
	raw[at+len(labelHeaderPool)-1] = 'X'
	if _, err := ParseHeader(raw); !errors.Is(err, ErrSpelling) {
		t.Errorf("a pool block of another label: %v", err)
	}
}

func TestBatchFromReadHeaders(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteXWing, SuiteXWing, 1)
	enc, _ := mustSealed(t)(SealCreate(h, sealingKey.PublicKey().Bytes(), [][]byte{[]byte("one request")}))
	b := must[Batch](t)(NewBatch(must[[]byte](t)(h.Encode()), enc))
	header, encText := b.ReadHeaders()
	if len(header)+len(encText) > MaxReadHeadersBytes {
		t.Fatalf("an X-Wing batch's two headers are %d bytes", len(header)+len(encText))
	}
	if again := must[Batch](t)(BatchFromReadHeaders(header, encText)); again.ID != b.ID {
		t.Errorf("the two headers give %s, want %s", again.ID, b.ID)
	}
	for name, c := range map[string][2]string{
		"base64 without its padding": {strings.TrimRight(header, "="), encText},
		"base64 with a line break":   {header[:4] + "\n" + header[4:], encText},
		"an enc of the other suite":  {header, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"over 8 KiB together":        {header, encText + strings.Repeat("A", MaxReadHeadersBytes)},
	} {
		if _, err := BatchFromReadHeaders(c[0], c[1]); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// Nothing of a create is in an error: every way a create is refused says
// a fixed text.
func TestNoErrorHoldsAnythingOfTheCreate(t *testing.T) {
	marker := "MARKER7f3a"
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	h.Model = marker
	body := string(sealedBody(t, h, sealingKey, nil, [][]byte{[]byte(marker + " request")}))
	for _, broken := range []string{
		strings.Replace(body, `"model":"`+marker, `"model":"`+marker+"\\"+`"`, 1),
		strings.Replace(body, `"endpoint":`, `"`+marker+`":`, 1),
		strings.Replace(body, `{"endpoint":`, `{"`+marker+`":1,"endpoint":`, 1),
		strings.Replace(body, `,"requests":["`, `,"requests":["`+marker, 1),
		body[:len(body)-2] + `,"` + marker + `"]}`,
	} {
		_, err := ParseCreate([]byte(broken))
		if err == nil {
			t.Fatal("a broken create was read")
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), hex.EncodeToString([]byte(marker))) {
			t.Errorf("the error %q holds the marker", err)
		}
	}
}

//go:build go1.26

package sealedfmt

import (
	"bytes"
	"errors"
	"testing"
)

// spelling.json: for each JSON object of Appendix C's table, its valid bytes
// and the variants a reader refuses. And the package's first rule as a
// property of each reader, as format3 states it for step 2's objects:
// whatever bytes a reader accepts are the bytes the writer writes for what it
// returned, so no object has two spellings that are both read.

type spellingFile struct {
	Set     string `json:"set"`
	About   string `json:"about"`
	Objects []struct {
		Object    string `json:"object"`
		Limit     int    `json:"limit"`
		ValidJSON string `json:"valid_json"`
		Invalid   []struct {
			Variant string `json:"variant"`
			JSONB64 string `json:"json_b64"`
			Expect  string `json:"expect"`
		} `json:"invalid"`
	} `json:"objects"`
}

// spelled is one object of the table: its limit, and its reader followed by
// its writer.
type spelled struct {
	limit int
	again func(raw []byte) ([]byte, error)
}

// storageOnlyObjects are the objects of spelling.json that only the gateway
// reads or writes, in its bucket: a client never parses one, so their
// variants are not run here.
var storageOnlyObjects = map[string]bool{
	"stored receipt":  true,
	"manifest, v 2":   true,
	"stored answer":   true,
	"deletion marker": true,
}

// spelledObjects maps the names spelling.json gives the objects a client
// reads to their readers and writers. A name neither here nor in
// storageOnlyObjects fails the test.
func spelledObjects() map[string]spelled {
	return map[string]spelled{
		"seal block of a create": {MaxSealBlockBytes, func(raw []byte) ([]byte, error) {
			v, err := ParseSealBlock(raw)
			if err != nil {
				return nil, err
			}
			return v.Encode()
		}},
		"seal object in the API's answers": {MaxSealObjectBytes, func(raw []byte) ([]byte, error) {
			v, err := ParseSealObject(raw)
			if err != nil {
				return nil, err
			}
			return v.Encode()
		}},
		"signed refusal": {MaxRefusalBytes, func(raw []byte) ([]byte, error) {
			v, err := ParseRefusal(raw)
			if err != nil {
				return nil, err
			}
			return v.Encode()
		}},
		"sealed detail of a validation error": {MaxDetailBytes, func(raw []byte) ([]byte, error) {
			v, err := ParseDetail(raw)
			if err != nil {
				return nil, err
			}
			return v.Encode()
		}},
		"answer as returned": {MaxReturnedAnswerBytes, func(raw []byte) ([]byte, error) {
			v, err := ParseReturnedAnswer(raw)
			if err != nil {
				return nil, err
			}
			return v.EncodeReturned()
		}},
		"final summary": {MaxSummaryBytes, func(raw []byte) ([]byte, error) {
			v, err := ParseSummary(raw)
			if err != nil {
				return nil, err
			}
			return v.Encode()
		}},
	}
}

func TestSpellingVectors(t *testing.T) {
	var file spellingFile
	loadVector(t, "spelling.json", &file)
	if file.Set != "spelling" {
		t.Fatalf("spelling.json is the set %q", file.Set)
	}
	objects := spelledObjects()
	seen := map[string]bool{}
	for _, o := range file.Objects {
		t.Run(o.Object, func(t *testing.T) {
			if storageOnlyObjects[o.Object] {
				seen[o.Object] = true
				return
			}
			s, ok := objects[o.Object]
			if !ok {
				t.Fatalf("an object the tests do not know")
			}
			seen[o.Object] = true
			if s.limit != o.Limit {
				t.Errorf("the limit is %d, the vector's %d", s.limit, o.Limit)
			}
			valid := []byte(o.ValidJSON)
			mustEqual(t, "the valid bytes read and written again", must[[]byte](t)(s.again(valid)), valid)
			if len(o.Invalid) == 0 {
				t.Fatal("no variant that is refused")
			}
			for _, v := range o.Invalid {
				if v.Expect != "refused" {
					t.Fatalf("%s: expect %q", v.Variant, v.Expect)
				}
				if out, err := s.again(unb64(t, v.JSONB64)); err == nil {
					t.Errorf("%s: read, and written again as %q", v.Variant, out)
				}
			}
			// Over the limit, refused before a byte is looked at.
			if _, err := s.again(make([]byte, o.Limit+1)); !errors.Is(err, ErrTooLarge) {
				t.Errorf("an object over its limit: %v", err)
			}
		})
	}
	if len(seen) != len(objects)+len(storageOnlyObjects) {
		t.Errorf("spelling.json covers %d of the %d objects", len(seen), len(objects)+len(storageOnlyObjects))
	}
}

// changes are the byte values put in at a position, or put in its place: the
// characters that make or break a spelling, the neighbours of the byte
// there, and a byte that is not ASCII.
func changes(at byte) []byte {
	return []byte{at - 1, at + 1, '"', '\\', ' ', '\n', ',', ':', '{', '}', '[', ']', '0', '1', '9', 'a', 'f', 'A', 'z', '=', '+', '/', '-', 0x80, 0xff}
}

func TestWhatAReaderAcceptsIsWhatTheWriterWrites(t *testing.T) {
	var file spellingFile
	loadVector(t, "spelling.json", &file)
	objects := spelledObjects()
	for _, o := range file.Objects {
		s, ok := objects[o.Object]
		if !ok {
			continue
		}
		valid := []byte(o.ValidJSON)
		accepted, tried := 0, 0
		check := func(changed []byte) {
			tried++
			out, err := s.again(changed)
			if err != nil {
				return
			}
			accepted++
			if !bytes.Equal(out, changed) {
				t.Errorf("%s: read %q, written again as %q", o.Object, changed, out)
			}
		}
		for i := range valid {
			for _, c := range changes(valid[i]) {
				changed := bytes.Clone(valid)
				changed[i] = c
				check(changed)
				inserted := append(append(append([]byte{}, valid[:i]...), c), valid[i:]...)
				check(inserted)
			}
			check(append(append([]byte{}, valid[:i]...), valid[i+1:]...))
		}
		if accepted == 0 || accepted == tried {
			t.Errorf("%s: %d of %d changes were read", o.Object, accepted, tried)
		}
	}
}

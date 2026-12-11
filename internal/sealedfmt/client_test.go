//go:build go1.26

package sealedfmt

import (
	"errors"
	"strings"
	"testing"
)

// The client's checks beyond the vectors: no set of answers, however it is
// made, indexes anything out of range or panics; the batch checked against is
// the client's own; and the answers a client reads say what they are before
// anything in them is checked.

// answersCaseNamed returns the case of answers.json of that name, with its
// batch, result key and the answers as returned.
func answersCaseNamed(t *testing.T, name string) (answersCase, Batch, testResultKey, [][]byte) {
	t.Helper()
	var file answersFile
	loadVector(t, "answers.json", &file)
	for _, c := range file.Cases {
		if c.Name != name {
			continue
		}
		batch := must[Batch](t)(NewBatch(unb64(t, c.HeaderB64), unb64(t, c.EncB64)))
		returned := make([][]byte, 0, len(c.Answers))
		for _, a := range c.Answers {
			returned = append(returned, []byte(a.ReturnedJSON))
		}
		return c, batch, resultKeyOf(t, c.ResultKey), returned
	}
	t.Fatalf("no case %q", name)
	return answersCase{}, Batch{}, testResultKey{}, nil
}

// withIndex returns a returned answer with its index changed; its signature
// no longer verifies, which check 2 comes before.
func withIndex(t *testing.T, returned []byte, index int64) []byte {
	t.Helper()
	a := must[Answer](t)(ParseReturnedAnswer(returned))
	a.Index = index
	return must[[]byte](t)(a.EncodeReturned())
}

func TestNoSetOfAnswersIndexesOutOfRange(t *testing.T) {
	epoch := loadEpochs(t)["epoch"]
	for _, name := range []string{"managed-x25519", "pool-x25519"} {
		c, batch, result, returned := answersCaseNamed(t, name)
		summary := []byte(c.Summary.JSON)
		count := batch.Header.Count
		for setName, indexes := range map[string][]int64{
			"one repeated in place of another": {0, 0, 2},
			"one at count":                     {0, 1, count},
			"one at 2^53":                      {0, 1, maxInteger},
			"all beyond count":                 {count, count + 1, count + 2},
			"all the same":                     {1, 1, 1},
		} {
			set := make([][]byte, 0, count)
			for i := int64(0); i < count; i++ {
				index := indexes[min(int(i), len(indexes)-1)]
				set = append(set, withIndex(t, returned[i], index))
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s, %s: the checks panicked: %v", name, setName, r)
					}
				}()
				_, err := CheckFinished(summary, set, batch, epoch.id, result.private, epoch.public)
				var checkErr *CheckError
				if !errors.As(err, &checkErr) || checkErr.Check != 2 || checkErr.Index != -1 || !errors.Is(err, ErrAnswerSet) {
					t.Errorf("%s, %s: %v, want check 2's refusal of the set", name, setName, err)
				}
			}()
		}
	}
}

func TestCheckFinishedChecksAgainstTheClientsOwnBatch(t *testing.T) {
	epoch := loadEpochs(t)["epoch"]
	c, batch, result, returned := answersCaseNamed(t, "managed-x25519")
	for name, change := range map[string]func(*Batch){
		"no batch":            func(b *Batch) { *b = Batch{} },
		"a count of 0":        func(b *Batch) { b.Header.Count = 0 },
		"a count of -1":       func(b *Batch) { b.Header.Count = -1 },
		"a count of 50,001":   func(b *Batch) { b.Header.Count = MaxRequests + 1 },
		"no result suite":     func(b *Batch) { b.Header.ResultSuite = "" },
		"a result key cut by": func(b *Batch) { b.Header.ResultKey = b.Header.ResultKey[1:] },
	} {
		changed := batch
		change(&changed)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: the checks panicked: %v", name, r)
				}
			}()
			if _, err := CheckFinished([]byte(c.Summary.JSON), returned, changed, epoch.id, result.private, epoch.public); !errors.Is(err, ErrValue) {
				t.Errorf("%s: %v, want ErrValue", name, err)
			}
		}()
	}
}

func TestAReadSaysWhatItIsBeforeItIsRead(t *testing.T) {
	c, _, _, _ := answersCaseNamed(t, "managed-x25519")
	read := c.ReadResponseJSON
	final := c.Summary.JSON
	results := read[strings.Index(read, `"results":`)+len(`"results":`) : len(read)-1]
	for name, body := range map[string]string{
		"final that is a list":       strings.Replace(read, `"final":`+final, `"final":[`+final+`]`, 1),
		"final that is a string":     strings.Replace(read, `"final":`+final, `"final":"x"`, 1),
		"final that is null":         strings.Replace(read, `"final":`+final, `"final":null`, 1),
		"no final":                   strings.Replace(read, `"final":`+final+`,`, ``, 1),
		"results that are an object": strings.Replace(read, `"results":`+results, `"results":{"a":`+results+`}`, 1),
		"results that are null":      strings.Replace(read, `"results":`+results, `"results":null`, 1),
		"no results":                 strings.Replace(read, `,"results":`+results, ``, 1),
		"a list":                     `[` + read + `]`,
	} {
		if body == read {
			t.Fatalf("%s: the read is unchanged", name)
		}
		if _, _, err := ReadResponseParts([]byte(body)); !errors.Is(err, ErrAnswer) {
			t.Errorf("%s: %v, want ErrAnswer", name, err)
		}
	}
	for name, body := range map[string]string{
		"sealed as a string": strings.Replace(read, `"sealed":true`, `"sealed":"true"`, 1),
		"sealed as 1":        strings.Replace(read, `"sealed":true`, `"sealed":1`, 1),
		"sealed false":       strings.Replace(read, `"sealed":true`, `"sealed":false`, 1),
	} {
		if _, _, err := ReadResponseParts([]byte(body)); !errors.Is(err, ErrNotSealed) {
			t.Errorf("%s: %v, want ErrNotSealed", name, err)
		}
	}
}

func TestAHandedOnReceiptNamesTheBatchAndSaysItIsSealed(t *testing.T) {
	var file receiptFile
	loadVector(t, "receipt-refusal-detail.json", &file)
	epoch := loadEpochs(t)["epoch"]
	c := file.Cases[0]
	this, another := batchOf(t, c.ThisBatch), batchOf(t, c.AnotherBatch)
	body := c.StoredReceipt.HandedOnJSON
	for name, check := range map[string]struct {
		body  string
		batch Batch
		want  error
	}{
		"another id, sealed false":  {strings.Replace(body, `"sealed":true`, `"sealed":false`, 1), another, ErrBatchID},
		"another id":                {body, another, ErrBatchID},
		"sealed as a string":        {strings.Replace(body, `"sealed":true`, `"sealed":"true"`, 1), this, ErrNotSealed},
		"sealed null":               {strings.Replace(body, `"sealed":true`, `"sealed":null`, 1), this, ErrNotSealed},
		"no seal object":            {body[:strings.Index(body, `,"seal":`)] + `}`, this, ErrValue},
		"a seal object of no shape": {body[:strings.Index(body, `,"seal":`)] + `,"seal":[1]}`, this, ErrValue},
	} {
		if _, err := CheckHandedOn([]byte(check.body), check.batch, epoch.public); !errors.Is(err, check.want) {
			t.Errorf("%s: %v, want %v", name, err, check.want)
		}
	}
}

// The duplicate check of a create walks only what the JSON decoder hands it,
// so bytes that are not JSON are refused and never index its stack.
func TestTheDuplicateCheckRefusesWhatIsNotJSON(t *testing.T) {
	for _, doc := range []string{"}", "]", "{]", "[}", `{"a":1}}`, `{"a":[1,2}`, `{"a"}`, `{"a":1,}`, ""} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q: panicked: %v", doc, r)
				}
			}()
			if err := checkNoDuplicates([]byte(doc)); err == nil && doc != "" {
				t.Errorf("%q: accepted", doc)
			}
		}()
	}
}

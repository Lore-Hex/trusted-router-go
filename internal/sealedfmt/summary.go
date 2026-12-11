//go:build go1.26

package sealedfmt

// The final summary, at final/<batch id>.json under ObjectRoot:
//
//	{"v":1,"batch_id":"..","header_hash":"<64 hex>","epoch":"<32 hex>",
//	 "status":"completed","count":<n>,"completed":<a>,"failed":<b>,
//	 "created_at":<unix>,"finalized_at":<unix>,"ended_at":<unix>,
//	 "usage":{"prompt_tokens":..,"completion_tokens":..,
//	          "cost_microdollars":..,"is_byok":false},
//	 "kept":[{"run":"..","items":"0-41,43"}],
//	 "sig":"<base64 of 64 bytes>"}
//
// kept is present exactly for a Pool job. The epoch signs the summary's
// bytes without the sig field. The summary is not encrypted: it holds what
// the job record shows in the clear, and nothing of a request or an answer.
const (
	summaryOpen        = `{"v":1,"batch_id":"`
	summaryHash        = `","header_hash":"`
	summaryEpoch       = `","epoch":"`
	summaryStatus      = `","status":"`
	summaryCount       = `","count":`
	summaryCompleted   = `,"completed":`
	summaryFailed      = `,"failed":`
	summaryCreated     = `,"created_at":`
	summaryFinalized   = `,"finalized_at":`
	summaryEnded       = `,"ended_at":`
	summaryPrompt      = `,"usage":{"prompt_tokens":`
	summaryCompletion  = `,"completion_tokens":`
	summaryCost        = `,"cost_microdollars":`
	summaryBYOK        = `,"is_byok":`
	summaryUsageClose  = `}`
	summaryKept        = `,"kept":[`
	summaryKeptRun     = `{"run":"`
	summaryKeptItems   = `","items":"`
	summaryKeptClose   = `"}`
	summaryKeptNext    = `,`
	summaryKeptEnd     = `]`
	summarySig         = `,"sig":"`
	summaryClose       = `"}`
	maxStatusTextBytes = len("completed")
)

// The statuses a summary can say.
const (
	StatusCompleted = "completed"
	StatusExpired   = "expired"
	StatusCancelled = "cancelled"
	StatusFailed    = "failed"
)

func validStatus(status string) bool {
	switch status {
	case StatusCompleted, StatusExpired, StatusCancelled, StatusFailed:
		return true
	default:
		return false
	}
}

// Usage is what a summary says the job used.
type Usage struct {
	PromptTokens     int64
	CompletionTokens int64
	CostMicrodollars int64
	IsBYOK           bool
}

// Kept names, for a Pool job, the items whose answer of one run counts:
// Items is a comma-separated list of a or a-b, ascending, neither
// overlapping nor adjacent.
type Kept struct {
	Run   string
	Items string
}

// Summary is a final summary.
type Summary struct {
	BatchID     string
	HeaderHash  [HashSize]byte
	Epoch       EpochID
	Status      string
	Count       int64
	Completed   int64
	Failed      int64
	CreatedAt   int64
	FinalizedAt int64
	// EndedAt is the time the job counts as ended, which the 7 days run
	// from: FinalizedAt, or the job's hard end if that is earlier.
	EndedAt int64
	Usage   Usage
	// Kept is present exactly for a Pool job, in the record's order: by the
	// first index each entry names, each run named once.
	Kept []Kept
	Sig  [SignatureSize]byte
}

// validForm reports whether every value has its form.
func (s Summary) validForm() bool {
	if !validBatchID(s.BatchID) || !validStatus(s.Status) {
		return false
	}
	for _, v := range []int64{
		s.Count, s.Completed, s.Failed, s.CreatedAt, s.FinalizedAt, s.EndedAt,
		s.Usage.PromptTokens, s.Usage.CompletionTokens, s.Usage.CostMicrodollars,
	} {
		if !validInteger(v) {
			return false
		}
	}
	if s.Kept != nil && len(s.Kept) == 0 {
		return false
	}
	for _, kept := range s.Kept {
		if !ValidRun(kept.Run) {
			return false
		}
		if _, err := ParseKeptItems(kept.Items); err != nil {
			return false
		}
	}
	return true
}

// validRelations reports whether the values agree with each other as a
// reader requires: ended_at not later than finalized_at; kept present
// exactly for a Pool job; and kept's entries in the order of the first index
// each names, each run named once. No other relation between the numbers is
// a reader's rule.
func (s Summary) validRelations() bool {
	if s.EndedAt > s.FinalizedAt || IsPoolBatch(s.BatchID) != (s.Kept != nil) {
		return false
	}
	runs := make(map[string]bool, len(s.Kept))
	previous := int64(-1)
	for _, kept := range s.Kept {
		if runs[kept.Run] {
			return false
		}
		runs[kept.Run] = true
		ranges, err := ParseKeptItems(kept.Items)
		if err != nil || ranges[0].First <= previous {
			return false
		}
		previous = ranges[0].First
	}
	return true
}

// Encode returns the summary in its one spelling, with Sig as its sig.
func (s Summary) Encode() ([]byte, error) {
	if !s.validForm() || !s.validRelations() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 640+64*len(s.Kept))
	out = append(out, summaryOpen...)
	out = append(out, s.BatchID...)
	out = append(out, summaryHash...)
	out = appendHex(out, s.HeaderHash[:])
	out = append(out, summaryEpoch...)
	out = appendHex(out, s.Epoch[:])
	out = append(out, summaryStatus...)
	out = append(out, s.Status...)
	out = append(out, summaryCount...)
	out = appendInteger(out, s.Count)
	out = append(out, summaryCompleted...)
	out = appendInteger(out, s.Completed)
	out = append(out, summaryFailed...)
	out = appendInteger(out, s.Failed)
	out = append(out, summaryCreated...)
	out = appendInteger(out, s.CreatedAt)
	out = append(out, summaryFinalized...)
	out = appendInteger(out, s.FinalizedAt)
	out = append(out, summaryEnded...)
	out = appendInteger(out, s.EndedAt)
	out = append(out, summaryPrompt...)
	out = appendInteger(out, s.Usage.PromptTokens)
	out = append(out, summaryCompletion...)
	out = appendInteger(out, s.Usage.CompletionTokens)
	out = append(out, summaryCost...)
	out = appendInteger(out, s.Usage.CostMicrodollars)
	out = append(out, summaryBYOK...)
	out = appendBoolean(out, s.Usage.IsBYOK)
	out = append(out, summaryUsageClose...)
	if s.Kept != nil {
		out = append(out, summaryKept...)
		for i, kept := range s.Kept {
			if i > 0 {
				out = append(out, summaryKeptNext...)
			}
			out = append(out, summaryKeptRun...)
			out = append(out, kept.Run...)
			out = append(out, summaryKeptItems...)
			out = append(out, kept.Items...)
			out = append(out, summaryKeptClose...)
		}
		out = append(out, summaryKeptEnd...)
	}
	out = append(out, summarySig...)
	out = appendBase64(out, s.Sig[:])
	out = append(out, summaryClose...)
	if len(out) > MaxSummaryBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// parseSummaryForm reads a summary's one spelling and the forms of its
// values, and nothing of what they say of each other.
func parseSummaryForm(stored []byte) (Summary, error) {
	if len(stored) > MaxSummaryBytes {
		return Summary{}, ErrTooLarge
	}
	var s Summary
	r := newReader(stored)
	r.literal(summaryOpen)
	s.BatchID = r.text(maxBatchIDBytes)
	r.literal(summaryHash)
	r.hex(s.HeaderHash[:])
	r.literal(summaryEpoch)
	r.hex(s.Epoch[:])
	r.literal(summaryStatus)
	s.Status = r.text(maxStatusTextBytes)
	r.literal(summaryCount)
	s.Count = r.integer()
	r.literal(summaryCompleted)
	s.Completed = r.integer()
	r.literal(summaryFailed)
	s.Failed = r.integer()
	r.literal(summaryCreated)
	s.CreatedAt = r.integer()
	r.literal(summaryFinalized)
	s.FinalizedAt = r.integer()
	r.literal(summaryEnded)
	s.EndedAt = r.integer()
	r.literal(summaryPrompt)
	s.Usage.PromptTokens = r.integer()
	r.literal(summaryCompletion)
	s.Usage.CompletionTokens = r.integer()
	r.literal(summaryCost)
	s.Usage.CostMicrodollars = r.integer()
	r.literal(summaryBYOK)
	s.Usage.IsBYOK = r.boolean()
	r.literal(summaryUsageClose)
	if r.next(summaryKept) {
		s.Kept = []Kept{}
		for {
			var kept Kept
			r.literal(summaryKeptRun)
			kept.Run = r.text(maxRunBytes)
			r.literal(summaryKeptItems)
			kept.Items = r.text(MaxSummaryBytes)
			r.literal(summaryKeptClose)
			if r.bad {
				break
			}
			s.Kept = append(s.Kept, kept)
			if !r.next(summaryKeptNext) {
				break
			}
		}
		r.literal(summaryKeptEnd)
	}
	r.literal(summarySig)
	r.fixedBase64(s.Sig[:])
	r.literal(summaryClose)
	if !r.end() {
		return Summary{}, ErrSpelling
	}
	if !s.validForm() {
		return Summary{}, ErrValue
	}
	return s, nil
}

// ParseSummary reads a final summary. It accepts the bytes Encode writes and
// nothing else: bytes in another spelling are refused with ErrSpelling, and
// a summary whose values break a rule with ErrValue. It checks no signature.
func ParseSummary(stored []byte) (Summary, error) {
	s, err := parseSummaryForm(stored)
	if err != nil {
		return Summary{}, err
	}
	if !s.validRelations() {
		return Summary{}, ErrValue
	}
	return s, nil
}

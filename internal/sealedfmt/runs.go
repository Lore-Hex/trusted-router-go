//go:build go1.26

package sealedfmt

import (
	"strconv"
	"strings"
)

// Runs and kept (Appendix C, "Runs and kept").
//
// A Pool run's name is <generation>-<n>: each part a decimal integer within
// int64's range, since the gateway writes both as int64, in digits only with
// no sign and no leading zero, and n at least 1. That is stricter than
// today's check of a run's name, which lets a leading zero through; the
// readers of this package take no other.

// maxRunPartDigits is the number of digits of the largest int64.
const maxRunPartDigits = 19

// ValidRun reports whether run is a Pool run's name.
func ValidRun(run string) bool {
	generation, n, ok := strings.Cut(run, "-")
	return ok && validRunPart(generation, true) && validRunPart(n, false)
}

// validRunPart reports whether part is a decimal integer from 0 (or, without
// zero, from 1) to the largest int64, in digits only and with no leading
// zero.
func validRunPart(part string, zero bool) bool {
	if part == "" || len(part) > maxRunPartDigits {
		return false
	}
	for i := 0; i < len(part); i++ {
		if part[i] < '0' || part[i] > '9' {
			return false
		}
	}
	if part[0] == '0' {
		return zero && part == "0"
	}
	_, err := strconv.ParseInt(part, 10, 64)
	return err == nil
}

// KeptRange is one part of a kept entry's items: the indexes First to Last,
// both included.
type KeptRange struct {
	First int64
	Last  int64
}

// maxItemDigits bounds an index of a kept entry while it is read, as an
// integer of an object is bounded.
const maxItemDigits = maxIntegerDigits

// ParseKeptItems reads a kept entry's items: a comma-separated list of a or
// a-b (a less than b), in decimal without leading zeros, ascending, neither
// overlapping nor adjacent (0-1,3, not 0,1,3).
func ParseKeptItems(items string) ([]KeptRange, error) {
	if items == "" {
		return nil, ErrValue
	}
	var ranges []KeptRange
	previous := int64(-2)
	for part := range strings.SplitSeq(items, ",") {
		first, last, isRange := strings.Cut(part, "-")
		a, ok := keptIndex(first)
		if !ok {
			return nil, ErrValue
		}
		b := a
		if isRange {
			if b, ok = keptIndex(last); !ok || a >= b {
				return nil, ErrValue
			}
		}
		if a <= previous+1 {
			return nil, ErrValue
		}
		ranges = append(ranges, KeptRange{First: a, Last: b})
		previous = b
	}
	return ranges, nil
}

// keptIndex reads one index of a kept entry: digits only, no leading zero.
func keptIndex(text string) (int64, bool) {
	if text == "" || len(text) > maxItemDigits || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseInt(text, 10, 64)
	return value, err == nil
}

// KeptRuns returns, for each index from 0 to count minus 1, the run whose
// answer counts by kept. It refuses, with ErrKept, a kept that names an
// index beyond count, names one twice, or leaves one out: a client requires
// kept to name every index exactly once.
func KeptRuns(kept []Kept, count int64) ([]string, error) {
	if count < 1 || count > MaxRequests {
		return nil, ErrKept
	}
	runs := make([]string, count)
	for _, entry := range kept {
		if !ValidRun(entry.Run) {
			return nil, ErrKept
		}
		ranges, err := ParseKeptItems(entry.Items)
		if err != nil {
			return nil, ErrKept
		}
		for _, r := range ranges {
			if r.Last >= count {
				return nil, ErrKept
			}
			for index := r.First; index <= r.Last; index++ {
				if runs[index] != "" {
					return nil, ErrKept
				}
				runs[index] = entry.Run
			}
		}
	}
	for _, run := range runs {
		if run == "" {
			return nil, ErrKept
		}
	}
	return runs, nil
}

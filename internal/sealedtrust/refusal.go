//go:build go1.26

package sealedtrust

import (
	"context"
	"errors"
	"strconv"
)

// A Refusal says which check did not pass or could not be made. Nothing may
// be sealed after one.
type Refusal struct {
	// Step is the number of the check, 1 to 6.
	Step int
	// Reason is the rule, in the stable spelling that the Python client
	// shares.
	Reason string
	// Message says the same for a person. It holds nothing of an answer, a
	// token, a list or a library's error.
	Message string
	// Err is the context's error where the caller ended the check, and nil
	// for every other refusal.
	Err error
}

func (r *Refusal) Error() string {
	return "sealing key check " + strconv.Itoa(r.Step) + " refused (" + r.Reason + "): " + r.Message
}

func (r *Refusal) Unwrap() error { return r.Err }

func refuse(step int, reason, message string) error {
	return &Refusal{Step: step, Reason: reason, Message: message}
}

// stopped is the refusal of a check that its caller ended: ctx is done.
func stopped(ctx context.Context, step int) error {
	reason := "canceled"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		reason = "timeout"
	}
	return &Refusal{Step: step, Reason: reason, Message: "the check was stopped before it was complete", Err: ctx.Err()}
}

// asRefusal returns the refusal that err is. Every error of the checks is
// one.
func asRefusal(err error) (*Refusal, bool) {
	var refusal *Refusal
	ok := errors.As(err, &refusal)
	return refusal, ok
}

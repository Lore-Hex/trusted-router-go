package sigstorelink

import (
	"context"
	"testing"
)

type source struct{ name string }

func (source) Packaged() (Root, error)                      { return nil, nil }
func (source) Refresh(context.Context, Fetch) (Root, error) { return nil, nil }

func panics(call func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	call()
	return false
}

func TestOneVerifierIsRegistered(t *testing.T) {
	if Registered() != nil {
		t.Fatal("a verifier is registered before any registered itself")
	}
	if !panics(func() { Register(nil) }) || Registered() != nil {
		t.Error("nothing was registered as a verifier")
	}
	first := &source{"first"}
	Register(first)
	if !panics(func() { Register(&source{"second"}) }) || Registered() != Source(first) {
		t.Error("a second verifier took the place of the first")
	}
}

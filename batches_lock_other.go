//go:build go1.26 && !(darwin || linux || freebsd || openbsd || netbsd || dragonfly)

package trustedrouter

import (
	"errors"
	"sync"
)

// On platforms without directory locking, serialize local updates.
// Callers must arrange one process per job directory.
var batchUpdates sync.Mutex

func lockJobDirectory(_ string) (func(), error) {
	if !batchUpdates.TryLock() {
		return nil, errors.New("another job update is in progress")
	}
	return batchUpdates.Unlock, nil
}

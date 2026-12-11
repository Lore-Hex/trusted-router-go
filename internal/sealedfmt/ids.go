//go:build go1.26

package sealedfmt

import "encoding/hex"

// The ids of step 2 that the formats of step 3 name: an epoch's id, a batch
// id of either kind and an owner's key hash (Appendix B of sealed-batches.md),
// as the gateway's format3 package holds them.

// EpochID names a custody epoch: 16 bytes, written as 32 lowercase hex
// digits.
type EpochID [EpochIDSize]byte

// String returns the id as lowercase hex.
func (id EpochID) String() string { return hex.EncodeToString(id[:]) }

// ParseEpochID reads an epoch id from exactly 32 lowercase hex digits.
func ParseEpochID(text string) (EpochID, bool) {
	var id EpochID
	if !parseHex(id[:], []byte(text)) {
		return EpochID{}, false
	}
	return id, true
}

// The two kinds of job.
const (
	KindManaged = "managed"
	KindPool    = "pool"
)

const (
	managedIDPrefix = "batch_"
	poolIDPrefix    = "batch_pool_"
	batchIDHexSize  = 32
	ownerHexSize    = 2 * HashSize
)

// ValidBatchID reports whether id is a batch id of the given kind: the kind's
// prefix and 32 lowercase hex digits. No id is of both kinds.
func ValidBatchID(kind, id string) bool {
	switch kind {
	case KindManaged:
		return validPrefixedHex(id, managedIDPrefix)
	case KindPool:
		return validPrefixedHex(id, poolIDPrefix)
	default:
		return false
	}
}

// KindOfBatchID returns the kind whose form the batch id has.
func KindOfBatchID(id string) (string, bool) {
	for _, kind := range []string{KindManaged, KindPool} {
		if ValidBatchID(kind, id) {
			return kind, true
		}
	}
	return "", false
}

// ValidOwner reports whether hash has the form of an owner's key hash: 64
// lowercase hex digits.
func ValidOwner(hash string) bool {
	return len(hash) == ownerHexSize && lowerHex([]byte(hash))
}

func validPrefixedHex(id, prefix string) bool {
	if len(id) != len(prefix)+batchIDHexSize || id[:len(prefix)] != prefix {
		return false
	}
	return lowerHex([]byte(id[len(prefix):]))
}

package sealed

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const (
	// rootTarget is the trusted root in Sigstore's update repository.
	rootTarget = "trusted_root.json"

	// maxTargetBytes bounds one file of the repository, below what its own
	// metadata allows.
	maxTargetBytes = 8 << 20

	// noDirectory is a name that no file system has. The updater looks for
	// local metadata even where its cache is turned off, and neither the
	// working directory nor a cache of another program has any to give.
	noDirectory = "\x00"
)

// errOlder refuses metadata older than this process has seen.
var errOlder = errors.New("the update repository went back to older metadata")

// source is this process's sigstorelink.Source.
type source struct {
	mu   sync.Mutex
	seen seen
}

// Packaged implements sigstorelink.Source.
func (*source) Packaged() (sigstorelink.Root, error) {
	packaged, err := newTrustedRoot(packagedRoot)
	if err != nil {
		return nil, err
	}
	return packaged, nil
}

// Refresh implements sigstorelink.Source: Sigstore's production root, by the
// rules of The Update Framework, from the framework's root that sigstore-go
// ships. Every file is fetched anew and checked. Nothing is read from this
// machine or written to it.
func (s *source) Refresh(ctx context.Context, fetch sigstorelink.Fetch) (next sigstorelink.Root, err error) {
	defer func() {
		if recover() != nil {
			next, err = nil, errGaveUp
		}
	}()
	return s.refreshFrom(ctx, fetch, tuf.DefaultMirror, tuf.DefaultRoot())
}

func (s *source) refreshFrom(ctx context.Context, fetch sigstorelink.Fetch, repository string, start []byte) (next sigstorelink.Root, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// What comes of a refresh once ctx has ended comes too late to be used. The
	// error is then ctx's own, and not what the updater made of it.
	defer func() {
		if ended := ctx.Err(); ended != nil {
			next, err = nil, ended
		}
	}()
	settings, err := config.New(repository, start)
	if err != nil {
		return nil, err
	}
	settings.Fetcher = repositoryFetcher{ctx: ctx, fetch: fetch}
	settings.DisableLocalCache = true
	settings.LocalMetadataDir = noDirectory
	update, err := updater.New(settings)
	if err != nil {
		return nil, err
	}
	refreshErr := refreshMetadata(update)
	// What verified is the least from now on, however the refresh ended: also
	// where a file could not be had, the refresh took too long or its caller
	// left.
	if err := s.seen.keep(update.GetTrustedMetadataSet()); err != nil {
		return nil, err
	}
	if refreshErr != nil {
		return nil, refreshErr
	}
	target, err := update.GetTargetInfo(rootTarget)
	if err != nil {
		return nil, err
	}
	_, rootJSON, err := update.DownloadTarget(target, "", "")
	if err != nil {
		return nil, err
	}
	refreshed, err := newTrustedRoot(rootJSON)
	if err != nil {
		return nil, err
	}
	return refreshed, nil
}

// refreshMetadata runs the updater. Signed metadata without a member that it
// counts on can make it panic. That is an error here already, so that what was
// verified until then is kept.
func refreshMetadata(update *updater.Updater) (err error) {
	defer func() {
		if recover() != nil {
			err = errGaveUp
		}
	}()
	return update.Refresh()
}

// repositoryFetcher fetches the repository's files for the updater, through
// the SDK's own transport.
type repositoryFetcher struct {
	ctx   context.Context
	fetch sigstorelink.Fetch
}

// DownloadFile implements the updater's fetcher.Fetcher.
func (f repositoryFetcher) DownloadFile(url string, limit int64, _ time.Duration) ([]byte, error) {
	status, body, err := f.fetch(f.ctx, url, min(limit, maxTargetBytes))
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		// The updater reads a 404 as the end of the chain of roots.
		return nil, &metadata.ErrDownloadHTTP{StatusCode: status, URL: url}
	}
	return body, nil
}

// seen is what this process verified of the repository's metadata: the newest
// root, and the least version that each other top-level role may have now. The
// framework has a client keep them from one update to the next. The updater
// does it with files in a cache, which this package does not have. The versions
// of delegated roles are not kept.
//
// The targets have two of them. named is the version of targets.json that a
// verified snapshot named: it is part of what is remembered of the snapshot,
// and there also where targets.json could not be had. targets is the version of
// targets.json itself, once it was fetched and verified.
type seen struct {
	root                                metadata.RootType
	timestamp, snapshot, named, targets int64
}

// keep holds what an update verified, as far as it came, against what was
// seen before, and remembers it up to the first that is older. It remembers
// nothing of a timestamp or a snapshot that had already expired, by the time
// that the updater goes by: the updater holds that file, but refuses it and
// does not store it either.
//
// Under a new version of the root a role with the same keys and threshold keeps
// its least version, and one whose keys changed starts anew (with the
// timestamp's keys the snapshot too): that is how the framework recovers from a
// lost key, which may have signed far too high a version, of its own role or of
// one it names.
func (s *seen) keep(verified trustedmetadata.TrustedMetadata) error {
	root := verified.Root.Signed
	if root.Version < s.root.Version {
		return errOlder
	}
	if root.Version > s.root.Version {
		if !sameKeys(s.root, root, metadata.TIMESTAMP) {
			s.timestamp, s.snapshot, s.named = 0, 0, 0
		}
		if !sameKeys(s.root, root, metadata.SNAPSHOT) {
			s.snapshot, s.named = 0, 0
		}
		if !sameKeys(s.root, root, metadata.TARGETS) {
			s.named, s.targets = 0, 0
		}
		s.root = root
	}
	if timestamp := verified.Timestamp; timestamp != nil && !timestamp.Signed.IsExpired(verified.RefTime) {
		// The timestamp names the current snapshot. The updater takes no
		// other, but may not have come as far as to fetch it.
		snapshot := timestamp.Signed.Meta[metadata.SNAPSHOT+".json"]
		if snapshot == nil || timestamp.Signed.Version < s.timestamp || snapshot.Version < s.snapshot {
			return errOlder
		}
		s.timestamp, s.snapshot = timestamp.Signed.Version, snapshot.Version
	}
	// The updater also holds a snapshot that it refused: one that the timestamp
	// does not name, or that had expired. Nothing is learned from that.
	if snapshot := verified.Snapshot; snapshot != nil && snapshot.Signed.Version == s.snapshot && !snapshot.Signed.IsExpired(verified.RefTime) {
		targets := snapshot.Signed.Meta[metadata.TARGETS+".json"]
		if targets == nil || targets.Version < s.named {
			return errOlder
		}
		s.named = targets.Version
	}
	if targets := verified.Targets[metadata.TARGETS]; targets != nil {
		if targets.Signed.Version < s.targets {
			return errOlder
		}
		s.targets = targets.Signed.Version
	}
	return nil
}

// sameKeys reports whether role has the same keys and threshold in two roots.
func sameKeys(a, b metadata.RootType, role string) bool {
	one, other := a.Roles[role], b.Roles[role]
	ids := func(r *metadata.Role) []string { return slices.Compact(slices.Sorted(slices.Values(r.KeyIDs))) }
	return one != nil && other != nil && one.Threshold == other.Threshold && slices.Equal(ids(one), ids(other))
}

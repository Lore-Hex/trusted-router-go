package sealed

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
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

// source is this process's sigstorelink.Source.
type source struct {
	mu sync.Mutex
	// seen are the versions that the last successful refresh ended with.
	seen versions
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

func (s *source) refreshFrom(ctx context.Context, fetch sigstorelink.Fetch, repository string, start []byte) (sigstorelink.Root, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if err := update.Refresh(); err != nil {
		return nil, err
	}
	target, err := update.GetTargetInfo(rootTarget)
	if err != nil {
		return nil, err
	}
	_, rootJSON, err := update.DownloadTarget(target, "", "")
	if err != nil {
		return nil, err
	}
	found := versionsOf(update)
	if found.before(s.seen) {
		return nil, errors.New("the update repository went back to older metadata")
	}
	refreshed, err := newTrustedRoot(rootJSON)
	if err != nil {
		return nil, err
	}
	s.seen = found
	return refreshed, nil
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

// versions are the versions of the repository's metadata. The framework has a
// client keep them from one update to the next and refuse older ones. The
// updater does it with files in a cache, which this package does not have.
type versions struct {
	root, timestamp, snapshot, targets int64
}

func versionsOf(update *updater.Updater) versions {
	trusted := update.GetTrustedMetadataSet()
	return versions{
		root:      trusted.Root.Signed.Version,
		timestamp: trusted.Timestamp.Signed.Version,
		snapshot:  trusted.Snapshot.Signed.Version,
		targets:   trusted.Targets[metadata.TARGETS].Signed.Version,
	}
}

// before reports whether v is older than seen. A newer root may start the
// other versions again: that is how the repository recovers from a lost key.
func (v versions) before(seen versions) bool {
	if v.root != seen.root {
		return v.root < seen.root
	}
	return v.timestamp < seen.timestamp || v.snapshot < seen.snapshot || v.targets < seen.targets
}

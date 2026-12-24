package sealed

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
	"github.com/Lore-Hex/trusted-router-go/internal/sealedtrust"
	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// The tests of the refresh, with an update repository of the test's own in
// place of Sigstore's.

const repositoryURL = "https://updates.example.invalid"

type signer struct {
	signature.Signer
	key *metadata.Key
}

func newSigner(t *testing.T) signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := signature.LoadED25519Signer(private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := metadata.KeyFromPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return signer{loaded, key}
}

// repository is an update repository: what publish made of its fields.
type repository struct {
	t       *testing.T
	signer  signer
	own     map[string]signer // Of the roles that do not have the signer's key.
	roots   [][]byte
	expires time.Time

	timestamp, snapshot, targets int64
	target                       []byte

	files map[string][]byte
	seen  []string
}

func newRepository(t *testing.T, target string) *repository {
	t.Helper()
	r := &repository{t: t, signer: newSigner(t), expires: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		timestamp: 1, snapshot: 1, targets: 1, target: []byte(target)}
	r.addRoot(r.signer, r.signer)
	r.publish()
	return r
}

func signed[T metadata.Roles](t *testing.T, value *metadata.Metadata[T], by ...signer) []byte {
	t.Helper()
	for _, s := range by {
		if _, err := value.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := value.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// addRoot adds the next root of the repository, which names next for every
// role without a key of its own and is signed by both.
func (r *repository) addRoot(previous, next signer) {
	r.t.Helper()
	root := metadata.Root(r.expires)
	root.Signed.Version = int64(len(r.roots) + 1)
	for _, role := range []string{metadata.ROOT, metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
		if err := root.Signed.AddKey(cmp.Or(r.own[role], next).key, role); err != nil {
			r.t.Fatal(err)
		}
	}
	by := []signer{previous}
	if previous != next {
		by = append(by, next)
	}
	r.roots = append(r.roots, signed(r.t, root, by...))
	r.signer = next
}

func (r *repository) publish() {
	r.t.Helper()
	r.files = map[string][]byte{}
	for i, root := range r.roots {
		r.files[fmt.Sprintf("/%d.root.json", i+1)] = root
	}
	target, err := metadata.TargetFile().FromBytes(rootTarget, r.target, "sha256")
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[fmt.Sprintf("/targets/%x.%s", []byte(target.Hashes["sha256"]), rootTarget)] = r.target
	targets := metadata.Targets(r.expires)
	targets.Signed.Version = r.targets
	targets.Signed.Targets[rootTarget] = target
	r.files[fmt.Sprintf("/%d.targets.json", r.targets)] = signed(r.t, targets, cmp.Or(r.own[metadata.TARGETS], r.signer))
	snapshot := metadata.Snapshot(r.expires)
	snapshot.Signed.Version = r.snapshot
	snapshot.Signed.Meta["targets.json"] = metadata.MetaFile(r.targets)
	r.files[fmt.Sprintf("/%d.snapshot.json", r.snapshot)] = signed(r.t, snapshot, cmp.Or(r.own[metadata.SNAPSHOT], r.signer))
	timestamp := metadata.Timestamp(r.expires)
	timestamp.Signed.Version = r.timestamp
	timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(r.snapshot)
	r.files["/timestamp.json"] = signed(r.t, timestamp, cmp.Or(r.own[metadata.TIMESTAMP], r.signer))
}

// expire publishes the same versions again, with one file that has already
// expired.
func (r *repository) expire(file string) {
	r.t.Helper()
	current := r.expires
	r.expires = time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	r.publish()
	expired := r.files[file]
	r.expires = current
	r.publish()
	r.files[file] = expired
}

func (r *repository) fetch(ctx context.Context, url string, limit int64) (int, []byte, error) {
	path, ok := strings.CutPrefix(url, repositoryURL)
	if !ok {
		r.t.Errorf("the refresh asked for %s", url)
	}
	r.seen = append(r.seen, path)
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	if limit <= 0 || limit > maxTargetBytes {
		r.t.Errorf("%s was asked for with the limit %d", path, limit)
	}
	body, ok := r.files[path]
	switch {
	case !ok:
		return http.StatusNotFound, nil, nil
	case int64(len(body)) > limit:
		return 0, nil, errors.New("too long")
	}
	return http.StatusOK, body, nil
}

// refresh runs s's refresh against the repository, from its first root.
func (r *repository) refresh(s *source) (*trustedRoot, error) {
	r.seen = nil
	root, err := s.refreshFrom(context.Background(), r.fetch, repositoryURL, r.roots[0])
	if err != nil {
		if root != nil {
			r.t.Error("a refresh that failed returned a root")
		}
		return nil, err
	}
	return root.(*trustedRoot), nil
}

// verifies reports whether the vectors' list verifies under root.
func verifies(root *trustedRoot, valid sealingEvidence) bool {
	_, err := root.Verify([]byte(valid.CustodyListJSON), []byte(valid.CustodyBundleJSON), custodySigner, issuer)
	return err == nil
}

func TestARefreshFollowsTheUpdateFramework(t *testing.T) {
	vectors := readSealingVectors(t)
	// Nothing is read from this machine's directories or written to them.
	directory := t.TempDir()
	t.Chdir(directory)
	for _, name := range []string{"HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "TUF_ROOT", "SIGSTORE_ROOT_FILE", "TMPDIR"} {
		t.Setenv(name, directory)
	}
	r, s := newRepository(t, vectors.TrustedRootJSON), new(source)
	// Not even the repository's own metadata, which holds, in the files that
	// the library looks for in the working directory.
	here := map[string][]byte{"timestamp.json": r.files["/timestamp.json"], "snapshot.json": r.files["/1.snapshot.json"], "targets.json": r.files["/1.targets.json"]}
	for name, data := range here {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := r.refresh(s)
	if err != nil || !verifies(root, vectors.Valid) {
		t.Fatalf("the refreshed root does not verify what it should: %v", err)
	}
	sum := fmt.Sprintf("/targets/%x.trusted_root.json", sha256.Sum256([]byte(vectors.TrustedRootJSON)))
	if want := []string{"/2.root.json", "/timestamp.json", "/1.snapshot.json", "/1.targets.json", sum}; !slices.Equal(r.seen, want) {
		t.Errorf("the refresh fetched %v, want %v", r.seen, want)
	}
	// The next one starts anew, and follows a change of the keys.
	r.addRoot(r.signer, newSigner(t))
	r.addRoot(r.signer, newSigner(t))
	r.publish()
	if root, err = r.refresh(s); err != nil || !verifies(root, vectors.Valid) {
		t.Fatalf("the refreshed root does not verify what it should: %v", err)
	}
	if want := []string{"/2.root.json", "/3.root.json", "/4.root.json", "/timestamp.json", "/1.snapshot.json", "/1.targets.json", sum}; !slices.Equal(r.seen, want) {
		t.Errorf("the refresh fetched %v, want %v", r.seen, want)
	}
	// Another root of Sigstore, once the repository has one, is the one used.
	r.target, r.targets, r.snapshot, r.timestamp = packagedRoot, 2, 2, 2
	r.publish()
	if root, err = r.refresh(s); err != nil || verifies(root, vectors.Valid) {
		t.Fatalf("the refreshed root is still the one before: %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(here) {
		t.Errorf("the refresh left %v behind, %v", entries, err)
	}
	for name, data := range here {
		if after, err := os.ReadFile(name); err != nil || !bytes.Equal(after, data) {
			t.Errorf("the refresh changed %s: %v", name, err)
		}
	}
}

// The framework's root that the library ships may have ended long ago. It is
// only where the chain starts: the last root of the chain has to hold.
func TestARefreshStartsFromARootThatHasEnded(t *testing.T) {
	vectors := readSealingVectors(t)
	r, s := newRepository(t, vectors.TrustedRootJSON), new(source)
	current := r.expires
	r.roots, r.expires = nil, current.Add(-2*time.Hour)
	r.addRoot(r.signer, r.signer)
	r.expires = current
	r.publish()
	if _, err := r.refresh(s); err == nil {
		t.Error("a chain that ends with a root that has ended was followed")
	}
	r.addRoot(r.signer, newSigner(t))
	r.publish()
	if root, err := r.refresh(s); err != nil || !verifies(root, vectors.Valid) {
		t.Errorf("the refresh did not go on to the next root: %v", err)
	}
}

func TestARefreshThatDoesNotHoldFails(t *testing.T) {
	vectors := readSealingVectors(t)
	only := func(name string) func(*repository) {
		return func(r *repository) { delete(r.files, name) }
	}
	republished := func(change func(*repository)) func(*repository) {
		return func(r *repository) { change(r); r.publish() }
	}
	// timestamp and snapshot put another one in the place of the one that was
	// published. It is signed too, and holds but for what change does.
	timestamp := func(change func(*metadata.TimestampType)) func(*repository) {
		return func(r *repository) {
			other := metadata.Timestamp(r.expires)
			change(&other.Signed)
			r.files["/timestamp.json"] = signed(r.t, other, r.signer)
		}
	}
	snapshot := func(change func(*metadata.SnapshotType)) func(*repository) {
		return func(r *repository) {
			other := metadata.Snapshot(r.expires)
			change(&other.Signed)
			r.files["/1.snapshot.json"] = signed(r.t, other, r.signer)
		}
	}
	targetOf := func(r *repository) string {
		for path := range maps.Keys(r.files) {
			if strings.HasPrefix(path, "/targets/") {
				return path
			}
		}
		return ""
	}
	for _, test := range []struct {
		name string
		edit func(*repository)
		// What was verified until then stays seen.
		seen versions
	}{
		{"no timestamp", only("/timestamp.json"), versions{1, 0, 0, 0, 0}},
		{"a timestamp that names no snapshot", timestamp(func(stamp *metadata.TimestampType) { clear(stamp.Meta) }), versions{1, 0, 0, 0, 0}},
		{"no snapshot", only("/1.snapshot.json"), versions{1, 1, 1, 0, 0}},
		{"a snapshot of another version than the timestamp names", snapshot(func(other *metadata.SnapshotType) {
			other.Version, other.Meta["targets.json"] = 2, metadata.MetaFile(2)
		}), versions{1, 1, 1, 0, 0}},
		{"a snapshot that does not name the targets", snapshot(func(other *metadata.SnapshotType) { clear(other.Meta) }), versions{1, 1, 1, 0, 0}},
		{"no metadata of the targets", only("/1.targets.json"), versions{1, 1, 1, 1, 0}},
		{"no trusted root, the final target", func(r *repository) { delete(r.files, targetOf(r)) }, versions{1, 1, 1, 1, 1}},
		{"another trusted root than was signed", func(r *repository) {
			r.files[targetOf(r)] = bytes.Replace(r.target, []byte("{"), []byte(" "), 1)
		}, versions{1, 1, 1, 1, 1}},
		{"a trusted root that is none", republished(func(r *repository) { r.target = []byte("{}") }), versions{1, 1, 1, 1, 1}},
		{"a timestamp that has expired", func(r *repository) { r.expire("/timestamp.json") }, versions{1, 0, 0, 0, 0}},
		{"a snapshot that has expired", func(r *repository) { r.expire("/1.snapshot.json") }, versions{1, 1, 1, 0, 0}},
		{"metadata of the targets that has expired", func(r *repository) { r.expire("/1.targets.json") }, versions{1, 1, 1, 1, 0}},
		{"metadata of other keys", republished(func(r *repository) { r.signer = newSigner(r.t) }), versions{1, 0, 0, 0, 0}},
		{"a next root that the last one's keys did not sign", republished(func(r *repository) {
			other := newSigner(r.t)
			r.addRoot(other, other)
		}), versions{1, 0, 0, 0, 0}},
		{"a next root that is not JSON", func(r *repository) { r.files["/2.root.json"] = []byte("root") }, versions{1, 0, 0, 0, 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, s := newRepository(t, vectors.TrustedRootJSON), new(source)
			test.edit(r)
			if _, err := r.refresh(s); err == nil {
				t.Fatal("the refresh succeeded")
			}
			if got := versionsSeen(s); got != test.seen {
				t.Errorf("the versions %v were seen, want %v", got, test.seen)
			}
		})
	}

	t.Run("a repository that does not answer", func(t *testing.T) {
		r := newRepository(t, vectors.TrustedRootJSON)
		for i := range 5 { // At each of the five files.
			asked := 0
			_, err := new(source).refreshFrom(context.Background(), func(ctx context.Context, url string, limit int64) (int, []byte, error) {
				if asked++; asked > i {
					return 0, nil, errors.New("no answer")
				}
				return r.fetch(ctx, url, limit)
			}, repositoryURL, r.roots[0])
			if err == nil || asked != i+1 {
				t.Errorf("the refresh went on after %d answers, to %d requests: %v", i, asked, err)
			}
		}
	})

	t.Run("only a 404 is the end of the roots", func(t *testing.T) {
		r := newRepository(t, vectors.TrustedRootJSON)
		for _, answered := range []int{http.StatusForbidden, http.StatusFound, http.StatusServiceUnavailable} {
			_, err := new(source).refreshFrom(context.Background(), func(ctx context.Context, url string, limit int64) (int, []byte, error) {
				if url == repositoryURL+"/2.root.json" {
					return answered, nil, nil
				}
				return r.fetch(ctx, url, limit)
			}, repositoryURL, r.roots[0])
			if err == nil {
				t.Errorf("the refresh went on without the next root after a %d", answered)
			}
		}
	})
}

// versions are those of the root, the timestamp, the snapshot, the targets as
// the snapshot names them, and the targets themselves.
type versions [5]int64

func versionsSeen(s *source) versions {
	return versions{s.seen.root.Version, s.seen.timestamp, s.seen.snapshot, s.seen.named, s.seen.targets}
}

// at publishes the repository with these versions of the timestamp, the
// snapshot and the targets.
func (r *repository) at(timestamp, snapshot, targets int64) {
	r.t.Helper()
	r.timestamp, r.snapshot, r.targets = timestamp, snapshot, targets
	r.publish()
}

// A process never goes back to metadata older than it has seen, although it
// keeps none in a file.
func TestARefreshNeverGoesBack(t *testing.T) {
	vectors := readSealingVectors(t)
	// Each repository has been seen at version 5.
	setUp := func(t *testing.T) (*repository, *source) {
		r, s := newRepository(t, vectors.TrustedRootJSON), new(source)
		r.at(5, 5, 5)
		if _, err := r.refresh(s); err != nil {
			t.Fatal(err)
		}
		return r, s
	}
	refused := func(t *testing.T, r *repository, s *source, timestamp, snapshot, targets int64) {
		t.Helper()
		before := versionsSeen(s)
		r.at(timestamp, snapshot, targets)
		if _, err := r.refresh(s); !errors.Is(err, errOlder) {
			t.Errorf("the refresh went from %v to %d, %d, %d: %v", before, timestamp, snapshot, targets, err)
		}
	}
	taken := func(t *testing.T, r *repository, s *source, timestamp, snapshot, targets int64) {
		t.Helper()
		r.at(timestamp, snapshot, targets)
		if _, err := r.refresh(s); err != nil {
			t.Errorf("metadata that is not older was refused: %v", err)
		}
		if got, want := versionsSeen(s), (versions{int64(len(r.roots)), timestamp, snapshot, targets, targets}); got != want {
			t.Errorf("the versions %v were seen, want %v", got, want)
		}
	}
	saw := func(t *testing.T, s *source, want versions) {
		t.Helper()
		if got := versionsSeen(s); got != want {
			t.Errorf("the versions %v were seen, want %v", got, want)
		}
	}
	older := func(t *testing.T, r *repository, s *source) {
		t.Helper()
		refused(t, r, s, 4, 5, 5)
		refused(t, r, s, 5, 4, 5)
		refused(t, r, s, 5, 5, 4)
		refused(t, r, s, 4, 4, 4)
	}

	t.Run("under one root", func(t *testing.T) {
		r, s := setUp(t)
		older(t, r, s)
		taken(t, r, s, 5, 5, 5)
		taken(t, r, s, 6, 5, 5)
	})
	t.Run("under a renewed root with the same keys", func(t *testing.T) {
		r, s := setUp(t)
		r.addRoot(r.signer, r.signer)
		older(t, r, s)
		taken(t, r, s, 5, 5, 5)
		r.addRoot(r.signer, r.signer)
		taken(t, r, s, 6, 6, 6)
	})
	t.Run("to an older root", func(t *testing.T) {
		r, s := setUp(t)
		r.addRoot(r.signer, r.signer)
		taken(t, r, s, 6, 6, 6)
		delete(r.files, "/2.root.json")
		if _, err := r.refresh(s); !errors.Is(err, errOlder) {
			t.Errorf("the refresh went back to the first root: %v", err)
		}
	})
	// without publishes versions of which the last file cannot be had: the
	// snapshot, the targets' metadata, or the final target.
	without := func(t *testing.T, r *repository, s *source, missing string, timestamp, snapshot, targets int64) {
		t.Helper()
		r.at(timestamp, snapshot, targets)
		maps.DeleteFunc(r.files, func(path string, _ []byte) bool { return strings.HasPrefix(path, missing) })
		if _, err := r.refresh(s); err == nil || errors.Is(err, errOlder) || !strings.HasPrefix(r.seen[len(r.seen)-1], missing) {
			t.Fatalf("the refresh ended at %v: %v", r.seen, err)
		}
	}
	t.Run("after a refresh without the final target", func(t *testing.T) {
		r, s := setUp(t)
		without(t, r, s, "/targets/", 6, 6, 6)
		saw(t, s, versions{1, 6, 6, 6, 6})
		refused(t, r, s, 5, 6, 6)
		refused(t, r, s, 6, 5, 6)
		refused(t, r, s, 6, 6, 5)
		taken(t, r, s, 6, 6, 6)
	})
	// The snapshot verified, and says which targets there are.
	t.Run("after a refresh without the metadata of the targets", func(t *testing.T) {
		for _, renewed := range []bool{false, true} {
			r, s := setUp(t)
			without(t, r, s, "/6.targets.json", 6, 6, 6)
			saw(t, s, versions{1, 6, 6, 6, 5})
			if renewed { // With the same keys.
				r.addRoot(r.signer, r.signer)
			}
			root := int64(len(r.roots))
			refused(t, r, s, 5, 6, 6)
			refused(t, r, s, 6, 5, 6)
			refused(t, r, s, 7, 7, 5)
			// The timestamp verified, which names a snapshot. That snapshot is
			// refused, and what it says of the targets is not remembered.
			saw(t, s, versions{root, 7, 7, 6, 5})
			refused(t, r, s, 7, 7, 5)
			taken(t, r, s, 7, 7, 6)
		}
	})
	t.Run("after a refresh without the snapshot", func(t *testing.T) {
		r, s := setUp(t)
		without(t, r, s, "/6.snapshot.json", 6, 6, 6)
		saw(t, s, versions{1, 6, 6, 5, 5})
		refused(t, r, s, 5, 6, 6)
		refused(t, r, s, 6, 5, 6)
		// Nothing that verified has named any newer targets.
		taken(t, r, s, 6, 6, 5)
	})
	// Such a snapshot is signed, but the framework does not take it.
	t.Run("but not after a snapshot that the timestamp does not name", func(t *testing.T) {
		r, s := setUp(t)
		r.at(9, 9, 9)
		other := r.files["/9.snapshot.json"]
		r.at(6, 6, 6)
		r.files["/6.snapshot.json"] = other
		if _, err := r.refresh(s); err == nil || errors.Is(err, errOlder) {
			t.Errorf("the refresh took another snapshot: %v", err)
		}
		saw(t, s, versions{1, 6, 6, 5, 5})
		taken(t, r, s, 7, 7, 6)
	})
	// expired publishes versions of which one file has expired before it is
	// fetched. The updater holds that file, refuses it, and does not store it.
	expired := func(t *testing.T, r *repository, s *source, file string, timestamp, snapshot, targets int64) {
		t.Helper()
		r.at(timestamp, snapshot, targets)
		r.expire(file)
		if _, err := r.refresh(s); !errors.Is(err, &metadata.ErrExpiredMetadata{}) || !strings.HasSuffix(r.seen[len(r.seen)-1], file) {
			t.Fatalf("the refresh ended at %v: %v", r.seen, err)
		}
	}
	t.Run("but not after a snapshot that had expired when it was fetched", func(t *testing.T) {
		r, s := setUp(t)
		expired(t, r, s, "/6.snapshot.json", 6, 6, 6)
		saw(t, s, versions{1, 6, 6, 5, 5})
		taken(t, r, s, 7, 7, 5)
	})
	// That timestamp had not expired: it counts, with the snapshot's version.
	t.Run("after a timestamp that names an expired snapshot", func(t *testing.T) {
		r, s := setUp(t)
		expired(t, r, s, "/6.snapshot.json", 6, 6, 6)
		refused(t, r, s, 5, 6, 5)
		refused(t, r, s, 6, 5, 5)
		refused(t, r, s, 7, 5, 5)
		taken(t, r, s, 7, 6, 5)
	})
	t.Run("but not after a timestamp that had expired when it was fetched", func(t *testing.T) {
		r, s := setUp(t)
		expired(t, r, s, "/timestamp.json", 9, 9, 9)
		saw(t, s, versions{1, 5, 5, 5, 5})
		refused(t, r, s, 4, 5, 5)
		refused(t, r, s, 6, 4, 5)
		taken(t, r, s, 6, 6, 6)
	})
	// What held when it was fetched counts from then on, whatever expires.
	t.Run("after metadata that held and has expired since", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, s := setUp(t)
			taken(t, r, s, 6, 6, 6)
			expired(t, r, s, "/7.snapshot.json", 7, 7, 9)
			saw(t, s, versions{1, 7, 7, 6, 6})
			time.Sleep(2 * time.Hour) // All of it has expired now, the root too.
			r.expires = time.Now().Add(time.Hour).UTC().Truncate(time.Second)
			r.addRoot(r.signer, r.signer)
			refused(t, r, s, 6, 7, 6)
			refused(t, r, s, 8, 8, 5)
			taken(t, r, s, 8, 8, 6)
		})
	})
	// The updater goes by the time at which the refresh began.
	t.Run("after metadata that expired while the refresh ran", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, s := setUp(t)
			r.expires = time.Now().Add(time.Second)
			r.at(6, 6, 6)
			slow := func(ctx context.Context, url string, limit int64) (int, []byte, error) {
				time.Sleep(time.Minute)
				return r.fetch(ctx, url, limit)
			}
			if _, err := s.refreshFrom(context.Background(), slow, repositoryURL, r.roots[0]); err != nil {
				t.Fatal(err)
			}
			saw(t, s, versions{1, 6, 6, 6, 6})
		})
	})
	t.Run("after metadata that was refused", func(t *testing.T) {
		r, s := setUp(t)
		refused(t, r, s, 6, 6, 4)
		saw(t, s, versions{1, 6, 6, 5, 5})
		refused(t, r, s, 5, 5, 5)
		taken(t, r, s, 6, 6, 5)
	})
	// A role with new keys starts anew, and no other does but the snapshot
	// with the timestamp's.
	t.Run("but for a role with new keys", func(t *testing.T) {
		renewed := func(t *testing.T, roles ...string) (*repository, *source) {
			r, s := setUp(t)
			r.own = map[string]signer{}
			for _, role := range roles {
				r.own[role] = newSigner(t)
			}
			r.addRoot(r.signer, r.signer)
			return r, s
		}
		r, s := renewed(t, metadata.TIMESTAMP)
		refused(t, r, s, 1, 1, 4)
		taken(t, r, s, 1, 1, 5)
		r, s = renewed(t, metadata.SNAPSHOT)
		refused(t, r, s, 4, 1, 5)
		refused(t, r, s, 5, 1, 4)
		taken(t, r, s, 5, 1, 5)
		r, s = renewed(t, metadata.TARGETS)
		refused(t, r, s, 4, 5, 1)
		refused(t, r, s, 5, 4, 1)
		taken(t, r, s, 5, 5, 1)
		r, s = renewed(t, metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS)
		taken(t, r, s, 1, 1, 1)
		// From then on they are not older again.
		taken(t, r, s, 2, 2, 2)
		refused(t, r, s, 1, 2, 2)
		refused(t, r, s, 2, 1, 2)
		refused(t, r, s, 2, 2, 1)
	})
	// What a snapshot named starts anew with the snapshot, whose lost key can
	// have named any version, and with the targets.
	t.Run("but for the targets that a snapshot named, with new keys", func(t *testing.T) {
		for _, role := range []string{metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
			r, s := setUp(t)
			without(t, r, s, "/999.targets.json", 6, 6, 999)
			refused(t, r, s, 7, 7, 6)
			r.own = map[string]signer{role: newSigner(t)}
			r.addRoot(r.signer, r.signer)
			if role != metadata.TARGETS {
				// The targets' own metadata, which verified, is not forgotten.
				refused(t, r, s, 8, 8, 4)
			}
			taken(t, r, s, 8, 8, 5)
		}
	})
}

func TestTheKeysOfARoleAreTheSame(t *testing.T) {
	root := func(threshold int, ids ...string) metadata.RootType {
		return metadata.RootType{Roles: map[string]*metadata.Role{metadata.TARGETS: {KeyIDs: ids, Threshold: threshold}}}
	}
	before := root(2, "a", "b", "c")
	for _, test := range []struct {
		name string
		now  metadata.RootType
		same bool
	}{
		{"the same", root(2, "a", "b", "c"), true},
		{"in another order", root(2, "c", "a", "b"), true},
		{"one named twice", root(2, "a", "b", "b", "c"), true},
		{"another key", root(2, "a", "b", "d"), false},
		{"a key more", root(2, "a", "b", "c", "d"), false},
		{"a key less", root(2, "a", "b"), false},
		{"another threshold", root(1, "a", "b", "c"), false},
		{"no such role", metadata.RootType{}, false},
	} {
		if sameKeys(before, test.now, metadata.TARGETS) != test.same || sameKeys(test.now, before, metadata.TARGETS) != test.same {
			t.Errorf("%s: want %v", test.name, test.same)
		}
	}
}

// A refresh whose caller has left returns no root, however far it came. What
// it had verified until then is the least from then on, as after any other.
func TestARefreshThatItsCallerEnded(t *testing.T) {
	r := newRepository(t, readSealingVectors(t).TrustedRootJSON)
	// The caller leaves as each of the five files arrives.
	for i, want := range []versions{{1, 0, 0, 0, 0}, {1, 1, 1, 0, 0}, {1, 1, 1, 1, 0}, {1, 1, 1, 1, 1}, {1, 1, 1, 1, 1}} {
		s, asked := new(source), 0
		ctx, cancel := context.WithCancel(context.Background())
		root, err := s.refreshFrom(ctx, func(ctx context.Context, url string, limit int64) (int, []byte, error) {
			status, body, err := r.fetch(ctx, url, limit)
			if asked++; asked == i+1 {
				cancel()
			}
			return status, body, err
		}, repositoryURL, r.roots[0])
		cancel()
		if root != nil || !errors.Is(err, context.Canceled) {
			t.Errorf("ended at file %d the refresh returned %v, %v", i+1, root, err)
		}
		if got := versionsSeen(s); got != want {
			t.Errorf("ended at file %d the versions %v were seen, want %v", i+1, got, want)
		}
	}
}

// repositorySource is this module's source, with the test's repository in the
// place of Sigstore's.
type repositorySource struct {
	source
	packaged   sigstorelink.Root
	repository *repository
	errs       []error // What each refresh returned.
}

func (s *repositorySource) Packaged() (sigstorelink.Root, error) { return s.packaged, nil }

func (s *repositorySource) Refresh(ctx context.Context, fetch sigstorelink.Fetch) (sigstorelink.Root, error) {
	root, err := s.refreshFrom(ctx, fetch, repositoryURL, s.repository.roots[0])
	s.errs = append(s.errs, err)
	return root, err
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// The time of a refresh can be over, or its caller can leave, while a file of
// the repository is on its way. Here the checker itself ends the refresh: what
// had verified by then is the least that its next refresh takes.
func TestWhatVerifiedCountsHoweverTheRefreshEnded(t *testing.T) {
	vectors := readSealingVectors(t)
	for name, leaves := range map[string]bool{"its time is over": false, "its caller leaves": true} {
		// The clock of a bubble moves only when everything in it waits.
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRepository(t, vectors.TrustedRootJSON)
				s := &repositorySource{packaged: rootOf(t, vectors.TrustedRootJSON).Root, repository: r}
				r.at(5, 5, 5)
				if _, err := r.refresh(&s.source); err != nil {
					t.Fatal(err)
				}
				r.at(6, 6, 6)
				ctx, leave := context.WithCancel(context.Background())
				defer leave()
				transport := roundTrip(func(request *http.Request) (*http.Response, error) {
					served := pages{
						sealedtrust.KeySetURL:              vectors.JWKSJSON,
						primaryHost + listPath:             vectors.Valid.CustodyListJSON,
						primaryHost + listPath + ".bundle": vectors.Valid.CustodyBundleJSON,
					}
					for path, file := range r.files {
						served[repositoryURL+path] = string(file)
					}
					if request.URL.String() == repositoryURL+"/6.targets.json" {
						if leaves {
							leave()
						}
						<-request.Context().Done()
						return nil, request.Context().Err()
					}
					return served.RoundTrip(request)
				})
				// A fetch may take longer than the 30 seconds of a refresh, so
				// that it is the refresh that ends.
				checker := sealedtrust.New(sealedtrust.Config{Source: s, FetchPatience: time.Minute,
					Transport: func() (http.RoundTripper, error) { return transport, nil }})
				check := func(ctx context.Context) error {
					_, err := checker.Check(ctx, []byte(vectors.Valid.AnswerJSON), time.Unix(vectors.Now, 0), []string{sealedfmt.SuiteXWing, sealedfmt.SuiteX25519})
					return err
				}

				started, wait, ended := time.Now(), 30*time.Second, context.DeadlineExceeded
				err := check(ctx)
				if leaves {
					wait, ended = 0, context.Canceled
					if !errors.Is(err, ended) {
						t.Errorf("the check of the caller that left returned %v", err)
					}
				} else if err != nil {
					t.Errorf("the check did not go on with the packaged root: %v", err)
				}
				if took := time.Since(started); took != wait || len(s.errs) != 1 || !errors.Is(s.errs[0], ended) {
					t.Fatalf("the check ended after %v, and its refreshes returned %v", took, s.errs)
				}
				if got, want := versionsSeen(&s.source), (versions{1, 6, 6, 6, 5}); got != want {
					t.Errorf("the versions %v were seen, want %v", got, want)
				}

				r.at(5, 5, 5)
				if !leaves {
					time.Sleep(10 * time.Minute) // The next refresh is due then, and at once for a caller that left.
				}
				if err := check(context.Background()); err != nil {
					t.Errorf("the check did not go on with the packaged root: %v", err)
				}
				if len(s.errs) != 2 || !errors.Is(s.errs[1], errOlder) {
					t.Errorf("the refreshes returned %v", s.errs)
				}
			})
		})
	}
}

// By default the refresh is of Sigstore's production repository, from the
// framework's root that the library ships.
func TestTheDefaultRefreshIsOfSigstoresOwnRepository(t *testing.T) {
	var seen []string
	root, err := new(source).Refresh(context.Background(), func(_ context.Context, url string, _ int64) (int, []byte, error) {
		seen = append(seen, url)
		return http.StatusNotFound, nil, nil
	})
	if root != nil || err == nil {
		t.Errorf("the refresh returned %v, %v", root, err)
	}
	if len(seen) != 2 || !strings.HasPrefix(seen[0], "https://tuf-repo-cdn.sigstore.dev/") || !strings.HasSuffix(seen[0], ".root.json") ||
		seen[1] != "https://tuf-repo-cdn.sigstore.dev/timestamp.json" {
		t.Errorf("the refresh fetched %v", seen)
	}
	// A panic below it is an error as well.
	if root, err := new(source).Refresh(context.Background(), nil); root != nil || err == nil {
		t.Errorf("the refresh returned %v, %v", root, err)
	}
}

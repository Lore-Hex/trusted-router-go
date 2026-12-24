package sealed

import (
	"bytes"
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
	"time"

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
// role and is signed by both.
func (r *repository) addRoot(previous, next signer) {
	r.t.Helper()
	root := metadata.Root(r.expires)
	root.Signed.Version = int64(len(r.roots) + 1)
	for _, role := range []string{metadata.ROOT, metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
		if err := root.Signed.AddKey(next.key, role); err != nil {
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
	r.files[fmt.Sprintf("/%d.targets.json", r.targets)] = signed(r.t, targets, r.signer)
	snapshot := metadata.Snapshot(r.expires)
	snapshot.Signed.Version = r.snapshot
	snapshot.Signed.Meta["targets.json"] = metadata.MetaFile(r.targets)
	r.files[fmt.Sprintf("/%d.snapshot.json", r.snapshot)] = signed(r.t, snapshot, r.signer)
	timestamp := metadata.Timestamp(r.expires)
	timestamp.Signed.Version = r.timestamp
	timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(r.snapshot)
	r.files["/timestamp.json"] = signed(r.t, timestamp, r.signer)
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
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Errorf("the refresh left %v behind, %v", entries, err)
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
	}{
		{"no timestamp", only("/timestamp.json")},
		{"no snapshot", only("/1.snapshot.json")},
		{"no targets", only("/1.targets.json")},
		{"no trusted root", func(r *repository) { delete(r.files, targetOf(r)) }},
		{"another trusted root than was signed", func(r *repository) {
			r.files[targetOf(r)] = bytes.Replace(r.target, []byte("{"), []byte(" "), 1)
		}},
		{"a trusted root that is none", republished(func(r *repository) { r.target = []byte("{}") })},
		{"expired metadata", republished(func(r *repository) { r.expires = time.Now().Add(-time.Hour).UTC().Truncate(time.Second) })},
		{"metadata of other keys", republished(func(r *repository) { r.signer = newSigner(r.t) })},
		{"a next root that the last one's keys did not sign", republished(func(r *repository) {
			other := newSigner(r.t)
			r.addRoot(other, other)
		})},
		{"a next root that is not JSON", func(r *repository) { r.files["/2.root.json"] = []byte("root") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, s := newRepository(t, vectors.TrustedRootJSON), new(source)
			test.edit(r)
			if _, err := r.refresh(s); err == nil {
				t.Fatal("the refresh succeeded")
			}
			if s.seen != (versions{}) {
				t.Errorf("a refresh that failed was remembered: %+v", s.seen)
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

// A process never goes back to metadata older than it has seen, although it
// keeps none in a file.
func TestARefreshNeverGoesBack(t *testing.T) {
	vectors := readSealingVectors(t)
	r, s := newRepository(t, vectors.TrustedRootJSON), new(source)
	r.timestamp, r.snapshot, r.targets = 5, 5, 5
	r.publish()
	if _, err := r.refresh(s); err != nil {
		t.Fatal(err)
	}
	for _, older := range []versions{{timestamp: 4, snapshot: 5, targets: 5}, {timestamp: 5, snapshot: 4, targets: 5}, {timestamp: 6, snapshot: 6, targets: 4}} {
		r.timestamp, r.snapshot, r.targets = older.timestamp, older.snapshot, older.targets
		r.publish()
		if _, err := r.refresh(s); err == nil {
			t.Errorf("the refresh went back to %+v", older)
		}
	}
	r.timestamp, r.snapshot, r.targets = 6, 5, 5
	r.publish()
	if _, err := r.refresh(s); err != nil {
		t.Errorf("newer metadata was refused: %v", err)
	}
	// A new root may start the others again.
	r.addRoot(r.signer, newSigner(t))
	r.timestamp, r.snapshot, r.targets = 1, 1, 1
	r.publish()
	if _, err := r.refresh(s); err != nil {
		t.Errorf("metadata under a newer root was refused: %v", err)
	}
	other := newRepository(t, vectors.TrustedRootJSON)
	other.timestamp, other.snapshot, other.targets = 9, 9, 9
	other.publish()
	if _, err := other.refresh(s); err == nil {
		t.Error("the refresh went back to an older root")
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

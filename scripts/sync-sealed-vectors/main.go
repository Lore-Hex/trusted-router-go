// sync-sealed-vectors copies the sealed batch test vectors from the gateway
// repository and checks the copy.
//
// The gateway repository (Lore-Hex/quill-cloud-proxy) makes the vectors in
// testdata/sealed-batches/; every SDK runs a copy of them (sealed batches,
// step 4, "Test vectors"). This command keeps the copy under
// testdata/sealed-batches/ and the record of what was copied,
// testdata/sealed-batches.source.json. Run it from the repository root:
//
//	go run ./scripts/sync-sealed-vectors -gateway ../quill-cloud-proxy          # check
//	go run ./scripts/sync-sealed-vectors -gateway ../quill-cloud-proxy -write   # copy
//
// The vectors are read from a commit of the gateway repository through git
// (-ref, origin/main by default: git ls-tree and git show <commit>:<path>),
// never from its working tree, so a change that is not committed there cannot
// be copied, and the record names the commit the bytes came from. The check
// exits 1 when the copy is stale: a file that differs, one that is missing,
// one the gateway no longer has, or a record that does not list the copy's
// files with their SHA-256. The SDK's tests check the committed copy against
// the record, so a vector cannot be changed by hand unnoticed.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Where the vectors are in the gateway repository, and where the copy and its
// record are in this one.
const (
	sourceDir  = "testdata/sealed-batches"
	copyDir    = "testdata/sealed-batches"
	recordPath = "testdata/sealed-batches.source.json"
	sourceName = "Lore-Hex/quill-cloud-proxy testdata/sealed-batches"
)

func main() {
	gateway := flag.String("gateway", "", "a clone of the gateway repository (required)")
	ref := flag.String("ref", "origin/main", "the gateway commit to read the vectors from")
	write := flag.Bool("write", false, "copy the vectors and write the record instead of checking")
	flag.Parse()
	if *gateway == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	module, err := os.ReadFile(filepath.Join(root, "go.mod")) //nolint:gosec // G304: the fixed go.mod of the working directory.
	if err != nil || !bytes.Contains(module, []byte("module github.com/Lore-Hex/trusted-router-go\n")) {
		fmt.Fprintln(os.Stderr, "run sync-sealed-vectors from the repository root")
		os.Exit(1)
	}
	status, report, err := syncVectors(context.Background(), *gateway, *ref, filepath.Join(root, filepath.FromSlash(copyDir)),
		filepath.Join(root, filepath.FromSlash(recordPath)), *write)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if status != 0 {
		fmt.Fprint(os.Stderr, report)
	} else {
		fmt.Print(report)
	}
	os.Exit(status)
}

// syncVectors checks the copy against the vectors at ref (status 1 when it is
// stale), or copies them and writes the record (write). It returns what to
// print.
func syncVectors(ctx context.Context, gateway, ref, copyTo, record string, write bool) (int, string, error) {
	commit, err := commitOf(ctx, gateway, ref)
	if err != nil {
		return 0, "", err
	}
	source, err := committedFiles(ctx, gateway, commit)
	if err != nil {
		return 0, "", err
	}
	if !write {
		copied, err := files(copyTo)
		if err != nil {
			return 0, "", err
		}
		problems := differences(source, copied)
		problems = append(problems, recordProblems(record, source)...)
		if len(problems) > 0 {
			var report strings.Builder
			report.WriteString("the copy of the sealed batch vectors is stale against " + commit + ":\n")
			for _, line := range problems {
				report.WriteString("  " + line + "\n")
			}
			return 1, report.String(), nil
		}
		return 0, fmt.Sprintf("the copy of the sealed batch vectors is current (%d files, %s)\n", len(source), commit), nil
	}
	if err := os.RemoveAll(copyTo); err != nil {
		return 0, "", err
	}
	for _, name := range sortedNames(source) {
		target := filepath.Join(copyTo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // G301: test vectors in the repository tree.
			return 0, "", err
		}
		if err := os.WriteFile(target, source[name], 0o644); err != nil { //nolint:gosec // G306: test vectors in the repository tree.
			return 0, "", err
		}
	}
	if err := os.WriteFile(record, recordBytes(source, commit), 0o644); err != nil { //nolint:gosec // G306: the record is a tracked repository file.
		return 0, "", err
	}
	return 0, fmt.Sprintf("copied %d files of the sealed batch vectors at %s\n", len(source), commit), nil
}

// git runs git in the gateway repository with a fixed argument list.
func git(ctx context.Context, gateway string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "git", append([]string{"-C", gateway}, args...)...) //nolint:gosec // G204: git with a fixed argument list.
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		name := strings.Join(args[:min(2, len(args))], " ")
		return nil, fmt.Errorf("git %s failed: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// commitOf resolves ref to the full id of a commit.
func commitOf(ctx context.Context, gateway, ref string) (string, error) {
	out, err := git(ctx, gateway, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	commit := strings.TrimSpace(string(out))
	if len(commit) != 40 {
		return "", fmt.Errorf("%s does not name a commit", ref)
	}
	if _, err := hex.DecodeString(commit); err != nil {
		return "", fmt.Errorf("%s does not name a commit", ref)
	}
	return commit, nil
}

// committedFiles returns every regular file below the vectors' directory at
// commit, by its path relative to that directory, read with git show.
func committedFiles(ctx context.Context, gateway, commit string) (map[string][]byte, error) {
	listing, err := git(ctx, gateway, "ls-tree", "-r", "-z", "--full-tree", commit, sourceDir+"/")
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, entry := range bytes.Split(listing, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		meta, name, ok := bytes.Cut(entry, []byte{'\t'})
		fields := bytes.Fields(meta)
		if !ok || len(fields) != 3 {
			return nil, fmt.Errorf("an entry git ls-tree does not explain: %q", entry)
		}
		full := string(name)
		mode, kind := string(fields[0]), string(fields[1])
		if kind != "blob" || (mode != "100644" && mode != "100755") {
			return nil, fmt.Errorf("not a regular file in the gateway's vectors: %s", full)
		}
		rel, ok := strings.CutPrefix(full, sourceDir+"/")
		if !ok || !fs.ValidPath(rel) {
			return nil, fmt.Errorf("a path outside the gateway's vectors: %s", full)
		}
		data, err := git(ctx, gateway, "show", commit+":"+full)
		if err != nil {
			return nil, err
		}
		out[rel] = data
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no vectors at %s:%s", commit, sourceDir)
	}
	return out, nil
}

// files returns every regular file below dir by its path relative to it. A
// directory that is not there holds nothing; a link is refused.
func files(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && p == dir {
				return filepath.SkipDir
			}
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("not a regular file in the copy of the vectors: %s", filepath.ToSlash(rel))
		}
		data, err := os.ReadFile(p) //nolint:gosec // G304: a file below the copy's directory, found by WalkDir.
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = data
		return nil
	})
	return out, err
}

// differences lists how the copy differs from the source.
func differences(source, copied map[string][]byte) []string {
	var out []string
	for _, name := range sortedNames(source) {
		if _, ok := copied[name]; !ok {
			out = append(out, "missing from the copy: "+name)
		}
	}
	for _, name := range sortedNames(copied) {
		if _, ok := source[name]; !ok {
			out = append(out, "no longer in the gateway: "+name)
		}
	}
	for _, name := range sortedNames(source) {
		if data, ok := copied[name]; ok && !bytes.Equal(data, source[name]) {
			out = append(out, "differs: "+name)
		}
	}
	return out
}

// record is the record of a copy: the commit and each file's SHA-256.
type record struct {
	Source string            `json:"source"`
	Commit string            `json:"commit"`
	Files  map[string]string `json:"files"`
}

// recordBytes writes the record of source copied at commit.
func recordBytes(source map[string][]byte, commit string) []byte {
	r := record{Source: sourceName, Commit: commit, Files: map[string]string{}}
	for name, data := range source {
		sum := sha256.Sum256(data)
		r.Files[name] = hex.EncodeToString(sum[:])
	}
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		panic(err) // a record of strings always encodes
	}
	return append(out, '\n')
}

// recordProblems lists how the record does not describe source: the files
// it names and their SHA-256.
func recordProblems(recordFile string, source map[string][]byte) []string {
	raw, err := os.ReadFile(recordFile) //nolint:gosec // G304: the fixed record path of this repository.
	if err != nil {
		return []string{"the record cannot be read: " + path.Base(filepath.ToSlash(recordFile))}
	}
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return []string{"the record is not JSON"}
	}
	want := map[string]string{}
	for name, data := range source {
		sum := sha256.Sum256(data)
		want[name] = hex.EncodeToString(sum[:])
	}
	names := sortedNames(want)
	if !slices.Equal(names, sortedNames(r.Files)) {
		return []string{"the record lists other files"}
	}
	var out []string
	for _, name := range names {
		if r.Files[name] != want[name] {
			out = append(out, "the record names another SHA-256 for "+name)
		}
	}
	return out
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

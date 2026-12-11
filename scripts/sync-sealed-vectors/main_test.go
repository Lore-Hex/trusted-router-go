package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDifferences(t *testing.T) {
	source := map[string][]byte{"a.json": []byte("1"), "primitives/b.json": []byte("2")}
	for _, tc := range []struct {
		name   string
		copied map[string][]byte
		want   []string
	}{
		{"the same", map[string][]byte{"a.json": []byte("1"), "primitives/b.json": []byte("2")}, nil},
		{"a file missing", map[string][]byte{"a.json": []byte("1")}, []string{"missing from the copy: primitives/b.json"}},
		{"a file the gateway no longer has", map[string][]byte{"a.json": []byte("1"), "primitives/b.json": []byte("2"), "c.json": []byte("3")}, []string{"no longer in the gateway: c.json"}},
		{"a file that differs", map[string][]byte{"a.json": []byte("9"), "primitives/b.json": []byte("2")}, []string{"differs: a.json"}},
	} {
		if got := differences(source, tc.copied); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// gitIn runs git in a repository the test makes, with no hooks, no signing
// and none of the caller's GIT_ variables.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{
		"-c", "user.name=vectors", "-c", "user.email=vectors@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main",
	}, args...)...)
	command.Dir = dir
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			command.Env = append(command.Env, entry)
		}
	}
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestSyncCopiesACommitAndFindsAStaleCopy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("git is needed to test the sync")
	}
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "GIT_") {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
	}
	dir := t.TempDir()
	gateway := filepath.Join(dir, "gateway")
	vectors := filepath.Join(gateway, filepath.FromSlash(sourceDir))
	source := map[string][]byte{"a.json": []byte("1"), "primitives/b.json": []byte("2")}
	for name, data := range source {
		path := filepath.Join(vectors, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(gateway, "other.txt"), []byte("not a vector"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, gateway, "init", "-q")
	gitIn(t, gateway, "add", "-A")
	gitIn(t, gateway, "commit", "-q", "-m", "vectors")
	commit := gitIn(t, gateway, "rev-parse", "HEAD")
	// What is not committed is never copied: the vectors are read from the
	// commit, not from the working tree.
	if err := os.WriteFile(filepath.Join(vectors, "a.json"), []byte("changed, not committed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vectors, "c.json"), []byte("added, not committed"), 0o644); err != nil {
		t.Fatal(err)
	}
	copyTo, recordFile := filepath.Join(dir, "copy"), filepath.Join(dir, "record.json")
	run := func(write bool, ref string) (int, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		status, err := syncVectors(context.Background(), gateway, ref, copyTo, recordFile, write, &stdout, &stderr)
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
		return status, stdout.String() + stderr.String()
	}

	if status, out := run(false, "HEAD"); status != 1 || !strings.Contains(out, "missing from the copy: a.json") {
		t.Fatalf("with no copy yet: %d %s", status, out)
	}
	if status, out := run(true, "HEAD"); status != 0 || !strings.Contains(out, commit) {
		t.Fatalf("write: %d %s", status, out)
	}
	copied, err := files(copyTo)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(copied, source) {
		t.Fatalf("the copy is %q, want the committed %q", copied, source)
	}
	var r record
	raw, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Commit != commit || r.Source != sourceName || len(r.Files) != len(source) {
		t.Fatalf("the record is %+v", r)
	}
	for name, data := range source {
		sum := sha256.Sum256(data)
		if r.Files[name] != hex.EncodeToString(sum[:]) {
			t.Errorf("the record names %s for %s", r.Files[name], name)
		}
	}
	if status, out := run(false, "HEAD"); status != 0 || !strings.Contains(out, "is current") {
		t.Fatalf("a current copy: %d %s", status, out)
	}

	// A changed vector, an extra one and a record that does not describe the
	// copy are each stale.
	if err := os.WriteFile(filepath.Join(copyTo, "a.json"), []byte("9"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out := run(false, "HEAD"); status != 1 || !strings.Contains(out, "differs: a.json") {
		t.Fatalf("a changed copy: %d %s", status, out)
	}
	run(true, "HEAD")
	if err := os.WriteFile(filepath.Join(copyTo, "extra.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out := run(false, "HEAD"); status != 1 || !strings.Contains(out, "no longer in the gateway: extra.json") {
		t.Fatalf("an extra file: %d %s", status, out)
	}
	run(true, "HEAD")
	r.Files["a.json"] = strings.Repeat("0", 64)
	edited, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordFile, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out := run(false, "HEAD"); status != 1 || !strings.Contains(out, "another SHA-256 for a.json") {
		t.Fatalf("a record edited by hand: %d %s", status, out)
	}

	if _, err := syncVectors(context.Background(), gateway, "no-such-ref", copyTo, recordFile, false, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("a ref that names no commit was read")
	}
}

// TestTheCopyIsTheRecordedOne checks the committed copy against its record:
// the same files with the same SHA-256, and a commit that names one. A vector
// changed by hand fails here; the sync command checks the copy against a
// commit of the gateway repository.
func TestTheCopyIsTheRecordedOne(t *testing.T) {
	root := filepath.Join("..", "..")
	copied, err := files(filepath.Join(root, filepath.FromSlash(copyDir)))
	if err != nil {
		t.Fatal(err)
	}
	if len(copied) == 0 {
		t.Fatal("there is no copy of the vectors")
	}
	if problems := recordProblems(filepath.Join(root, filepath.FromSlash(recordPath)), copied); len(problems) > 0 {
		t.Fatalf("the copy is not the recorded one: %q", problems)
	}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(recordPath)))
	if err != nil {
		t.Fatal(err)
	}
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if _, err := hex.DecodeString(r.Commit); err != nil || len(r.Commit) != 40 || r.Source != sourceName {
		t.Fatalf("the record names %q from %q", r.Commit, r.Source)
	}
	if !bytes.Equal(raw, recordBytes(copied, r.Commit)) {
		t.Fatal("the record is not in the form the sync command writes")
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMutationOutcomesAndRestoration(t *testing.T) {
	for _, tc := range []struct{ name, dir, before, after, want string }{
		{"killed", "", "Value = 1", "Value = 2", ""},
		{"survives", "", "Value = 1", "Value = 1 // unchanged behavior", "SURVIVED"},
		{"stale", "", "Value = 99", "Value = 2", "STALE"},
		{"does not build", "", "Value = 1", "Value = nothing", "invalid proof"},
		{"noticed by another package's test", "nested", "Value = 1", "Value = 2", ""},
		{"not noticed by another package's test", "nested", "Value = 1", "Value = 1 // unchanged behavior", "SURVIVED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			original := []byte("package fixture\nconst Value = 1\n")
			for name, data := range map[string][]byte{
				"go.mod":                []byte("module fixture\n\ngo 1.23\n"),
				"fixture.go":            original,
				"fixture_test.go":       []byte("package fixture\nimport \"testing\"\nfunc TestValue(t *testing.T) { if Value != 1 { t.Fatal(Value) } }\n"),
				"nested/nested_test.go": []byte("package nested\nimport (\"fixture\"; \"testing\")\nfunc TestValue(t *testing.T) { if fixture.Value != 1 { t.Fatal(fixture.Value) } }\n"),
			} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := checkMutation(context.Background(), root, mutation{Name: tc.name, Dir: tc.dir, File: "fixture.go", Before: tc.before, After: tc.after, Test: "TestValue"})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wanted %s, got %v", tc.want, err)
			}
			restored, err := os.ReadFile(filepath.Join(root, "fixture.go"))
			if err != nil || !bytes.Equal(restored, original) {
				t.Fatalf("original bytes not restored: %s, %v", restored, err)
			}
		})
	}
}

func TestARowOfANewerGoIsLeftOut(t *testing.T) {
	for oldest, want := range map[string]bool{"": true, "go1.20": true, "go1.999": false} {
		if got := (mutation{Go: oldest}).judged(); got != want {
			t.Errorf("a row for %q: judged %v, want %v", oldest, got, want)
		}
	}
}

// Every row outside of the root's own package names the oldest Go that builds
// it, so that the check with this module's oldest Go does not stop at it.
func TestTheManifestsRows(t *testing.T) {
	var mutations []mutation
	if err := json.Unmarshal(manifest, &mutations); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, m := range mutations {
		if names[m.Name] {
			t.Errorf("two rows are named %s", m.Name)
		}
		names[m.Name] = true
		if m.Dir != "" && m.Go == "" {
			t.Errorf("%s names no Go", m.Name)
		}
	}
}

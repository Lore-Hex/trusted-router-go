//go:build go1.26

package sealedfmt

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests read the package's own source. They pin what it may import,
// that it is formats and nothing else (no state, no goroutine, no output, no
// randomness of its own), and that production code seals and opens through
// crypto/hpke in the functions named here and nowhere else. What only the
// tests compile, the derandomized sending side among it, production code
// cannot reach: it is in _test.go files, which a build without the tests
// does not have.

// productionFiles parses the package's Go files that are not tests.
func productionFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files[name] = file
	}
	if len(files) < 10 {
		t.Fatalf("only %d source files were found", len(files))
	}
	return files
}

func TestSourceImportsOnlyTheseStandardPackages(t *testing.T) {
	allowed := []string{
		"bytes",
		"crypto/ecdh", "crypto/ed25519", "crypto/hpke", "crypto/sha256",
		"encoding/base64", "encoding/binary", "encoding/hex", "encoding/json",
		"errors", "io", "math", "slices", "strconv", "strings", "unicode/utf8",
	}
	seen := map[string]bool{}
	for name, file := range productionFiles(t) {
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			seen[path] = true
			if !slices.Contains(allowed, path) {
				t.Errorf("%s imports %q, which this package may not use", name, path)
			}
			if spec.Name != nil {
				t.Errorf("%s imports %q under another name", name, path)
			}
		}
	}
	for _, path := range allowed {
		if !seen[path] {
			t.Errorf("%q is allowed and no longer imported: take it off the list", path)
		}
	}
}

// Every file is built for Go 1.26 and later only, the first Go with
// crypto/hpke; a build with an older Go has no such package.
func TestSourceIsBuiltForGo126(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		source, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(source), "//go:build go1.26\n\n") && !strings.HasPrefix(string(source), "//go:build go1.26 && ") {
			t.Errorf("%s is not built for Go 1.26 only", entry.Name())
		}
	}
}

// The package keeps no state but its fixed errors, runs nothing at load
// time, starts no goroutine and prints or logs nothing.
func TestSourceIsFormatsAndNothingElse(t *testing.T) {
	for name, file := range productionFiles(t) {
		for _, decl := range file.Decls {
			if function, ok := decl.(*ast.FuncDecl); ok && function.Recv == nil && function.Name.Name == "init" {
				t.Errorf("%s has an init function", name)
			}
			general, ok := decl.(*ast.GenDecl)
			if !ok || general.Tok != token.VAR {
				continue
			}
			for _, spec := range general.Specs {
				value := spec.(*ast.ValueSpec)
				for i, ident := range value.Names {
					fixed := false
					if i < len(value.Values) {
						if call, ok := value.Values[i].(*ast.CallExpr); ok {
							if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
								pkg, _ := selector.X.(*ast.Ident)
								fixed = pkg != nil && pkg.Name == "errors" && selector.Sel.Name == "New"
							}
						}
					}
					if !fixed {
						t.Errorf("%s: package-level variable %s is not a fixed error", name, ident.Name)
					}
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.GoStmt:
				t.Errorf("%s starts a goroutine", name)
			case *ast.SelectorExpr:
				if pkg, ok := n.X.(*ast.Ident); ok && (pkg.Name == "fmt" || pkg.Name == "log" || pkg.Name == "slog" || pkg.Name == "os" || pkg.Name == "rand") {
					t.Errorf("%s uses %s.%s", name, pkg.Name, n.Sel.Name)
				}
			}
			return true
		})
	}
}

// Production code makes an HPKE context only through crypto/hpke, in these
// functions: the trial encapsulation of a result key, the client's sealing
// of a create, whose randomness crypto/hpke draws, and the single-shot open
// of an answer or a detail.
func TestSourceSealsAndOpensOnlyThroughCryptoHPKE(t *testing.T) {
	want := map[string][]string{
		"NewSender":    {"CheckResultKey", "NewCreateSender"},
		"NewRecipient": {"openSingle"},
	}
	got := map[string][]string{}
	for _, file := range productionFiles(t) {
		for _, decl := range file.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "hpke" {
					switch selector.Sel.Name {
					case "NewSender", "NewRecipient", "Seal", "Open":
						got[selector.Sel.Name] = append(got[selector.Sel.Name], function.Name.Name)
					}
				}
				return true
			})
		}
	}
	for call := range got {
		slices.Sort(got[call])
	}
	if len(got) != len(want) {
		t.Errorf("crypto/hpke is called as %v, want %v", got, want)
	}
	for call, functions := range want {
		if !slices.Equal(got[call], functions) {
			t.Errorf("hpke.%s is called in %v, want %v", call, got[call], functions)
		}
	}
}

// No production function takes randomness: no parameter is a reader, and
// none is named for randomness or for the encapsulation's input. The one
// seed a function takes is the result key's private seed, the form a sealed
// job file keeps the result key in, and only DeriveResultKey takes it.
func TestSourceTakesNoRandomness(t *testing.T) {
	for name, file := range productionFiles(t) {
		for _, decl := range file.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			for _, field := range function.Type.Params.List {
				if selector, ok := field.Type.(*ast.SelectorExpr); ok {
					if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "io" {
						t.Errorf("%s: %s takes an io.%s", name, function.Name.Name, selector.Sel.Name)
					}
				}
				for _, param := range field.Names {
					lower := strings.ToLower(param.Name)
					for _, word := range []string{"rand", "ikm", "ephemeral", "entropy"} {
						if strings.Contains(lower, word) {
							t.Errorf("%s: %s takes %s", name, function.Name.Name, param.Name)
						}
					}
					if strings.Contains(lower, "seed") && (function.Name.Name != "DeriveResultKey" || param.Name != "privateSeed") {
						t.Errorf("%s: %s takes %s", name, function.Name.Name, param.Name)
					}
				}
			}
		}
	}
}

// The derandomized sender and the gateway's side are the tests' alone: no
// name of theirs is in production code.
func TestSourceHasNoNameOfTheTestsSendingSide(t *testing.T) {
	for name := range productionFiles(t) {
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"mlkemtest", "Encapsulate768", "testSender", "testContext", "ikm_e", "SignFunc", "SealAnswer", "MakeSummary"} {
			if strings.Contains(string(source), word) {
				t.Errorf("%s names %q", name, word)
			}
		}
	}
}

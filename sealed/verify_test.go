package sealed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
)

const (
	issuer = "https://token.actions.githubusercontent.com"

	// workflows are those of the release pipeline's repository. The signed file of
	// testdata is an image list of the kind that the pipeline published
	// before the custody list, by another workflow.
	workflows       = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/"
	fixtureSigner   = workflows + "publish-trust-gcp.yml@refs/heads/main"
	custodySigner   = workflows + "custody-list-gcp.yml@refs/heads/main"
	fixtureLogTime  = 1795818814
	packagedRootSum = "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"
)

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTheModuleLeavesItsVerifierForTheSDK(t *testing.T) {
	registered := sigstorelink.Registered()
	if _, ok := registered.(*source); !ok {
		t.Fatalf("the registered verifier is %T", registered)
	}
	root, err := registered.Packaged()
	if err != nil || root == nil {
		t.Fatalf("the packaged root does not load: %v", err)
	}
}

// The packaged root is the file that README.md says it is.
func TestThePackagedRootIsTheOneInTheReadme(t *testing.T) {
	sum := sha256.Sum256(packagedRoot)
	if got := hex.EncodeToString(sum[:]); got != packagedRootSum || !strings.Contains(string(readFile(t, "README.md")), packagedRootSum) {
		t.Errorf("the packaged root has the SHA-256 %s", got)
	}
}

// A file that Sigstore's public instance signed for the release pipeline, and
// that anyone can look up in its log, verifies under the packaged root. This
// is the one test with the real authorities.
func TestARealSignedFile(t *testing.T) {
	artifact, bundle := readFile(t, "testdata/signed.json"), readFile(t, "testdata/signed.json.bundle")
	root, err := new(source).Packaged()
	if err != nil {
		t.Fatal(err)
	}
	if logTime, err := root.Verify(artifact, bundle, fixtureSigner, issuer); logTime != fixtureLogTime || err != nil {
		t.Fatalf("the file does not verify: %d, %v", logTime, err)
	}

	edited := func(change func(bundle, entry map[string]any)) []byte {
		var value map[string]any
		decoder := json.NewDecoder(bytes.NewReader(bundle))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
		change(value, value["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any))
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	otherRoot := rootOf(t, readSealingVectors(t).TrustedRootJSON)
	for _, test := range []struct {
		name             string
		root             sigstorelink.Root
		artifact, bundle []byte
		signer, issuer   string
	}{
		{"another file", root, append(bytes.Clone(artifact), ' '), bundle, fixtureSigner, issuer},
		{"another workflow", root, artifact, bundle, custodySigner, issuer},
		{"another branch", root, artifact, bundle, strings.Replace(fixtureSigner, "main", "other", 1), issuer},
		{"the start of the workflow's name", root, artifact, bundle, strings.TrimSuffix(fixtureSigner, "main"), issuer},
		{"another issuer", root, artifact, bundle, fixtureSigner, issuer + "/"},
		{"another root", otherRoot, artifact, bundle, fixtureSigner, issuer},
		{"a bundle that is not one", root, artifact, []byte("{}"), fixtureSigner, issuer},
		{"a bundle that is not JSON", root, artifact, bundle[1:], fixtureSigner, issuer},
		{"no bundle", root, artifact, nil, fixtureSigner, issuer},
		{"another log time", root, artifact, edited(func(_, entry map[string]any) { entry["integratedTime"] = "1795818815" }), fixtureSigner, issuer},
		{"no promise of the log", root, artifact, edited(func(_, entry map[string]any) { delete(entry, "inclusionPromise") }), fixtureSigner, issuer},
		{"no proof of the log", root, artifact, edited(func(_, entry map[string]any) { delete(entry, "inclusionProof") }), fixtureSigner, issuer},
		{"another place in the log", root, artifact, edited(func(_, entry map[string]any) { entry["inclusionProof"].(map[string]any)["logIndex"] = "1" }), fixtureSigner, issuer},
		{"no log entry", root, artifact, edited(func(value, _ map[string]any) {
			value["verificationMaterial"].(map[string]any)["tlogEntries"] = []any{}
		}), fixtureSigner, issuer},
		{"another signature", root, artifact, edited(func(value, _ map[string]any) {
			value["messageSignature"].(map[string]any)["signature"] = "MAYCAQECAQE="
		}), fixtureSigner, issuer},
	} {
		if logTime, err := test.root.Verify(test.artifact, test.bundle, test.signer, test.issuer); logTime != 0 || err == nil {
			t.Errorf("%s: verified, at %d", test.name, logTime)
		}
	}
}

// Whatever a bundle makes the library do, the program goes on.
func TestAPanicOfTheLibraryIsAnError(t *testing.T) {
	broken := &trustedRoot{}
	if _, err := broken.Verify(readFile(t, "testdata/signed.json"), readFile(t, "testdata/signed.json.bundle"), fixtureSigner, issuer); err == nil {
		t.Error("a root without a verifier verified a file")
	}
}

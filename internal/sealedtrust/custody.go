//go:build go1.26

package sealedtrust

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"strings"
)

// Who may sign a custody list, and the form of one. Compiled in, not an
// option.
const (
	custodySigner = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main"
	custodyIssuer = "https://token.actions.githubusercontent.com"

	custodySchema   = "tr.custody-accepted/1"
	custodyPlane    = "gcp"
	bundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

	maxListBytes           = 16 << 10
	maxBundleBytes         = 64 << 10
	maxListDigests         = 64
	maxListLifetimeSeconds = 15 * 86400
	maxListSkewSeconds     = 300
)

var (
	listForm   = rule{4, "invalid_custody_list"}
	bundleForm = rule{4, "invalid_custody_bundle"}
)

// signedList is what one trust host answered: a custody list and its bundle,
// as sent.
type signedList struct {
	raw, bundle []byte
}

// custodyList is a custody list: the image digests that a sealing key may
// come from, for a while.
type custodyList struct {
	issuedAt, expiresAt int64
	imageDigests        []string
	sha256              [sha256.Size]byte
}

// readCustodyList reads
// {"schema":"tr.custody-accepted/1","plane":"gcp","issued_at":..,"expires_at":..,"image_digests":[..]}:
// exactly these members, a lifetime of at most 15 days, and 1 to 64 digests,
// sorted, none twice.
func readCustodyList(raw []byte) (*custodyList, error) {
	object, err := listForm.object(raw, maxListBytes, "the custody list")
	if err != nil {
		return nil, err
	}
	if !exactly(object, "schema", "plane", "issued_at", "expires_at", "image_digests") {
		return nil, listForm.refuse("the custody list's fields")
	}
	if !isText(object["schema"], custodySchema) || !isText(object["plane"], custodyPlane) {
		return nil, listForm.refuse("the custody list's schema or plane")
	}
	list := &custodyList{sha256: sha256.Sum256(raw)}
	if list.issuedAt, err = listForm.integer(object["issued_at"], "issued_at"); err != nil {
		return nil, err
	}
	if list.expiresAt, err = listForm.integer(object["expires_at"], "expires_at"); err != nil {
		return nil, err
	}
	if lifetime := list.expiresAt - list.issuedAt; lifetime <= 0 || lifetime > maxListLifetimeSeconds {
		return nil, listForm.refuse("the custody list's lifetime")
	}
	digests, ok := asList(object["image_digests"])
	if !ok || len(digests) < 1 || len(digests) > maxListDigests {
		return nil, listForm.refuse("image_digests must hold 1 to 64 digests")
	}
	for _, item := range digests {
		digest, err := listForm.imageDigest(item, "an image digest")
		if err != nil {
			return nil, err
		}
		if n := len(list.imageDigests); n > 0 && strings.Compare(list.imageDigests[n-1], digest) >= 0 {
			return nil, listForm.refuse("image_digests must be sorted, without duplicates")
		}
		list.imageDigests = append(list.imageDigests, digest)
	}
	return list, nil
}

// checkClock applies check 4's rules on a list's times against the client's
// clock.
func (l *custodyList) checkClock(now int64) error {
	if now >= l.expiresAt {
		return refuse(4, "custody_list_expired", "the custody list has expired")
	}
	if l.issuedAt > now+maxListSkewSeconds {
		return refuse(4, "custody_list_future_clock", "the custody list was issued more than 5 minutes ahead of this clock")
	}
	return nil
}

// checkStanding applies check 4's rules on a list that no reading of the
// clock changes: issued no more than 5 minutes ahead of the log's time for
// its signature, and at least as new as the list the document names, with the
// same bytes at the same issue time.
func (l *custodyList) checkStanding(logTime int64, d document) error {
	if l.issuedAt > logTime+maxListSkewSeconds {
		return refuse(4, "custody_list_future_log_time", "the custody list was issued more than 5 minutes ahead of its log time")
	}
	if l.issuedAt < d.custodyIssuedAt {
		return refuse(4, "custody_list_older_than_document", "the custody list is older than the one the document names")
	}
	if l.issuedAt == d.custodyIssuedAt && l.sha256 != d.custodySHA256 {
		return refuse(4, "custody_list_hash_mismatch", "the custody list differs from the one the document names at its issued_at")
	}
	return nil
}

// same reports whether l and other are one list: the same bytes.
func (l *custodyList) same(other *custodyList) bool { return l.sha256 == other.sha256 }

// checkImage is check 5.
func (l *custodyList) checkImage(digest string) error {
	if !slices.Contains(l.imageDigests, digest) {
		return refuse(5, "image_digest_not_in_custody_list", "the token's image digest is not in the custody list")
	}
	return nil
}

// bundleLogTime checks the form of a Sigstore bundle and returns the time of
// its one log entry, which the log's signed promise has to vouch for: the
// bundle is a v0.3 one with a certificate, a message signature over a SHA-256
// digest, and exactly one entry with an inclusion promise.
func bundleLogTime(raw []byte) (int64, error) {
	object, err := bundleForm.object(raw, maxBundleBytes, "the custody bundle")
	if err != nil {
		return 0, err
	}
	material, materialOK := asObject(object["verificationMaterial"])
	signature, signatureOK := asObject(object["messageSignature"])
	_, certificateOK := asObject(material["certificate"])
	if !exactly(object, "mediaType", "verificationMaterial", "messageSignature") ||
		!isText(object["mediaType"], bundleMediaType) || !materialOK || !signatureOK || !certificateOK ||
		!onlyOf(material, "certificate", "tlogEntries", "timestampVerificationData") {
		return 0, bundleForm.refuse("expected a v0.3 certificate bundle")
	}
	digest, digestOK := asObject(signature["messageDigest"])
	if !onlyOf(signature, "messageDigest", "signature") || !digestOK || !isText(digest["algorithm"], "SHA2_256") {
		return 0, bundleForm.refuse("expected a SHA-256 message signature")
	}
	entries, _ := asList(material["tlogEntries"])
	if len(entries) != 1 {
		return 0, bundleForm.refuse("expected one log entry")
	}
	entry, ok := asObject(entries[0])
	if !ok {
		return 0, bundleForm.refuse("expected one log entry")
	}
	if _, ok := asObject(entry["inclusionPromise"]); !ok {
		return 0, bundleForm.refuse("missing signed log time")
	}
	// Protocol Buffers' JSON writes a 64-bit integer as a string, and
	// readers take a number too.
	text, isString := asText(entry["integratedTime"])
	if !isString {
		text = string(bytes.TrimSpace(entry["integratedTime"]))
	}
	logTime, ok := parseInteger(text)
	if !ok || strings.HasPrefix(text, "0") {
		return 0, bundleForm.refuse("missing signed log time")
	}
	return logTime, nil
}

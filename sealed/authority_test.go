package sealed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
	"github.com/Lore-Hex/trusted-router-go/internal/sealedtrust"
)

// authority is a Sigstore of the test's own: a certificate authority, a
// certificate transparency log, and a transparency log of one entry.
type authority struct {
	t              *testing.T
	ca, ct, log    *ecdsa.PrivateKey
	caCertificate  *x509.Certificate
	trustedRootRaw []byte
}

type object = map[string]any

func newAuthority(t *testing.T) *authority {
	t.Helper()
	a := &authority{t: t, ca: newKey(t), ct: newKey(t), log: newKey(t)}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test", Organization: []string{"Test"}},
		NotBefore: time.Unix(946684800, 0), NotAfter: time.Unix(4070908800, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &a.ca.PublicKey, a.ca)
	if err != nil {
		t.Fatal(err)
	}
	if a.caCertificate, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	log := func(key *ecdsa.PrivateKey) object {
		public := publicDER(t, key)
		id := sha256.Sum256(public)
		return object{
			"baseUrl": "https://log.example.invalid", "hashAlgorithm": "SHA2_256", "logId": object{"keyId": id[:]},
			"publicKey": object{"rawBytes": public, "keyDetails": "PKIX_ECDSA_P256_SHA_256", "validFor": object{"start": "2000-01-01T00:00:00Z"}},
		}
	}
	a.trustedRootRaw = encoded(t, object{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"certificateAuthorities": []any{object{
			"subject":   object{"organization": "Test", "commonName": "Test"},
			"certChain": object{"certificates": []any{object{"rawBytes": der}}},
			"validFor":  object{"start": "2000-01-01T00:00:00Z"},
		}},
		"tlogs":  []any{log(a.log)},
		"ctlogs": []any{log(a.ct)},
	})
	return a
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicDER(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedBy(t *testing.T, key *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// signing is what one signature is made with. The zero value of a member is
// what the release pipeline's own would have.
type signing struct {
	signer, issuer string
	logTime        int64
	// certifiedAt is the middle of the certificate's two minutes; 0 is
	// logTime.
	certifiedAt int64
	// ctLog signs the certificate's timestamp; nil is the authority's log.
	ctLog *ecdsa.PrivateKey
	// noTimestamp leaves the timestamp out.
	noTimestamp bool
	// entry changes the log's entry once it is signed.
	entry func(entry object)
}

// certificate is the short-lived one of a signature. The certificate
// transparency log signs it as it is before its timestamp is added.
func (a *authority) certificate(key *ecdsa.PrivateKey, s signing) *x509.Certificate {
	a.t.Helper()
	name, err := url.Parse(s.signer)
	if err != nil {
		a.t.Fatal(err)
	}
	at := time.Unix(s.certifiedAt, 0)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true, URIs: []*url.URL{name},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, Value: []byte(s.issuer)}},
	}
	create := func() *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, a.caCertificate, &key.PublicKey, a.ca)
		if err != nil {
			a.t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			a.t.Fatal(err)
		}
		return certificate
	}
	certificate := create()
	if s.noTimestamp {
		return certificate
	}
	tbs := certificate.RawTBSCertificate
	issuerID, logID := sha256.Sum256(publicDER(a.t, a.ca)), sha256.Sum256(publicDER(a.t, a.ct))
	at8 := binary.BigEndian.AppendUint64(nil, uint64(at.UnixMilli()))
	toSign := slices.Concat([]byte{0, 0}, at8, []byte{0, 1}, issuerID[:], []byte{byte(len(tbs) >> 16), byte(len(tbs) >> 8), byte(len(tbs))}, tbs, []byte{0, 0})
	signature := signedBy(a.t, s.ctLog, toSign)
	prefixed := func(data []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	}
	list, err := asn1.Marshal(prefixed(prefixed(slices.Concat([]byte{0}, logID[:], at8, []byte{0, 0, 4, 3}, prefixed(signature)))))
	if err != nil {
		a.t.Fatal(err)
	}
	template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: list})
	return create()
}

// sign makes the bundle of an artifact.
func (a *authority) sign(artifact []byte, s signing) []byte {
	a.t.Helper()
	if s.signer == "" {
		s.signer = custodySigner
	}
	if s.issuer == "" {
		s.issuer = issuer
	}
	if s.certifiedAt == 0 {
		s.certifiedAt = s.logTime
	}
	if s.ctLog == nil {
		s.ctLog = a.ct
	}
	key := newKey(a.t)
	certificate := a.certificate(key, s)
	digest := sha256.Sum256(artifact)
	signature := signedBy(a.t, key, artifact)
	body := encoded(a.t, object{
		"kind": "hashedrekord", "apiVersion": "0.0.1",
		"spec": object{
			"signature": object{"content": signature, "publicKey": object{
				"content": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}),
			}},
			"data": object{"hash": object{"algorithm": "sha256", "value": hex.EncodeToString(digest[:])}},
		},
	})
	logID, leaf := sha256.Sum256(publicDER(a.t, a.log)), sha256.Sum256(append([]byte{0}, body...))
	note := "log.example.invalid - 1\n1\n" + base64.StdEncoding.EncodeToString(leaf[:]) + "\n"
	checkpoint := note + "\n— log.example.invalid " + base64.StdEncoding.EncodeToString(append(bytes.Clone(logID[:4]), signedBy(a.t, a.log, []byte(note))...)) + "\n"
	promise := signedBy(a.t, a.log, encoded(a.t, object{"body": body, "integratedTime": s.logTime, "logID": hex.EncodeToString(logID[:]), "logIndex": 0}))
	entry := object{
		"logIndex": "0", "logId": object{"keyId": logID[:]}, "kindVersion": object{"kind": "hashedrekord", "version": "0.0.1"},
		"integratedTime":    big.NewInt(s.logTime).String(),
		"inclusionPromise":  object{"signedEntryTimestamp": promise},
		"inclusionProof":    object{"logIndex": "0", "rootHash": leaf[:], "treeSize": "1", "hashes": []any{}, "checkpoint": object{"envelope": checkpoint}},
		"canonicalizedBody": body,
	}
	if s.entry != nil {
		s.entry(entry)
	}
	return encoded(a.t, object{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": object{
			"certificate": object{"rawBytes": certificate.Raw}, "tlogEntries": []any{entry},
		},
		"messageSignature": object{"messageDigest": object{"algorithm": "SHA2_256", "digest": digest[:]}, "signature": signature},
	})
}

// Every rule of Sigstore's that the custody list rests on, each broken alone.
func TestEachRuleOfSigstoreAlone(t *testing.T) {
	a := newAuthority(t)
	root := rootOf(t, string(a.trustedRootRaw))
	artifact := []byte(`{"a":1}`)
	const at = 1_801_100_000
	proof := func(change func(proof object)) func(object) {
		return func(entry object) { change(entry["inclusionProof"].(object)) }
	}
	for _, test := range []struct {
		name  string
		with  signing
		holds bool
	}{
		{"nothing", signing{}, true},
		{"the certificate's last minute", signing{certifiedAt: at - 60}, true},
		{"a certificate that had ended at the log's time", signing{certifiedAt: at - 61}, false},
		{"a certificate that had not begun at the log's time", signing{certifiedAt: at + 61}, false},
		{"another workflow", signing{signer: fixtureSigner}, false},
		{"another repository", signing{signer: "https://github.com/another/repository/.github/workflows/custody-list-gcp.yml@refs/heads/main"}, false},
		{"another branch", signing{signer: custodySigner + "2"}, false},
		{"another issuer", signing{issuer: issuer + "/"}, false},
		{"a certificate that no log has seen", signing{noTimestamp: true}, false},
		{"a certificate that another log has seen", signing{ctLog: newKey(t)}, false},
		{"a log time that was not promised", signing{entry: func(entry object) { entry["integratedTime"] = "1801100001" }}, false},
		{"no promise", signing{entry: func(entry object) { delete(entry, "inclusionPromise") }}, false},
		{"another promise", signing{entry: func(entry object) { entry["inclusionPromise"] = object{"signedEntryTimestamp": []byte{1}} }}, false},
		{"no proof", signing{entry: func(entry object) { delete(entry, "inclusionProof") }}, false},
		{"a proof of another tree", signing{entry: proof(func(proof object) { proof["rootHash"] = make([]byte, 32) })}, false},
		{"a proof without a checkpoint", signing{entry: proof(func(proof object) { delete(proof, "checkpoint") })}, false},
		{"a checkpoint that the log did not sign", signing{entry: proof(func(proof object) {
			checkpoint := proof["checkpoint"].(object)
			checkpoint["envelope"] = "2" + checkpoint["envelope"].(string)
		})}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.with.logTime = at
			logTime, err := root.Verify(artifact, a.sign(artifact, test.with), custodySigner, issuer)
			if test.holds && (logTime != at || err != nil) || !test.holds && (logTime != 0 || err == nil) {
				t.Errorf("the bundle verified at %d, %v", logTime, err)
			}
		})
	}
	// Another authority's signature, and one of another file.
	if _, err := root.Verify(artifact, newAuthority(t).sign(artifact, signing{logTime: at}), custodySigner, issuer); err == nil {
		t.Error("another authority's certificate verified")
	}
	if _, err := root.Verify([]byte(`{"a":2}`), a.sign(artifact, signing{logTime: at}), custodySigner, issuer); err == nil {
		t.Error("another file verified")
	}
}

// The whole check on lists that this test signs: the newest of two hosts, each
// with its own bundle, and never an older one again.
func TestTheNewestSignedListIsUsed(t *testing.T) {
	a, vectors := newAuthority(t), readSealingVectors(t)
	list := func(issuedAt int64) (raw, bundle string) {
		var value object
		if err := json.Unmarshal([]byte(vectors.Valid.CustodyListJSON), &value); err != nil {
			t.Fatal(err)
		}
		value["issued_at"], value["expires_at"] = issuedAt, issuedAt+86400
		artifact := encoded(t, value)
		return string(artifact), string(a.sign(artifact, signing{logTime: issuedAt + 30}))
	}
	older, olderBundle := list(vectors.Now - 3500)
	newer, newerBundle := list(vectors.Now - 60)
	served := pages{sealedtrust.KeySetURL: vectors.JWKSJSON}
	serve := func(host, list, bundle string) {
		served[host+listPath], served[host+listPath+".bundle"] = list, bundle
	}
	checker := sealedtrust.New(sealedtrust.Config{Source: rootOf(t, string(a.trustedRootRaw)), Transport: served.transport})
	now := time.Unix(vectors.Now, 0)
	check := func() (*sealedtrust.Key, error) {
		return checker.Check(context.Background(), []byte(vectors.Valid.AnswerJSON), now, []string{sealedfmt.SuiteXWing})
	}
	refused := func(err error, reason string) {
		t.Helper()
		var refusal *sealedtrust.Refusal
		if !errors.As(err, &refusal) || refusal.Step != 4 || refusal.Reason != reason {
			t.Errorf("got %v, want %s", err, reason)
		}
	}
	serve(primaryHost, older, newerBundle)
	serve(mirrorHost, newer, olderBundle)
	_, err := check()
	refused(err, "custody_signature_invalid")

	serve(primaryHost, older, olderBundle)
	first, err := check()
	if err != nil || string(first.Evidence.CustodyList) != older {
		t.Fatalf("the check used another list: %v", err)
	}
	serve(mirrorHost, newer, newerBundle)
	second, err := check()
	if err != nil || string(second.Evidence.CustodyList) != newer || string(second.Evidence.CustodyBundle) != newerBundle {
		t.Fatalf("the check used another list: %v", err)
	}
	seal := func(key *sealedtrust.Key) error {
		return checker.Decide(context.Background(), key, func() time.Time { return now }, func() error { return nil })
	}
	refused(seal(first), "custody_list_superseded")
	if err := seal(second); err != nil {
		t.Error(err)
	}
	serve(mirrorHost, older, olderBundle)
	_, err = check()
	refused(err, "custody_list_rollback")
}

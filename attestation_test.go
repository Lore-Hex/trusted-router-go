package trustedrouter

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyGatewayAttestationGoldenJWT(t *testing.T) {
	fixture := newAttestationFixture(t)
	token := fixture.mint(t, fixture.claims(nil))

	got, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
		Policy:     fixture.policy,
		NonceHex:   fixture.nonce,
		TLSCertDER: fixture.certDER,
		JWKS:       fixture.jwks,
	})
	if err != nil {
		t.Fatalf("VerifyGatewayAttestation returned error: %v", err)
	}
	if got.CertSHA256 != fixture.certSHA {
		t.Fatalf("CertSHA256 = %q, want %q", got.CertSHA256, fixture.certSHA)
	}
	if got.ImageDigest != fixture.imageDigest {
		t.Fatalf("ImageDigest = %q, want %q", got.ImageDigest, fixture.imageDigest)
	}
	if got.ImageReference != fixture.imageReference {
		t.Fatalf("ImageReference = %q, want %q", got.ImageReference, fixture.imageReference)
	}
	if got.Nonce == nil || *got.Nonce != fixture.nonce {
		t.Fatalf("Nonce = %#v, want %q", got.Nonce, fixture.nonce)
	}
	if got.ExpiresAt == nil || *got.ExpiresAt <= int(time.Now().Unix()) {
		t.Fatalf("ExpiresAt = %#v, want future exp", got.ExpiresAt)
	}
	if got.Issuer == nil || *got.Issuer != GCPIssuer {
		t.Fatalf("Issuer = %#v, want %q", got.Issuer, GCPIssuer)
	}
	if got.Audience != defaultAttestationAudience {
		t.Fatalf("Audience = %q, want %q", got.Audience, defaultAttestationAudience)
	}
	if got.RawClaims["submods"] == nil {
		t.Fatalf("RawClaims missing submods: %#v", got.RawClaims)
	}
	if summary := got.AsMap(); summary["cert_sha256"] != fixture.certSHA || summary["nonce"] != fixture.nonce {
		t.Fatalf("AsMap() = %#v", summary)
	}
}

func TestVerifyGatewayAttestationCertInNonces(t *testing.T) {
	fixture := newAttestationFixture(t)
	claims := fixture.claims(nil)
	delete(claims, "tls_cert_sha256")
	claims["eat_nonce"] = []string{fixture.nonce, fixture.certSHA}
	token := fixture.mint(t, claims)

	got, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
		Policy:     fixture.policy,
		NonceHex:   fixture.nonce,
		TLSCertDER: fixture.certDER,
		JWKS:       fixture.jwks,
	})
	if err != nil {
		t.Fatalf("VerifyGatewayAttestation returned error: %v", err)
	}
	if got.CertSHA256 != fixture.certSHA {
		t.Fatalf("CertSHA256 = %q, want %q", got.CertSHA256, fixture.certSHA)
	}
}

func realisticReceiptKeyEatNonce(commitmentHex string) []string {
	return []string{
		strings.Repeat("a", 64),
		strings.Repeat("b", 64),
		commitmentHex,
		"rkv1" + commitmentHex,
	}
}

func TestVerifyReceiptKeyAttestationRequiresLabelledEatNonceWithoutChannelBinding(t *testing.T) {
	fixture := newAttestationFixture(t)
	commitment := strings.Repeat("c3", sha256.Size)
	labelled := "rkv1" + commitment

	cases := []struct {
		name   string
		nonces []string
	}{
		{
			name:   "realistic_last",
			nonces: realisticReceiptKeyEatNonce(commitment),
		},
		{
			name:   "labelled_first",
			nonces: []string{labelled, strings.Repeat("a", 64), strings.Repeat("b", 64), commitment},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := fixture.claims(map[string]any{
				"eat_nonce":       tc.nonces,
				"tls_cert_sha256": nil,
			})
			token := fixture.mint(t, claims)

			err := VerifyReceiptKeyAttestation(context.Background(), token, VerifyReceiptKeyAttestationOptions{
				Policy:           fixture.policy,
				KeyCommitmentHex: commitment,
				JWKS:             fixture.jwks,
			})
			if err != nil {
				t.Fatalf("VerifyReceiptKeyAttestation returned error: %v", err)
			}

			_, err = VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
				Policy:   fixture.policy,
				NonceHex: commitment,
				JWKS:     fixture.jwks,
			})
			if err == nil || !strings.Contains(err.Error(), "TLS cert") {
				t.Fatalf("live-channel verification error = %v, want TLS cert binding failure", err)
			}
		})
	}
}

func TestVerifyReceiptKeyAttestationRejectsWrongCommitment(t *testing.T) {
	fixture := newAttestationFixture(t)
	claims := fixture.claims(map[string]any{
		"eat_nonce":       realisticReceiptKeyEatNonce(strings.Repeat("c", 64)),
		"tls_cert_sha256": nil,
	})
	token := fixture.mint(t, claims)

	err := VerifyReceiptKeyAttestation(context.Background(), token, VerifyReceiptKeyAttestationOptions{
		Policy:           fixture.policy,
		KeyCommitmentHex: strings.Repeat("d", 64),
		JWKS:             fixture.jwks,
	})
	var attErr *AttestationVerificationError
	if !errors.As(err, &attErr) || err.Error() != "labelled receipt-key entry not present in JWT eat_nonce" {
		t.Fatalf("VerifyReceiptKeyAttestation error = %T (%v), want labelled-entry AttestationVerificationError", err, err)
	}
}

func TestVerifyReceiptKeyAttestationLabelledEatNonceAccepted(t *testing.T) {
	fixture := newAttestationFixture(t)
	commitment := "0123456789abcdef" + strings.Repeat("a5", 24)
	labelled := "rkv1" + commitment
	otherLabelled := "rkv1" + strings.Repeat("f", 64)
	hash1 := strings.Repeat("1", 64)
	hash2 := strings.Repeat("2", 64)
	// among returns `length` distinct 64-hex entries with the labelled entry
	// standing at `place`.
	among := func(length, place int) []string {
		entries := make([]string, length)
		for i := range entries {
			entries[i] = fmt.Sprintf("%064x", i+1)
		}
		entries[place] = labelled
		return entries
	}

	cases := []struct {
		name   string
		nonces any
	}{
		{name: "labelled_last_realistic", nonces: []string{hash1, hash2, commitment, labelled}},
		{name: "labelled_first", nonces: []string{labelled, hash1, hash2, commitment}},
		{name: "labelled_alone", nonces: []string{labelled}},
		// Neither the entry's place nor the list's length is part of the rule.
		{name: "labelled_in_the_middle_of_three", nonces: []string{hash1, labelled, hash2}},
		{name: "labelled_first_of_two", nonces: among(2, 0)},
		{name: "labelled_last_of_two", nonces: among(2, 1)},
		{name: "labelled_first_of_five", nonces: among(5, 0)},
		{name: "labelled_second_of_five", nonces: among(5, 1)},
		{name: "labelled_third_of_five", nonces: among(5, 2)},
		{name: "labelled_fourth_of_five", nonces: among(5, 3)},
		{name: "labelled_last_of_five", nonces: among(5, 4)},
		{name: "labelled_first_of_forty", nonces: among(40, 0)},
		{name: "labelled_twentieth_of_forty", nonces: among(40, 19)},
		{name: "labelled_last_of_forty", nonces: among(40, 39)},
		{name: "labelled_twice", nonces: []string{labelled, labelled}},
		// Another entry that carries the label, for another key or malformed,
		// takes nothing away from the exact one.
		{name: "another_keys_labelled_entry_after", nonces: []string{labelled, otherLabelled}},
		{name: "another_keys_labelled_entry_before", nonces: []string{otherLabelled, labelled}},
		{name: "malformed_labelled_entries_around", nonces: []string{"rkv1", "RKV1" + commitment, labelled, labelled + "0", " " + labelled}},
		// An element that is not a string is passed over, wherever it stands.
		{name: "null_before", nonces: []any{nil, labelled}},
		{name: "null_after", nonces: []any{labelled, nil}},
		{name: "number_before", nonces: []any{7, labelled}},
		{name: "true_after", nonces: []any{labelled, true}},
		{name: "every_other_type_around", nonces: []any{nil, 7, 1.5, true, map[string]any{"a": labelled}, labelled, []any{"x"}, false, nil}},
		{name: "nested_labelled_entry_beside_a_direct_one", nonces: []any{[]any{labelled}, labelled}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := fixture.mint(t, fixture.claims(map[string]any{
				"eat_nonce":       tc.nonces,
				"tls_cert_sha256": nil,
			}))
			err := VerifyReceiptKeyAttestation(context.Background(), token, VerifyReceiptKeyAttestationOptions{
				Policy:           fixture.policy,
				KeyCommitmentHex: commitment,
				JWKS:             fixture.jwks,
			})
			if err != nil {
				t.Fatalf("%s: VerifyReceiptKeyAttestation returned unexpected error: %v", tc.name, err)
			}
		})
	}
}

func TestVerifyReceiptKeyAttestationLabelledEatNonceRejected(t *testing.T) {
	const wantErr = "labelled receipt-key entry not present in JWT eat_nonce"
	fixture := newAttestationFixture(t)
	commitment := "0123456789abcdef" + strings.Repeat("a5", 24)
	otherCommitment := strings.Repeat("f", 64)
	labelled := "rkv1" + commitment
	hash1 := strings.Repeat("1", 64)
	hash2 := strings.Repeat("2", 64)

	cases := []struct {
		name   string
		mutate func(claims map[string]any)
	}{
		{
			name:   "bare_only_position_0",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{commitment, hash1, hash2} },
		},
		{
			name:   "bare_only_position_1",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, commitment, hash2} },
		},
		{
			name:   "bare_only_position_2",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment} },
		},
		{
			name:   "uppercase_label",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, "RKV1" + commitment} },
		},
		{
			name: "uppercase_hex",
			mutate: func(c map[string]any) {
				c["eat_nonce"] = []any{hash1, hash2, commitment, "rkv1" + strings.ToUpper(commitment)}
			},
		},
		{
			name:   "leading_space",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, " " + labelled} },
		},
		{
			name:   "trailing_space",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, labelled + " "} },
		},
		{
			name:   "trailing_newline",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, labelled + "\n"} },
		},
		{
			name:   "trailing_tab",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, labelled + "\t"} },
		},
		{
			name:   "extra_trailing_hex_char",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, labelled + "0"} },
		},
		{
			name:   "missing_last_char",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, labelled[:len(labelled)-1]} },
		},
		{
			name:   "label_alone",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, "rkv1"} },
		},
		{
			name:   "wrong_version_rkv2",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, "rkv2" + commitment} },
		},
		{
			name:   "prefixed_xrkv1",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, "x" + labelled} },
		},
		{
			name:   "nested_array",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment, []any{labelled}} },
		},
		{
			name: "nested_object_in_array",
			mutate: func(c map[string]any) {
				c["eat_nonce"] = []any{hash1, hash2, commitment, map[string]any{"entry": labelled}}
			},
		},
		{
			name:   "lone_string_equal_to_entry",
			mutate: func(c map[string]any) { c["eat_nonce"] = labelled },
		},
		{
			name: "only_in_nonces_claim",
			mutate: func(c map[string]any) {
				delete(c, "eat_nonce")
				c["nonces"] = []any{hash1, hash2, commitment, labelled}
			},
		},
		{
			name: "only_in_nonce_claim",
			mutate: func(c map[string]any) {
				delete(c, "eat_nonce")
				c["nonce"] = []any{hash1, hash2, commitment, labelled}
			},
		},
		{
			name: "only_in_submods_container_eat_nonce",
			mutate: func(c map[string]any) {
				delete(c, "eat_nonce")
				c["submods"] = map[string]any{
					"container": map[string]any{
						"image_digest":    fixture.imageDigest,
						"image_reference": fixture.imageReference,
						"eat_nonce":       []any{hash1, hash2, commitment, labelled},
					},
				}
			},
		},
		{
			name:   "eat_nonce_missing",
			mutate: func(c map[string]any) { delete(c, "eat_nonce") },
		},
		{
			name:   "eat_nonce_null",
			mutate: func(c map[string]any) { c["eat_nonce"] = nil },
		},
		{
			name:   "eat_nonce_number",
			mutate: func(c map[string]any) { c["eat_nonce"] = 42 },
		},
		{
			name:   "eat_nonce_object",
			mutate: func(c map[string]any) { c["eat_nonce"] = map[string]any{"0": labelled} },
		},
		{
			name:   "eat_nonce_object_keyed_by_the_entry",
			mutate: func(c map[string]any) { c["eat_nonce"] = map[string]any{labelled: true} },
		},
		{
			name:   "eat_nonce_object_keyed_by_and_holding_the_entry",
			mutate: func(c map[string]any) { c["eat_nonce"] = map[string]any{labelled: labelled} },
		},
		{
			name:   "eat_nonce_object_holding_a_list_with_the_entry",
			mutate: func(c map[string]any) { c["eat_nonce"] = map[string]any{"values": []any{labelled}} },
		},
		{
			name: "object_keyed_by_the_entry_in_array",
			mutate: func(c map[string]any) {
				c["eat_nonce"] = []any{hash1, hash2, commitment, map[string]any{labelled: true}}
			},
		},
		{
			name: "object_keyed_by_and_holding_the_entry_in_array",
			mutate: func(c map[string]any) {
				c["eat_nonce"] = []any{hash1, map[string]any{labelled: labelled}}
			},
		},
		{
			name:   "lone_string_of_entries_separated_by_commas",
			mutate: func(c map[string]any) { c["eat_nonce"] = hash1 + "," + labelled },
		},
		{
			name:   "lone_string_of_entries_separated_by_spaces",
			mutate: func(c map[string]any) { c["eat_nonce"] = hash1 + " " + labelled },
		},
		{
			name:   "lone_string_holding_the_json_text_of_a_list",
			mutate: func(c map[string]any) { c["eat_nonce"] = `["` + labelled + `"]` },
		},
		{
			name:   "eat_nonce_numbers_and_booleans",
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{1, 2, true, false} },
		},
		{
			name: "different_labelled_beside_right_bare",
			mutate: func(c map[string]any) {
				c["eat_nonce"] = []any{hash1, hash2, commitment, "rkv1" + otherCommitment}
			},
		},
	}

	// Bare hex is never enough: alone, or in a list of any length, at any
	// place in it.
	for length := 1; length <= 5; length++ {
		for place := 0; place < length; place++ {
			entries := make([]any, length)
			for i := range entries {
				entries[i] = fmt.Sprintf("%064x", i+1)
			}
			entries[place] = commitment
			cases = append(cases, struct {
				name   string
				mutate func(claims map[string]any)
			}{
				name:   fmt.Sprintf("bare_only_place_%d_of_%d", place+1, length),
				mutate: func(c map[string]any) { c["eat_nonce"] = entries },
			})
		}
	}
	// The same holds for any other single thing the list might hold.
	for name, only := range map[string]any{
		"only_the_label":                    "rkv1",
		"only_another_keys_labelled_entry":  "rkv1" + otherCommitment,
		"only_the_entry_in_capitals":        strings.ToUpper(labelled),
		"only_the_entry_inside_a_list":      []any{labelled},
		"only_the_entry_as_an_objects_name": map[string]any{labelled: true},
		"only_null":                         nil,
	} {
		cases = append(cases, struct {
			name   string
			mutate func(claims map[string]any)
		}{
			name:   name,
			mutate: func(c map[string]any) { c["eat_nonce"] = []any{only} },
		})
	}
	cases = append(cases, struct {
		name   string
		mutate func(claims map[string]any)
	}{
		name:   "empty_list",
		mutate: func(c map[string]any) { c["eat_nonce"] = []any{} },
	})
	// The labelled entry counts only as a direct element of the top-level
	// eat_nonce list. Anywhere else in the token it is not looked for,
	// whatever that list holds and whether or not it is there at all.
	elsewhere := map[string]func(c map[string]any){
		"nonces_list":           func(c map[string]any) { c["nonces"] = []any{labelled} },
		"nonces_string":         func(c map[string]any) { c["nonces"] = labelled },
		"nonce_list":            func(c map[string]any) { c["nonce"] = []any{labelled} },
		"nonce_string":          func(c map[string]any) { c["nonce"] = labelled },
		"eat_nonces_list":       func(c map[string]any) { c["eat_nonces"] = []any{labelled} },
		"upper_case_claim_name": func(c map[string]any) { c["EAT_NONCE"] = []any{labelled} },
		"mixed_case_claim_name": func(c map[string]any) { c["Eat_Nonce"] = []any{labelled} },
		"submods": func(c map[string]any) {
			c["submods"] = map[string]any{
				"eat_nonce": []any{labelled},
				"container": map[string]any{
					"image_digest":    fixture.imageDigest,
					"image_reference": fixture.imageReference,
				},
			}
		},
		"submods_container": func(c map[string]any) {
			c["submods"] = map[string]any{
				"container": map[string]any{
					"image_digest":    fixture.imageDigest,
					"image_reference": fixture.imageReference,
					"eat_nonce":       []any{labelled},
				},
			}
		},
	}
	topLevel := map[string]func(c map[string]any){
		"eat_nonce_absent":         func(c map[string]any) { delete(c, "eat_nonce") },
		"eat_nonce_null":           func(c map[string]any) { c["eat_nonce"] = nil },
		"eat_nonce_empty":          func(c map[string]any) { c["eat_nonce"] = []any{} },
		"eat_nonce_only_bare_hex":  func(c map[string]any) { c["eat_nonce"] = []any{commitment} },
		"eat_nonce_bare_hex_last":  func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2, commitment} },
		"eat_nonce_other_entries":  func(c map[string]any) { c["eat_nonce"] = []any{hash1, hash2} },
		"eat_nonce_another_string": func(c map[string]any) { c["eat_nonce"] = commitment },
	}
	for place, put := range elsewhere {
		for shape, set := range topLevel {
			cases = append(cases, struct {
				name   string
				mutate func(claims map[string]any)
			}{
				name: "only_in_" + place + "_with_" + shape,
				mutate: func(c map[string]any) {
					set(c)
					put(c)
				},
			})
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := fixture.claims(map[string]any{"tls_cert_sha256": nil})
			tc.mutate(claims)
			token := fixture.mint(t, claims)

			err := VerifyReceiptKeyAttestation(context.Background(), token, VerifyReceiptKeyAttestationOptions{
				Policy:           fixture.policy,
				KeyCommitmentHex: commitment,
				JWKS:             fixture.jwks,
			})
			var attErr *AttestationVerificationError
			if !errors.As(err, &attErr) {
				t.Fatalf("%s: error = %T (%v), want *AttestationVerificationError", tc.name, err, err)
			}
			if err.Error() != wantErr {
				t.Fatalf("%s: error = %q, want %q", tc.name, err.Error(), wantErr)
			}
		})
	}
}

func TestVerifyGatewayAttestationReadsNoncesClaimWhenEatNonceHasNoEntries(t *testing.T) {
	// Live verification keeps its older reading, which the receipt-key rule
	// does not share: the caller's nonce is looked for in eat_nonce and, only
	// when eat_nonce yields no entries, in nonces.
	fixture := newAttestationFixture(t)
	verify := func(overrides map[string]any) error {
		token := fixture.mint(t, fixture.claims(overrides))
		_, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
			Policy:     fixture.policy,
			NonceHex:   fixture.nonce,
			TLSCertDER: fixture.certDER,
			JWKS:       fixture.jwks,
		})
		return err
	}
	if err := verify(nil); err != nil {
		t.Fatalf("control: eat_nonce holding the nonce returned error: %v", err)
	}
	accepted := map[string]map[string]any{
		"nonces_only":             {"eat_nonce": nil, "nonces": []string{fixture.nonce}},
		"empty_eat_nonce":         {"eat_nonce": []string{}, "nonces": []string{fixture.nonce}},
		"empty_string_eat_nonce":  {"eat_nonce": "", "nonces": []string{fixture.nonce}},
		"nonces_as_a_lone_string": {"eat_nonce": nil, "nonces": fixture.nonce},
		"nonces_among_others":     {"eat_nonce": nil, "nonces": []string{"other", fixture.nonce}},
	}
	for name, overrides := range accepted {
		if err := verify(overrides); err != nil {
			t.Fatalf("%s: VerifyGatewayAttestation returned error: %v", name, err)
		}
	}
	refused := map[string]struct {
		overrides map[string]any
		wantError string
	}{
		// eat_nonce has an entry, so nonces is not read.
		"eat_nonce_has_another_entry": {
			overrides: map[string]any{"eat_nonce": []string{"other"}, "nonces": []string{fixture.nonce}},
			wantError: "nonce 'abc123nonce' not present in JWT nonces ['other']",
		},
		"neither_claim_holds_the_nonce": {
			overrides: map[string]any{"eat_nonce": nil, "nonces": []string{"other"}},
			wantError: "nonce 'abc123nonce' not present in JWT nonces ['other']",
		},
		"neither_claim_is_present": {
			overrides: map[string]any{"eat_nonce": nil},
			wantError: "nonce 'abc123nonce' not present in JWT nonces []",
		},
	}
	for name, tc := range refused {
		err := verify(tc.overrides)
		var attErr *AttestationVerificationError
		if !errors.As(err, &attErr) {
			t.Fatalf("%s: error = %T (%v), want *AttestationVerificationError", name, err, err)
		}
		if err.Error() != tc.wantError {
			t.Fatalf("%s: error = %q, want %q", name, err.Error(), tc.wantError)
		}
	}
}

func TestVerifyReceiptKeyAttestationAppliesEverySharedCheck(t *testing.T) {
	// The labelled entry is one requirement among the token's others. A
	// correctly signed token that carries the right entry is still refused
	// when a check it shares with live verification fails, and with that
	// check's own message. Each of those checks is made before the
	// commitment's form is judged, so a malformed commitment changes none of
	// the messages.
	fixture := newAttestationFixture(t)
	commitment := "0123456789abcdef" + strings.Repeat("a5", 24)
	labelled := "rkv1" + commitment
	mint := func(overrides map[string]any) []byte {
		claims := fixture.claims(map[string]any{
			"eat_nonce":       []string{strings.Repeat("1", 64), strings.Repeat("2", 64), commitment, labelled},
			"tls_cert_sha256": nil,
		})
		for key, value := range overrides {
			claims[key] = value
		}
		return fixture.mint(t, claims)
	}
	withPolicy := func(change func(*AttestationPolicy)) AttestationPolicy {
		policy := fixture.policy
		change(&policy)
		return policy
	}
	verify := func(token []byte, policy AttestationPolicy, keyCommitment string) error {
		return VerifyReceiptKeyAttestation(context.Background(), token, VerifyReceiptKeyAttestationOptions{
			Policy:           policy,
			KeyCommitmentHex: keyCommitment,
			JWKS:             fixture.jwks,
		})
	}
	good := mint(nil)
	if err := verify(good, fixture.policy, commitment); err != nil {
		t.Fatalf("control: the unchanged token returned error: %v", err)
	}
	malformed := map[string]string{
		"upper_case":   strings.ToUpper(commitment),
		"one_too_long": commitment + "0",
		"empty":        "",
	}
	for form, keyCommitment := range malformed {
		err := verify(good, fixture.policy, keyCommitment)
		if err == nil || err.Error() != "receipt-key commitment must be 64 lowercase hex characters" {
			t.Fatalf("control: a commitment that is %s, with the unchanged token: error = %v, want the refusal of its form", form, err)
		}
	}
	forms := map[string]string{"well_formed": commitment}
	for form, keyCommitment := range malformed {
		forms[form] = keyCommitment
	}

	cases := []struct {
		name   string
		token  []byte
		policy AttestationPolicy
		// The whole message, or its start where the rest holds a time or the
		// underlying error.
		wantError string
	}{
		{
			name:      "bad_signature",
			token:     corruptJWTSignature(t, good),
			policy:    fixture.policy,
			wantError: "JWT signature verification failed",
		},
		{
			name:      "wrong_issuer",
			token:     mint(map[string]any{"iss": "https://example.invalid"}),
			policy:    fixture.policy,
			wantError: "unexpected issuer 'https://example.invalid'; expected https://confidentialcomputing.googleapis.com",
		},
		{
			name:      "no_issuer",
			token:     mint(map[string]any{"iss": nil}),
			policy:    fixture.policy,
			wantError: "unexpected issuer ",
		},
		{
			name:      "expired",
			token:     mint(map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}),
			policy:    fixture.policy,
			wantError: "JWT expired at ",
		},
		{
			name:      "missing_expiration",
			token:     mint(map[string]any{"exp": nil}),
			policy:    fixture.policy,
			wantError: "JWT is missing a valid expiration",
		},
		{
			name:      "debug_enabled",
			token:     mint(map[string]any{"dbgstat": "enabled"}),
			policy:    fixture.policy,
			wantError: "debug Confidential Space workload must report disabled-since-boot",
		},
		{
			name:      "not_confidential_space",
			token:     mint(map[string]any{"swname": "OTHER"}),
			policy:    fixture.policy,
			wantError: "attested workload is not running Confidential Space",
		},
		{
			name:      "no_secure_boot",
			token:     mint(map[string]any{"secboot": false}),
			policy:    fixture.policy,
			wantError: "attested workload does not report Secure Boot",
		},
		{
			name:      "unknown_hardware",
			token:     mint(map[string]any{"hwmodel": "OTHER"}),
			policy:    fixture.policy,
			wantError: "unsupported confidential hardware model 'OTHER'",
		},
		{
			name:      "wrong_audience",
			token:     mint(map[string]any{"aud": "another-audience"}),
			policy:    fixture.policy,
			wantError: "audience 'quill-cloud' not in JWT aud ['another-audience']",
		},
		{
			name:  "policy_pins_no_image",
			token: good,
			policy: withPolicy(func(policy *AttestationPolicy) {
				policy.ExpectedImageDigest = ""
				policy.ExpectedImageReference = ""
			}),
			wantError: "attestation policy pins no image identity",
		},
		{
			name:  "image_digest_mismatch",
			token: good,
			policy: withPolicy(func(policy *AttestationPolicy) {
				policy.ExpectedImageDigest = "sha256:wrong"
			}),
			wantError: "image_digest mismatch: workload='sha256:feedface', policy='sha256:wrong'",
		},
		{
			name:  "image_reference_mismatch",
			token: good,
			policy: withPolicy(func(policy *AttestationPolicy) {
				policy.ExpectedImageReference = "example.invalid/other:tag"
			}),
			wantError: "image_reference mismatch: workload='us-docker.pkg.dev/project/gateway:prod', policy='example.invalid/other:tag'",
		},
		{
			name:      "audience_not_in_the_tokens_list",
			token:     mint(map[string]any{"aud": []string{"another-audience", "a-third-audience"}}),
			policy:    fixture.policy,
			wantError: "audience 'quill-cloud' not in JWT aud ['another-audience', 'a-third-audience']",
		},
		{
			name:  "image_digest_not_in_the_policys_list",
			token: good,
			policy: withPolicy(func(policy *AttestationPolicy) {
				policy.ExpectedImageDigest = ""
				policy.ExpectedImageDigests = []string{"sha256:wrong", "sha256:other"}
			}),
			wantError: "image_digest mismatch: workload='sha256:feedface', policy=['sha256:wrong', 'sha256:other']",
		},
		{
			name:  "image_reference_not_in_the_policys_list",
			token: good,
			policy: withPolicy(func(policy *AttestationPolicy) {
				policy.ExpectedImageReference = ""
				policy.ExpectedImageReferences = []string{"example.invalid/other:tag", "example.invalid/third:tag"}
			}),
			wantError: "image_reference mismatch: workload='us-docker.pkg.dev/project/gateway:prod', policy=['example.invalid/other:tag', 'example.invalid/third:tag']",
		},
	}

	for _, tc := range cases {
		for form, keyCommitment := range forms {
			t.Run(tc.name+"/"+form, func(t *testing.T) {
				err := verify(tc.token, tc.policy, keyCommitment)
				var attErr *AttestationVerificationError
				if !errors.As(err, &attErr) {
					t.Fatalf("%s/%s: error = %T (%v), want *AttestationVerificationError", tc.name, form, err, err)
				}
				if !strings.HasPrefix(err.Error(), tc.wantError) {
					t.Fatalf("%s/%s: error = %q, want it to start with %q", tc.name, form, err.Error(), tc.wantError)
				}
			})
		}
	}
}

func TestVerifyReceiptKeyAttestationRejectsMalformedCommitment(t *testing.T) {
	const wantErr = "receipt-key commitment must be 64 lowercase hex characters"
	fixture := newAttestationFixture(t)
	valid := "0123456789abcdef" + strings.Repeat("a5", 24)
	hash1 := strings.Repeat("1", 64)
	hash2 := strings.Repeat("2", 64)

	cases := []struct {
		name       string
		commitment string
	}{
		{name: "empty", commitment: ""},
		{name: "uppercase", commitment: strings.ToUpper(valid)},
		{name: "mixed_case", commitment: "A" + valid[1:]},
		{name: "too_short_63_chars", commitment: valid[:63]},
		{name: "too_long_65_chars", commitment: valid + "0"},
		{name: "non_hex_char", commitment: "g" + valid[1:]},
		{name: "leading_space", commitment: " " + valid},
		{name: "trailing_space", commitment: valid + " "},
		{name: "leading_space_64_chars", commitment: " " + valid[:63]},
		{name: "0x_prefix_64_chars", commitment: "0x" + valid[:62]},
		{name: "0x_prefix_66_chars", commitment: "0x" + valid},
		// Every one of the 64 places is looked at, the last one included,
		// and the characters next to each range are outside it.
		{name: "non_hex_last_char", commitment: valid[:63] + "g"},
		{name: "non_hex_middle_char", commitment: valid[:31] + "g" + valid[32:]},
		{name: "uppercase_last_char", commitment: valid[:63] + "A"},
		{name: "uppercase_f_last_char", commitment: valid[:63] + "F"},
		{name: "slash_before_zero", commitment: valid[:63] + "/"},
		{name: "colon_after_nine", commitment: valid[:63] + ":"},
		{name: "backtick_before_a", commitment: valid[:63] + "`"},
		{name: "at_sign_before_capital_a", commitment: valid[:63] + "@"},
		{name: "capital_g", commitment: valid[:63] + "G"},
		{name: "newline_last_char", commitment: valid[:63] + "\n"},
		{name: "nul_last_char", commitment: valid[:63] + "\x00"},
		{name: "non_ascii_last_two_bytes", commitment: valid[:62] + "\u00e9"},
		// A commitment is taken as it is given: nothing is cut from it, and
		// nothing around it is passed over, before its form is judged.
		{name: "already_labelled", commitment: "rkv1" + valid},
		{name: "already_labelled_in_capitals", commitment: "RKV1" + valid},
		{name: "label_after_the_hex", commitment: valid + "rkv1"},
		{name: "trailing_newline_65_chars", commitment: valid + "\n"},
		{name: "trailing_carriage_return_and_newline", commitment: valid + "\r\n"},
		{name: "leading_newline_65_chars", commitment: "\n" + valid},
		{name: "trailing_tab_65_chars", commitment: valid + "\t"},
		{name: "trailing_nul_65_chars", commitment: valid + "\x00"},
		{name: "trailing_no_break_space", commitment: valid + string(rune(0xA0))},
		{name: "leading_byte_order_mark", commitment: string(rune(0xFEFF)) + valid},
		{name: "in_double_quotes", commitment: `"` + valid + `"`},
		{name: "given_twice", commitment: valid + valid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The caller's commitment is judged before the token's eat_nonce
			// is looked at: whatever that claim holds, and when the token has
			// none, the refusal is the one about the commitment's form.
			tokens := map[string]any{
				"labelled_with_the_same_text":     []string{hash1, hash2, tc.commitment, "rkv1" + tc.commitment},
				"labelled_for_a_valid_commitment": []string{hash1, hash2, valid, "rkv1" + valid},
				"no_labelled_entry":               []string{hash1, hash2},
				"empty_list":                      []string{},
				"a_lone_string":                   "rkv1" + tc.commitment,
				"a_number":                        7,
				"absent":                          nil,
			}
			for shape, eatNonce := range tokens {
				claims := fixture.claims(map[string]any{
					"eat_nonce":       eatNonce,
					"tls_cert_sha256": nil,
				})
				if eatNonce == nil {
					delete(claims, "eat_nonce")
				}
				token := fixture.mint(t, claims)
				err := VerifyReceiptKeyAttestation(context.Background(), token, VerifyReceiptKeyAttestationOptions{
					Policy:           fixture.policy,
					KeyCommitmentHex: tc.commitment,
					JWKS:             fixture.jwks,
				})
				var attErr *AttestationVerificationError
				if !errors.As(err, &attErr) {
					t.Fatalf("%s/%s: error = %T (%v), want *AttestationVerificationError", tc.name, shape, err, err)
				}
				if err.Error() != wantErr {
					t.Fatalf("%s/%s: error = %q, want %q", tc.name, shape, err.Error(), wantErr)
				}
			}
		})
	}
}

func TestVerifyReceiptKeyAttestationRefusesAnAzureSNPPolicyBeforeAnythingElse(t *testing.T) {
	// A policy that carries raw AMD pins is refused for a receipt key before
	// the document is read at all: whatever the document, the commitment and
	// the policy's other fields are, the refusal is the same one.
	const wantErr = "raw AMD session evidence is not receipt-key evidence"
	fixture := newAttestationFixture(t)
	commitment := "0123456789abcdef" + strings.Repeat("a5", 24)
	labelled := "rkv1" + commitment
	good := fixture.mint(t, fixture.claims(map[string]any{
		"eat_nonce":       []string{strings.Repeat("1", 64), strings.Repeat("2", 64), commitment, labelled},
		"tls_cert_sha256": nil,
	}))
	expired := fixture.mint(t, fixture.claims(map[string]any{
		"eat_nonce":       []string{labelled},
		"tls_cert_sha256": nil,
		"exp":             time.Now().Add(-time.Hour).Unix(),
	}))
	if err := VerifyReceiptKeyAttestation(context.Background(), good, VerifyReceiptKeyAttestationOptions{
		Policy:           fixture.policy,
		KeyCommitmentHex: commitment,
		JWKS:             fixture.jwks,
	}); err != nil {
		t.Fatalf("control: without raw AMD pins the token returned error: %v", err)
	}
	gcpAndRawAMD := fixture.policy
	gcpAndRawAMD.AzureSNP = &AzureSNPPolicy{ProductLine: "Milan"}
	policies := map[string]AttestationPolicy{
		"gcp_pins_and_raw_amd_pins": gcpAndRawAMD,
		"raw_amd_pins_only":         {AzureSNP: &AzureSNPPolicy{ProductLine: "Milan"}},
		"empty_raw_amd_pins":        {AzureSNP: &AzureSNPPolicy{}},
	}
	documents := map[string][]byte{
		"genuine_token":     good,
		"corrupt_signature": corruptJWTSignature(t, good),
		"expired_token":     expired,
		"not_a_token":       []byte("not a token"),
		"empty":             nil,
	}
	commitments := map[string]string{
		"well_formed":  commitment,
		"upper_case":   strings.ToUpper(commitment),
		"one_too_long": commitment + "0",
		"empty":        "",
	}
	for policyName, policy := range policies {
		for documentName, document := range documents {
			for form, keyCommitment := range commitments {
				t.Run(policyName+"/"+documentName+"/"+form, func(t *testing.T) {
					err := VerifyReceiptKeyAttestation(context.Background(), document, VerifyReceiptKeyAttestationOptions{
						Policy:           policy,
						KeyCommitmentHex: keyCommitment,
						JWKS:             fixture.jwks,
					})
					var attErr *AttestationVerificationError
					if !errors.As(err, &attErr) {
						t.Fatalf("error = %T (%v), want *AttestationVerificationError", err, err)
					}
					if err.Error() != wantErr {
						t.Fatalf("error = %q, want %q", err.Error(), wantErr)
					}
				})
			}
		}
	}
}

func TestVerifyReceiptKeyAttestationAcceptsWhatEverySharedCheckAccepts(t *testing.T) {
	// The checks a receipt-key token shares with live verification accept for
	// it what they accept there: each supported hardware model, a debug
	// workload when the policy allows one, the policy's own audience, an
	// audience given in a list, and an image pinned by digest, by reference,
	// or by a list of either.
	fixture := newAttestationFixture(t)
	commitment := "0123456789abcdef" + strings.Repeat("a5", 24)
	labelled := "rkv1" + commitment
	otherDigest := "sha256:0ddba11"
	otherReference := "us-docker.pkg.dev/project/gateway:canary"

	cases := []struct {
		name   string
		claims map[string]any
		absent []string
		policy func(*AttestationPolicy)
	}{
		{name: "unchanged"},
		{name: "hardware_amd_sev", claims: map[string]any{"hwmodel": "GCP_AMD_SEV"}},
		{name: "hardware_amd_sev_es", claims: map[string]any{"hwmodel": "GCP_AMD_SEV_ES"}},
		{name: "hardware_intel_tdx", claims: map[string]any{"hwmodel": "GCP_INTEL_TDX"}},
		{
			name:   "debug_enabled_and_allowed_by_the_policy",
			claims: map[string]any{"dbgstat": "enabled"},
			policy: func(p *AttestationPolicy) { p.AllowDebug = true },
		},
		{
			name:   "debug_status_absent_and_debug_allowed_by_the_policy",
			absent: []string{"dbgstat"},
			policy: func(p *AttestationPolicy) { p.AllowDebug = true },
		},
		{
			name:   "debug_disabled_and_debug_allowed_by_the_policy",
			policy: func(p *AttestationPolicy) { p.AllowDebug = true },
		},
		{
			name:   "the_policys_own_audience",
			claims: map[string]any{"aud": "https://audience.example/receipts"},
			policy: func(p *AttestationPolicy) { p.GCPAudience = "https://audience.example/receipts" },
		},
		{
			name:   "the_default_audience_when_the_policy_names_none",
			claims: map[string]any{"aud": "quill-cloud"},
			policy: func(p *AttestationPolicy) { p.GCPAudience = "" },
		},
		{name: "audience_alone_in_a_list", claims: map[string]any{"aud": []string{"quill-cloud"}}},
		{name: "audience_first_in_a_list", claims: map[string]any{"aud": []string{"quill-cloud", "another-audience"}}},
		{name: "audience_last_in_a_list", claims: map[string]any{"aud": []string{"another-audience", "quill-cloud"}}},
		{
			name:   "audience_in_the_middle_of_a_list",
			claims: map[string]any{"aud": []string{"another-audience", "quill-cloud", "a-third-audience"}},
		},
		{
			name:   "image_pinned_by_digest_only",
			policy: func(p *AttestationPolicy) { p.ExpectedImageReference = "" },
		},
		{
			name:   "image_pinned_by_reference_only",
			policy: func(p *AttestationPolicy) { p.ExpectedImageDigest = "" },
		},
		{
			name: "digest_first_in_the_policys_list",
			policy: func(p *AttestationPolicy) {
				p.ExpectedImageDigest = ""
				p.ExpectedImageDigests = []string{fixture.imageDigest, otherDigest}
			},
		},
		{
			name: "digest_last_in_the_policys_list",
			policy: func(p *AttestationPolicy) {
				p.ExpectedImageDigest = ""
				p.ExpectedImageDigests = []string{otherDigest, "sha256:5eed", fixture.imageDigest}
			},
		},
		{
			name: "reference_first_in_the_policys_list",
			policy: func(p *AttestationPolicy) {
				p.ExpectedImageReference = ""
				p.ExpectedImageReferences = []string{fixture.imageReference, otherReference}
			},
		},
		{
			name: "reference_last_in_the_policys_list",
			policy: func(p *AttestationPolicy) {
				p.ExpectedImageReference = ""
				p.ExpectedImageReferences = []string{otherReference, fixture.imageReference}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := fixture.claims(map[string]any{
				"eat_nonce":       []string{strings.Repeat("1", 64), strings.Repeat("2", 64), commitment, labelled},
				"tls_cert_sha256": nil,
			})
			for key, value := range tc.claims {
				claims[key] = value
			}
			for _, key := range tc.absent {
				delete(claims, key)
			}
			policy := fixture.policy
			if tc.policy != nil {
				tc.policy(&policy)
			}
			err := VerifyReceiptKeyAttestation(context.Background(), fixture.mint(t, claims), VerifyReceiptKeyAttestationOptions{
				Policy:           policy,
				KeyCommitmentHex: commitment,
				JWKS:             fixture.jwks,
			})
			if err != nil {
				t.Fatalf("VerifyReceiptKeyAttestation returned unexpected error: %v", err)
			}
		})
	}
}

func TestCheckAttestationClaimsTLSExporterBinding(t *testing.T) {
	fixture := newAttestationFixture(t)
	exporter := make([]byte, ExporterLength)
	for i := range exporter {
		exporter[i] = byte(i + 1)
	}
	exporterHex := base16(exporter)
	freshNonce := strings.Repeat("12", ExporterLength)

	tests := []struct {
		name      string
		nonces    []string
		nonceHex  string
		wantError string
	}{
		{
			name:     "fresh nonce and exporter present and distinct",
			nonces:   []string{fixture.certSHA, "device-blob-hash", exporterHex, freshNonce},
			nonceHex: freshNonce,
		},
		{
			name:      "exporter absent",
			nonces:    []string{fixture.certSHA, freshNonce},
			nonceHex:  freshNonce,
			wantError: "TLS exporter",
		},
		{
			name:      "fresh nonce empty",
			nonces:    []string{fixture.certSHA, exporterHex, freshNonce},
			wantError: "fresh nonce required with exporter binding",
		},
		{
			name:      "relay exporter laundered through caller nonce",
			nonces:    []string{fixture.certSHA, exporterHex},
			nonceHex:  exporterHex,
			wantError: "fresh nonce must be distinct from TLS exporter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := fixture.claims(map[string]any{"eat_nonce": tt.nonces})
			got, err := checkAttestationClaims(claims, fixture.policy, tt.nonceHex, fixture.certDER, exporter)
			if tt.wantError == "" {
				if err != nil {
					t.Fatalf("checkAttestationClaims returned error: %v", err)
				}
				if got.Nonce == nil || *got.Nonce != freshNonce {
					t.Fatalf("Nonce = %#v, want %q", got.Nonce, freshNonce)
				}
				return
			}
			if err == nil {
				t.Fatal("checkAttestationClaims returned nil error")
			}
			var attErr *AttestationVerificationError
			if !errors.As(err, &attErr) {
				t.Fatalf("error type = %T, want AttestationVerificationError", err)
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantError)
			}
		})
	}
}

func TestVerifyGatewayAttestationRejections(t *testing.T) {
	fixture := newAttestationFixture(t)

	badSig := corruptJWTSignature(t, fixture.mint(t, fixture.claims(nil)))
	wrongIssuer := fixture.mint(t, fixture.claims(map[string]any{"iss": "https://example.invalid"}))
	expired := fixture.mint(t, fixture.claims(map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}))
	missingExpiration := fixture.mint(t, fixture.claims(map[string]any{"exp": nil}))
	debugEnabled := fixture.mint(t, fixture.claims(map[string]any{"dbgstat": "enabled"}))
	missingSecureBoot := fixture.mint(t, fixture.claims(map[string]any{"secboot": nil}))
	good := fixture.mint(t, fixture.claims(nil))

	tests := []struct {
		name      string
		token     []byte
		policy    AttestationPolicy
		nonceHex  string
		certDER   []byte
		wantError string
	}{
		{
			name:      "bad signature",
			token:     badSig,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "JWT signature verification failed",
		},
		{
			name:      "wrong issuer",
			token:     wrongIssuer,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "unexpected issuer 'https://example.invalid'; expected https://confidentialcomputing.googleapis.com",
		},
		{
			name:      "expired",
			token:     expired,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "JWT expired at",
		},
		{
			name:      "missing expiration",
			token:     missingExpiration,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "valid expiration",
		},
		{
			name:      "debug image",
			token:     debugEnabled,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "disabled-since-boot",
		},
		{
			name:      "missing secure boot",
			token:     missingSecureBoot,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "Secure Boot",
		},
		{
			name:  "digest mismatch",
			token: good,
			policy: AttestationPolicy{
				GCPAudience:            defaultAttestationAudience,
				ExpectedCertSHA256:     fixture.certSHA,
				ExpectedImageDigest:    "sha256:wrong",
				ExpectedImageReference: fixture.imageReference,
			},
			nonceHex:  fixture.nonce,
			certDER:   fixture.certDER,
			wantError: "image_digest mismatch: workload='sha256:feedface', policy='sha256:wrong'",
		},
		{
			name:      "nonce mismatch",
			token:     good,
			policy:    fixture.policy,
			nonceHex:  "missing",
			certDER:   fixture.certDER,
			wantError: "nonce 'missing' not present in JWT nonces ['abc123nonce']",
		},
		{
			name:      "cert mismatch",
			token:     good,
			policy:    fixture.policy,
			nonceHex:  fixture.nonce,
			certDER:   []byte("different cert"),
			wantError: "TLS cert mismatch:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifyGatewayAttestation(context.Background(), tt.token, VerifyGatewayAttestationOptions{
				Policy:     tt.policy,
				NonceHex:   tt.nonceHex,
				TLSCertDER: tt.certDER,
				JWKS:       fixture.jwks,
			})
			if err == nil {
				t.Fatal("VerifyGatewayAttestation returned nil error")
			}
			var attErr *AttestationVerificationError
			if !errors.As(err, &attErr) {
				t.Fatalf("error type = %T, want AttestationVerificationError", err)
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantError)
			}
		})
	}
}

func TestVerifyGatewayAttestationAllowsDebugOnlyWhenExplicit(t *testing.T) {
	fixture := newAttestationFixture(t)
	policy := fixture.policy
	policy.AllowDebug = true
	token := fixture.mint(t, fixture.claims(map[string]any{"dbgstat": "enabled"}))
	if _, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
		Policy: policy, NonceHex: fixture.nonce, TLSCertDER: fixture.certDER, JWKS: fixture.jwks,
	}); err != nil {
		t.Fatalf("VerifyGatewayAttestation returned error: %v", err)
	}
}

func TestVerifyGatewayAttestationAcceptsPublishedRolloutDigest(t *testing.T) {
	fixture := newAttestationFixture(t)
	policy := fixture.policy
	policy.ExpectedImageDigest = "sha256:new"
	policy.ExpectedImageDigests = []string{fixture.imageDigest, "sha256:new"}
	policy.ExpectedImageReference = "registry.example/new:release"
	policy.ExpectedImageReferences = []string{
		fixture.imageReference,
		"registry.example/new:release",
	}
	token := fixture.mint(t, fixture.claims(nil))

	verified, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
		Policy: policy, NonceHex: fixture.nonce, TLSCertDER: fixture.certDER, JWKS: fixture.jwks,
	})
	if err != nil {
		t.Fatalf("VerifyGatewayAttestation returned error: %v", err)
	}
	if verified.ImageDigest != fixture.imageDigest {
		t.Fatalf("ImageDigest = %q, want %q", verified.ImageDigest, fixture.imageDigest)
	}
}

func TestVerifyGatewayAttestationShapeRejections(t *testing.T) {
	fixture := newAttestationFixture(t)

	tests := []struct {
		name      string
		token     []byte
		jwks      map[string]any
		wantError string
	}{
		{
			name:      "wrong segment count",
			token:     []byte("one.two"),
			jwks:      fixture.jwks,
			wantError: "expected 3 JWT segments, got 2",
		},
		{
			name:      "unsupported alg",
			token:     fixture.mintWithHeader(t, map[string]any{"alg": "HS256", "kid": fixture.kid}, fixture.claims(nil)),
			jwks:      fixture.jwks,
			wantError: "unsupported JWT alg 'HS256'; expected RS256",
		},
		{
			name:      "missing key",
			token:     fixture.mint(t, fixture.claims(nil)),
			jwks:      map[string]any{"keys": []any{}},
			wantError: "no JWK with kid='test-key' in JWKS — gateway key may have rotated",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifyGatewayAttestation(context.Background(), tt.token, VerifyGatewayAttestationOptions{
				Policy:     fixture.policy,
				NonceHex:   fixture.nonce,
				TLSCertDER: fixture.certDER,
				JWKS:       tt.jwks,
			})
			if err == nil {
				t.Fatal("VerifyGatewayAttestation returned nil error")
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantError)
			}
		})
	}
}

func TestFetchTrustReleaseAndPolicyFromTrustRelease(t *testing.T) {
	const releaseJSON = `{
		"platform": "gcp-confidential-space",
		"image_digest": "sha256:release",
		"accepted_image_digests": ["sha256:previous", "sha256:release"],
		"image_reference": "us-docker.pkg.dev/project/gateway:prod",
		"accepted_image_references": ["us-docker.pkg.dev/project/gateway:old", "us-docker.pkg.dev/project/gateway:prod"],
		"attestation_issuer": "https://confidentialcomputing.googleapis.com",
		"attestation_audience": "quill-cloud",
		"tls": {"mode": "managed", "hostname": "api.trustedrouter.com"},
		"data_policy": {"prompt_output_storage": false, "control_plane_prompt_access": false},
		"extra_field": "kept"
	}`
	transport := attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("user-agent") == "" {
			t.Error("missing user-agent")
		}
		if r.URL.String() != "https://trust.example/release.json" {
			t.Fatalf("request URL = %s", r.URL.String())
		}
		return attestationTestResponse(http.StatusOK, releaseJSON), nil
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("user-agent") == "" {
			t.Error("missing user-agent")
		}
		_, _ = io.WriteString(w, releaseJSON)
	}))
	defer server.Close()

	release, err := FetchTrustRelease(context.Background(), server.URL+"/release.json")
	if err != nil {
		t.Fatalf("FetchTrustRelease returned error: %v", err)
	}
	if release.ImageDigest != "sha256:release" {
		t.Fatalf("ImageDigest = %q", release.ImageDigest)
	}
	if !reflect.DeepEqual(release.AcceptedImageDigests, []string{"sha256:previous", "sha256:release"}) {
		t.Fatalf("AcceptedImageDigests = %#v", release.AcceptedImageDigests)
	}
	if !reflect.DeepEqual(release.AcceptedImageReferences, []string{"us-docker.pkg.dev/project/gateway:old", "us-docker.pkg.dev/project/gateway:prod"}) {
		t.Fatalf("AcceptedImageReferences = %#v", release.AcceptedImageReferences)
	}
	if release.TLS == nil || release.TLS.Hostname != "api.trustedrouter.com" {
		t.Fatalf("TLS = %#v", release.TLS)
	}
	if release.Extra["extra_field"] != "kept" {
		t.Fatalf("Extra = %#v", release.Extra)
	}

	policy, err := PolicyFromTrustRelease(context.Background(), PolicyFromTrustReleaseOptions{
		Release:    release,
		Audience:   "custom-audience",
		CertSHA256: "abc",
	})
	if err != nil {
		t.Fatalf("PolicyFromTrustRelease returned error: %v", err)
	}
	if policy.GCPAudience != "custom-audience" ||
		policy.ExpectedCertSHA256 != "abc" ||
		policy.ExpectedImageDigest != release.ImageDigest ||
		!reflect.DeepEqual(policy.ExpectedImageDigests, release.AcceptedImageDigests) ||
		policy.ExpectedImageReference != release.ImageReference ||
		!reflect.DeepEqual(policy.ExpectedImageReferences, release.AcceptedImageReferences) {
		t.Fatalf("policy = %#v", policy)
	}

	fetchedPolicy, err := PolicyFromTrustRelease(context.Background(), PolicyFromTrustReleaseOptions{
		TrustReleaseURL: "https://trust.example/release.json",
		HTTPClient:      &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatalf("PolicyFromTrustRelease fetch returned error: %v", err)
	}
	if fetchedPolicy.GCPAudience != defaultAttestationAudience || fetchedPolicy.ExpectedImageDigest != "sha256:release" {
		t.Fatalf("fetched policy = %#v", fetchedPolicy)
	}
}

func TestMetadataFetchesIgnoreDefaultClientAndSuppliedCookieJars(t *testing.T) {
	const releaseJSON = `{"image_digest":"sha256:release","image_reference":"image:prod"}`
	fixture := newAttestationFixture(t)
	token := fixture.mint(t, fixture.claims(nil))
	jwksJSON, err := json.Marshal(fixture.jwks)
	if err != nil {
		t.Fatal(err)
	}
	seenCookies := make(map[string][]string)
	var seenCookiesMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookiesMu.Lock()
		seenCookies[r.URL.Path] = append(seenCookies[r.URL.Path], r.Header.Get("cookie"))
		seenCookiesMu.Unlock()
		switch r.URL.Path {
		case "/release-default", "/release-supplied":
			_, _ = io.WriteString(w, releaseJSON)
		case "/jwks-default", "/jwks-supplied":
			_, _ = w.Write(jwksJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(serverURL, []*http.Cookie{{Name: "ambient", Value: "secret"}})

	oldDefaultClient := http.DefaultClient
	http.DefaultClient = &http.Client{
		Jar: jar,
		Transport: attestationRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("mutable http.DefaultClient must not be used")
		}),
	}
	defer func() { http.DefaultClient = oldDefaultClient }()

	if _, err := FetchTrustRelease(context.Background(), server.URL+"/release-default"); err != nil {
		t.Fatalf("FetchTrustRelease used http.DefaultClient: %v", err)
	}
	verifyWithJWKS := func(jwksURL string, client *http.Client) error {
		_, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
			Policy:     fixture.policy,
			NonceHex:   fixture.nonce,
			TLSCertDER: fixture.certDER,
			JWKSURL:    jwksURL,
			HTTPClient: client,
		})
		return err
	}
	if err := verifyWithJWKS(server.URL+"/jwks-default", nil); err != nil {
		t.Fatalf("VerifyGatewayAttestation used http.DefaultClient: %v", err)
	}

	supplied := &http.Client{Jar: jar}
	if _, err := PolicyFromTrustRelease(context.Background(), PolicyFromTrustReleaseOptions{
		TrustReleaseURL: server.URL + "/release-supplied",
		HTTPClient:      supplied,
	}); err != nil {
		t.Fatalf("PolicyFromTrustRelease returned error: %v", err)
	}
	if err := verifyWithJWKS(server.URL+"/jwks-supplied", supplied); err != nil {
		t.Fatalf("VerifyGatewayAttestation with supplied client returned error: %v", err)
	}

	seenCookiesMu.Lock()
	defer seenCookiesMu.Unlock()
	for path, cookies := range seenCookies {
		for _, cookie := range cookies {
			if cookie != "" {
				t.Errorf("metadata request %s carried Cookie %q", path, cookie)
			}
		}
	}
	if got := jar.Cookies(serverURL); len(got) != 1 || got[0].Name != "ambient" {
		t.Fatalf("caller cookie Jar was mutated: %#v", got)
	}
}

func TestMetadataFetchesRejectCrossOriginRedirects(t *testing.T) {
	fixture := newAttestationFixture(t)
	token := fixture.mint(t, fixture.claims(nil))
	jwksJSON, err := json.Marshal(fixture.jwks)
	if err != nil {
		t.Fatal(err)
	}
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		_, _ = w.Write(jwksJSON)
	}))
	defer target.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "trust release owned client",
			run: func() error {
				_, err := FetchTrustRelease(context.Background(), source.URL+"/release-owned")
				return err
			},
		},
		{
			name: "trust release supplied client",
			run: func() error {
				_, err := PolicyFromTrustRelease(context.Background(), PolicyFromTrustReleaseOptions{
					TrustReleaseURL: source.URL + "/release-supplied",
					HTTPClient:      &http.Client{},
				})
				return err
			},
		},
		{
			name: "JWKS owned client",
			run: func() error {
				_, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
					Policy:     fixture.policy,
					NonceHex:   fixture.nonce,
					TLSCertDER: fixture.certDER,
					JWKSURL:    source.URL + "/jwks-owned",
				})
				return err
			},
		},
		{
			name: "JWKS supplied client",
			run: func() error {
				_, err := VerifyGatewayAttestation(context.Background(), token, VerifyGatewayAttestationOptions{
					Policy:     fixture.policy,
					NonceHex:   fixture.nonce,
					TLSCertDER: fixture.certDER,
					JWKSURL:    source.URL + "/jwks-supplied",
					HTTPClient: &http.Client{},
				})
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(); err == nil {
				t.Fatal("redirect response was accepted")
			}
		})
	}
	if calls := targetCalls.Load(); calls != 0 {
		t.Fatalf("cross-origin redirect target received %d metadata requests", calls)
	}
}

func TestClientAttestationAndTrustReleaseWireShape(t *testing.T) {
	transport := attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("user-agent") == "" {
			t.Error("missing user-agent")
		}
		if r.Header.Get("authorization") != "" {
			t.Errorf("authorization header = %q, want empty", r.Header.Get("authorization"))
		}
		switch r.URL.String() {
		case "https://api.example/attestation":
			return attestationTestResponse(http.StatusOK, "jwt-bytes"), nil
		case "https://trust.example/trust.json":
			return attestationTestResponse(http.StatusOK, `{"image_digest":"sha256:trust","image_reference":"image:tag"}`), nil
		default:
			return attestationTestResponse(http.StatusNotFound, `{"error":{"message":"not found"}}`), nil
		}
	})

	client, err := NewClient(Options{
		APIKey:     "secret",
		BaseURL:    "https://api.example/v1",
		HTTPClient: &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}

	doc, err := client.Attestation(context.Background())
	if err != nil {
		t.Fatalf("Attestation returned error: %v", err)
	}
	if string(doc) != "jwt-bytes" {
		t.Fatalf("attestation = %q", doc)
	}

	release, err := client.TrustRelease(context.Background(), "https://trust.example/trust.json")
	if err != nil {
		t.Fatalf("TrustRelease returned error: %v", err)
	}
	if release.ImageDigest != "sha256:trust" || release.ImageReference != "image:tag" {
		t.Fatalf("release = %#v", release)
	}
}

type attestationFixture struct {
	key            *rsa.PrivateKey
	kid            string
	jwks           map[string]any
	policy         AttestationPolicy
	certDER        []byte
	certSHA        string
	nonce          string
	imageDigest    string
	imageReference string
}

func newAttestationFixture(t *testing.T) attestationFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey returned error: %v", err)
	}
	certDER := []byte("trusted-router test cert")
	certSum := sha256.Sum256(certDER)
	certSHA := strings.ToLower(base16(certSum[:]))
	kid := "test-key"
	imageDigest := "sha256:feedface"
	imageReference := "us-docker.pkg.dev/project/gateway:prod"
	return attestationFixture{
		key: key,
		kid: kid,
		jwks: map[string]any{"keys": []any{map[string]any{
			"kty": "RSA",
			"kid": kid,
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}},
		policy: AttestationPolicy{
			GCPAudience:            defaultAttestationAudience,
			ExpectedCertSHA256:     certSHA,
			ExpectedImageDigest:    imageDigest,
			ExpectedImageReference: imageReference,
		},
		certDER:        certDER,
		certSHA:        certSHA,
		nonce:          "abc123nonce",
		imageDigest:    imageDigest,
		imageReference: imageReference,
	}
}

func (f attestationFixture) claims(overrides map[string]any) map[string]any {
	claims := map[string]any{
		"iss":              GCPIssuer,
		"aud":              defaultAttestationAudience,
		"exp":              time.Now().Add(time.Hour).Unix(),
		"dbgstat":          "disabled-since-boot",
		"swname":           "CONFIDENTIAL_SPACE",
		"secboot":          true,
		"hwmodel":          "GCP_AMD_SEV",
		"eat_nonce":        []string{f.nonce},
		"tls_cert_sha256":  f.certSHA,
		"submods":          map[string]any{"container": map[string]any{"image_digest": f.imageDigest, "image_reference": f.imageReference}},
		"additional_claim": "kept",
	}
	for key, value := range overrides {
		claims[key] = value
	}
	return claims
}

func (f attestationFixture) mint(t *testing.T, claims map[string]any) []byte {
	t.Helper()
	return f.mintWithHeader(t, map[string]any{"alg": "RS256", "kid": f.kid, "typ": "JWT"}, claims)
}

func (f attestationFixture) mintWithHeader(t *testing.T, header map[string]any, claims map[string]any) []byte {
	t.Helper()
	headerSegment := mustJWTJSONSegment(t, header)
	payloadSegment := mustJWTJSONSegment(t, claims)
	signingInput := headerSegment + "." + payloadSegment
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("SignPKCS1v15 returned error: %v", err)
	}
	return []byte(signingInput + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func mustJWTJSONSegment(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal returned error: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func corruptJWTSignature(t *testing.T, token []byte) []byte {
	t.Helper()
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d segments", len(parts))
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("DecodeString returned error: %v", err)
	}
	signature[len(signature)-1] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	return []byte(strings.Join(parts, "."))
}

func base16(data []byte) string {
	const table = "0123456789abcdef"
	out := make([]byte, len(data)*2)
	for i, b := range data {
		out[i*2] = table[b>>4]
		out[i*2+1] = table[b&0x0f]
	}
	return string(out)
}

type attestationRoundTripFunc func(*http.Request) (*http.Response, error)

func (f attestationRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func attestationTestResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestAttestationKeyIDShape(t *testing.T) {
	for _, kid := range []any{nil, 7, []any{"key"}, map[string]any{"id": "key"}} {
		t.Run(fmt.Sprint(kid), func(t *testing.T) {
			err := verifyRS256(map[string]any{"keys": []any{map[string]any{"kid": kid}}}, map[string]any{"alg": "RS256", "kid": kid}, nil, nil)
			var typed *AttestationVerificationError
			if !errors.As(err, &typed) || !strings.Contains(err.Error(), "kid must") {
				t.Fatalf("invalid kid: %v", err)
			}
		})
	}
	// Wrong-shaped JWKS IDs must not panic when the JWT ID is valid.
	err := verifyRS256(map[string]any{"keys": []any{map[string]any{"kid": []any{"key"}}}}, map[string]any{"alg": "RS256", "kid": "key"}, nil, nil)
	if err == nil {
		t.Fatal("accepted malformed JWKS")
	}
}

func TestAttestationJSONObjectBoundary(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{} {}`, `{"kid":"a","kid":"b"}`, `{"exp":1} trailing`} {
		if _, err := decodeJSONObject([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	obj, err := decodeJSONObject([]byte(`{"id":9007199254740993,"future":[null]}`))
	if err != nil || obj["id"] != json.Number("9007199254740993") {
		t.Fatalf("lost numeric precision: %v, %v", obj, err)
	}
}

func TestJWKSJSONObjectBoundary(t *testing.T) {
	for _, raw := range []string{`{"keys":[]} {}`, `{"keys":[],"keys":[]}`} {
		client := newRoundTripClient(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw))}, nil
		})
		_, err := fetchJWKS(context.Background(), "https://example.test/jwks", client)
		var typed *AttestationVerificationError
		if !errors.As(err, &typed) {
			t.Fatalf("accepted %s: %v", raw, err)
		}
	}
}

func TestEmptyImagePinCannotMatchMissingClaim(t *testing.T) {
	fixture := newAttestationFixture(t)
	for _, field := range []string{"image_digest", "image_reference"} {
		for _, value := range []any{nil, 7, ""} {
			claims := fixture.claims(map[string]any{"submods": map[string]any{"container": map[string]any{field: value}}})
			policy := AttestationPolicy{ExpectedImageDigests: []string{""}}
			if field == "image_reference" {
				policy = AttestationPolicy{ExpectedImageReferences: []string{""}}
			}
			_, err := checkAttestationClaims(claims, policy, "", nil, nil)
			var typed *AttestationVerificationError
			if !errors.As(err, &typed) || !strings.Contains(err.Error(), field+" mismatch") {
				t.Fatalf("empty pin matched %s=%v: %v", field, value, err)
			}
		}
	}
}

func TestAttestationIntegerBounds(t *testing.T) {
	for _, value := range []any{math.Inf(1), math.Inf(-1), math.NaN(), float64(0x1p63), -0x1p64, json.Number("9223372036854775808"), json.Number("1e100")} {
		if got, ok := intClaim(value); ok {
			t.Fatalf("accepted %v as %d", value, got)
		}
	}
	for _, value := range []any{float64(42), json.Number("42.0"), json.Number("9223372036854775807")} {
		if _, ok := intClaim(value); !ok {
			t.Fatalf("rejected %v", value)
		}
	}
}

func TestJWKSReadError(t *testing.T) {
	client := newRoundTripClient(func(*http.Request) (*http.Response, error) {
		body := io.MultiReader(strings.NewReader(`{"keys":[]}`), hostileBody{err: io.ErrUnexpectedEOF})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(body)}, nil
	})
	_, err := fetchJWKS(context.Background(), "https://example.test/jwks", client)
	var typed *AttestationVerificationError
	if !errors.As(err, &typed) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read failure lost: %v", err)
	}
}

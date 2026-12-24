//go:build go1.26

// Package sealedtrust makes the checks of the sealing key that a client of
// sealed batches makes before it seals, numbered as the service's design
// numbers them:
//
//  1. The answer of GET /sealing-key is in its form: at most 1 MiB once
//     decoded, exactly document, att and att_kind, of the kind gcp-cs-jwt.
//  2. The attestation token: its RS256 signature by a key of Google's key
//     set, the issuer, the audience trustedrouter-sealing-key-v1, its times
//     and the claims of the production Confidential Space workload.
//  3. The token's single nonce is the binding of the document's exact bytes,
//     and the document is in its form.
//  4. A custody list whose Sigstore bundle verifies for the identity of the
//     release pipeline; not expired; issued not more than 5 minutes ahead of
//     the client's clock or of the log's time for its signature; at least as
//     new as the list the document names, and the same bytes at the same
//     issue time.
//  5. The token's image digest is in that list.
//  6. The preferred epoch is inside its seal window, with a minute to spare.
//
// A Checker reads the answer's form first and then fetches the evidence of
// checks 2 and 4 for itself: Google's key set, and the custody list and its
// bundle from each of two trust hosts. Neither host vouches for a list. The
// Sigstore bundle is verified by the optional module
// github.com/Lore-Hex/trusted-router-go/sealed, which leaves its verifier in
// package sigstorelink; without it a Checker refuses before anything is
// fetched.
//
// Check does not authorize a seal by itself. Time passes between a check and
// the seal, and another check of the same process may accept a newer list
// meanwhile. Decide makes the one final decision, at a fresh reading of the
// clock and under the lock of the list history, and seals under the same
// lock, with nothing in between that can wait.
//
// Every rule is compiled in. There is no option that turns one off, and none
// that takes a certificate authority, a proxy or a root from the environment.
package sealedtrust

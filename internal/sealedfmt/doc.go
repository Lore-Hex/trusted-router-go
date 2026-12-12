//go:build go1.26

// Package sealedfmt holds the byte formats of sealed batches that a client
// makes and checks (the gateway's docs/design/sealed-batches-step-3.md, its
// Appendix C and "The answers that carry these objects"; step 4's "What the
// client checks").
//
// It is the client's side of the gateway's own Go implementation of these
// formats (quill-cloud-proxy, enclave-go/internal/batch/sealedfmt), ported
// with its rules and its checks, and run against the same vectors
// (testdata/sealed-batches/ at this repository's root). What only the gateway
// does (opening a create, sealing and signing answers, the stored objects of
// its bucket) is not here; the tests carry what of it a stand-in gateway
// needs.
//
// It is formats and nothing else: the header of a sealed batch, its hash and
// the batch id; the canonical structures that an HPKE context, an answer and
// a signature are bound to; the create's HPKE context and the body that
// carries it; an answer and a validation error's detail opened with the
// result key; the receipt's, the signed refusal's, the answers' and the
// summary's signatures; the JSON objects a client reads, each with its writer
// and its strict reader; the readers of the API's answers that carry those
// objects; and the client's checks of a finished job. It holds no key of its
// own, reads no clock, makes no call and draws no randomness: sealing goes
// through crypto/hpke, which draws its own.
//
// Four rules shape the code, as in the gateway:
//
//   - One spelling for what is hashed or verified. Every object that a client
//     hashes or verifies has exactly one sequence of bytes for given values,
//     by the rules of Appendix B of sealed-batches.md. A reader accepts that
//     spelling and nothing else, and checks the size before it looks at a
//     byte.
//
//   - Ordinary JSON for what the API answers. An answer of the API is read as
//     stock JSON parsers read it (members in any order, the last of a member
//     given twice), after its bytes have been checked to be UTF-8 without a
//     byte order mark. Only the objects that are hashed or verified are taken
//     out of it, written again in their one spelling, and checked as such.
//
//   - Nothing from an object appears in an error. The errors are fixed
//     values; a few carry an index or the number of a check, never content.
//
//   - Sealing takes no given randomness. Production code seals and opens
//     with crypto/hpke, which draws its own. The tests reproduce the vectors'
//     sending side with randomness of their own choosing, in code that only
//     the tests compile.
//
// The package needs Go 1.26's crypto/hpke, so every file is built for Go
// 1.26 and later only.
package sealedfmt

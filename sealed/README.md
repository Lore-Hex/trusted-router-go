# Sealed batches: the Sigstore verifier

This module lets a program that uses the
[TrustedRouter Go SDK](https://github.com/Lore-Hex/trusted-router-go) create
sealed batches. It verifies the Sigstore bundle of the signed custody list that
a sealing key is checked against. The SDK makes every other check itself, on the
standard library.

It needs Go 1.26 or later. Import it once, for its effect, in the program that
seals, as you would a database driver:

```sh
go get github.com/Lore-Hex/trusted-router-go/sealed
```

```go
import _ "github.com/Lore-Hex/trusted-router-go/sealed"
```

It exports nothing and has no options. Without it `Batches.Create` refuses to
seal (check 4, `sigstore_missing`) before anything is fetched, written or sent.

## What it verifies

A bundle has to sign exactly the bytes of the list in the name of the workflow
and the issuer that the SDK names. Its certificate has to come from Sigstore's
certificate authority, with a signed timestamp of a certificate transparency
log, and has to be valid at the time that the transparency log signed for the
entry. The entry needs the log's signed promise and its proof of inclusion with
a signed checkpoint. All of it is verified offline, with
[sigstore-go](https://github.com/sigstore/sigstore-go).

## The root of trust

Sigstore's trusted root is refreshed from its update repository
(`https://tuf-repo-cdn.sigstore.dev`) by the rules of The Update Framework,
starting from the framework's root that sigstore-go ships. The requests go over
the SDK's own transport, and nothing is read from this machine or written to it.

A process remembers the versions that it verified of the four top-level roles:
root, timestamp, snapshot and targets. Each is the least that a later refresh
takes, however the earlier one ended. For the targets that is the version of
`targets.json`, also one that a verified snapshot named where the file itself
could not be had. The versions of delegated roles are not remembered, and a
timestamp or a snapshot that had already expired when the refresh began adds
nothing. Only a role whose keys or threshold a new version of the root changes
starts anew, and with the timestamp's the snapshot too, which is how the
framework recovers from a lost key.

Until a refresh has succeeded, `trusted_root.json` is used. It is the production
root of that repository, as sigstore-python 4.5.1 packages it, with the SHA-256
`6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`. To renew it,
get the target `trusted_root.json` with a client of the framework, which
verifies it, and change the digest here and in `verify_test.go`.

## Releasing it

This is a module of its own in the SDK's repository, with its own tags. The two
meet in the SDK's package `internal/sigstorelink`.

1. In one commit, set the SDK's new version in `version.go`, require it in
   `sealed/go.mod`, and run `go mod tidy` in `sealed/`. With the `replace` line
   this works before the version has a tag. The line stays: it is for work in
   this repository, and a program that depends on this module does not see it.
2. Tag that commit `vX.Y.Z` and push the tag. Then tag it `sealed/vX.Y.Z` and
   push that one.
3. Try it from outside the repository:
   `go get github.com/Lore-Hex/trusted-router-go/sealed@vX.Y.Z` in an empty
   module that imports it.

A program can have a newer SDK than this module asks for. So a change of
`internal/sigstorelink` has to keep what an older version of this module calls.

`go install` refuses a module whose `go.mod` has a `replace` line. Before a
command is added here that is installed that way, the line has to go, for
example in favor of a `go.work` file that is not committed.

# From source bytes to a verified answer

Shilu stores evidence and decisions in SQLite. An application can search for
a note, resolve a claim at a point in time, then open the exact bytes behind
it. The application decides what to tell the user.

<p align="center">
  <img src="assets/shilu-v020-arch-en.png" alt="Shilu v0.2.0 architecture: 0-LLM ingest, canonical.db with 12 STRICT tables and independent Ed25519 trust root, 100% disposable projections, and terminal disclosure gate" width="900" />
</p>

## Five primitives

| Primitive | What it records |
| --- | --- |
| `SourceRevision` | A version of a named source in a namespace. Units own its bytes and define erasure boundaries. |
| `Witness` | A byte range in a revision, its owning unit, timing and optional subject bindings. |
| `AuthorityAction` | An explicit assertion, retirement, challenge or reinstatement, with scope, subject, key and supporting evidence. |
| `Dependency` | A directed relation between units used to determine the effect of erasure. |
| `Revocation` | The confirmed plan, sequence, denial epoch and signed journal commitment. |

A valid-time query asks when a claim applied. A knowledge-time query limits
which committed actions the reader could have seen. Erasure takes precedence
over both. An old query cannot resurrect destroyed evidence.

## Files and responsibilities

```text
shilu (CLI and MCP)
  ├── shilu-read   searches, resolves and builds disposable indexes
  ├── shilu-store  commits, authenticates, verifies and revokes
  └── shilu-core   defines types, canonical encoding and state rules
```

The CLI accepts any database filename. A store named `canonical.db` has
**12 STRICT tables**.

| Tables | Contents |
| --- | --- |
| `store`, `batch` | Identity, schema and rules commitments, ordered commits and roots |
| `revision`, `unit`, `unit_key`, `piece` | Source versions, ownership, key lifecycle and sealed data |
| `witness`, `binding` | Evidence coordinates and subject links |
| `authority_action`, `dependency` | State transitions and dependencies |
| `revocation`, `erasure_effect` | Denials and cleanup receipts |

Each unit gets an independent random 32-byte data encryption key (DEK).
Shilu compresses each piece with zstd, then encrypts and authenticates it
with ChaCha20-Poly1305. The signed piece position determines a unique nonce
within that key. Associated data binds the store, unit, position, length and
codec. Encrypted metadata includes quote hashes and private metadata.
**Live keys reside in the database.** An attacker with a database copy can
recover live content. Protect the whole volume, including metadata and indexes.

## What verification establishes

RFC 9162 Merkle hashing commits ordered leaves using SHA-256. Each batch
commits its changes and links to the previous root. A separate trust directory
holds the Ed25519 signing seed, public key, blinding key, signed checkpoint,
append-only head hashes and signed denial journal. Keep it independent of
database restores. Replacing both the database and trust directory together
can hide rollback. Protecting the trust directory is the operator's responsibility.

`verify` checks the schema, chain and current trust state, authenticates live
pieces and checks erasure records. It cannot establish the truth of a source.
At delivery, the reader holds a shared journal lock, checks the current head,
epoch and live dependencies, then writes and flushes the frame. Hosts that
defer delivery need the same checks at the final output boundary.

## Rebuilding and forgetting

Everything in `canonical.db.read/` is disposable and sensitive. It can contain
searchable text, state, OCR and vectors. Close readers before discarding this
directory. Run `index --rebuild` to recreate built-in text, interval and OCR
indexes. OCR uses supplied text. Recreate optional projections with their
original providers and feed external vectors again. Keep database and trust
files. They cannot be rebuilt from projections.

1. Preview `forget --logical TAG`. Check the target count and plan digest.
   A logical tag can cover multiple versions and dependent units.
2. Repeat with `--expected DIGEST` to authorize that exact plan. A changed
   plan fails. After confirmation Shilu persists intent, publishes a signed
   denial, destroys the selected DEKs, deletes their pieces, purges registered
   projections and records the result. This is irreversible in the live store.

After an interrupted erasure, `index --recover` can finish a previously
authorized plan. Recovery does not repair arbitrary interrupted writes.
Source files, snapshots, backups, client copies and filesystem history remain
outside the erasure boundary. See [Security](../SECURITY.md).

# Derived evidence

Only the canonical store can establish a fact. A memo has no instruction authority. Before relying on an exact fact, open the cited witness and verify its quote hash. The CLI takes an explicit canonical database, trust directory and namespace grant.

## Local interfaces

- `memo seal --json -` reads one JSON object on stdin. Supply a 32-byte operator digest as 64 hexadecimal characters in `theta`, a supported `result_kind`, a list of one to 32 distinct witness IDs in `witnesses`, and UTF-8 `text` up to 65,536 bytes. Use a different theta for each operator version, kind and parameter set. Never pass personal text as a digest.
- The receipt includes `memo_id`, `theta`, `merkle_root`, `derived=true` and `instruction_authority=none`. The ID is a local row locator. Use the digest pair as the logical key. Re-sealing the same pair generates a fresh nonce.
- `memo unseal --memo-id N` authenticates a single result. `view --limit N` streams a scoped view, with an optional substring filter. To avoid placing a query in process arguments, use `view --query-stdin` with JSON containing a single string field named `query`. Consumers must reject incomplete JSON, nonzero exits and invalid proofs. No view file is created.
- `memo reindex` rebuilds the machine-local cache using only currently visible results. The index is disposable. Never copy it between devices or include it in backups.

A capability belongs to one canonical store, one physical domain, one revocation epoch and a set of namespaces. After erasure, issue a fresh capability for the same surviving inputs. Neither the key derivation nor the associated data includes the epoch. A purported memo from another store cannot be opened even if local witness numbers coincide.

## Data layout

For a canonical database named `canonical.db`, `memo.db` is its sibling. Custom database names use a separate `.derived` directory. The sealed file contains five tables defined in [schema.sql](../crates/shilu-store/src/memo/schema.sql). Dependency coordinates carry the canonical unit ID, witness ID and SHA-256 quote digest. Read marks and decisions reference the memo by foreign key. Only authenticated ciphertext contains result text.

The disposable `ephemeral.db` lives under the per-database `.read` directory. Its FTS postings are sensitive. Exclude this entire directory from backup and synchronization. Only authenticated, scope-checked unseal operations may release a result. Restoring memo data does not change the canonical trust journal. The former semantic tables and plaintext views are not migration inputs.

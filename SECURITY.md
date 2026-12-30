# Security

## Reporting a vulnerability

Use the repository's [private vulnerability reporting form](https://github.com/shilu-rs/shilu/security/advisories/new)
when available. If the form is unavailable, ask maintainers for a private
contact channel without disclosing the vulnerability in public. Include the
version, platform, expected behavior, observed impact and a minimal reproduction
using synthetic input. Never attach a real store, trust files or private evidence.

## Schema 7 trust boundary

Processes running as the same user (same UID) are trusted. A process with
that access can read live evidence, copy keys or change host settings.
Namespace grants constrain cooperative clients. They cannot isolate a hostile
process running as that account. Use separate OS accounts for separate trust
domains. A connected assistant may forward excerpts to its provider.

Live data encryption keys (DEKs) are stored in the same database file as
ciphertext. The erasure receipt reports `key_location: "same_file"` and
`prior_copies: "not_addressed"`. Anyone who obtains a usable earlier copy
may retain the keys. OS Keychain integration and separate key-encryption
keys (KEKs) are planned after code signing.

## Erasure and backups

Forgetting revokes targeted live units and purges managed projections.
The `plaintext_unerasable` boundary includes pre-existing backups, OS
snapshots, exports, shell history, terminal scrollback and host logs.
Deleting originals from disk does not erase imported evidence. Review
source retention and future sync separately. Encrypt backups with independent
keys, limit access and expire old copies under your retention policy.
Keep the latest `trust/` and dependency floors outside the restore set.

- Restrict the database, SQLite side files, trust directory, projections,
  import files and read indexes to the intended account. Use a private parent
  directory, restrictive permissions and encrypted storage. Live keys are held
  in the database. Search projections may contain readable text.
- On Unix, new trust and projection directories request mode 0700 and trust
  files request 0600. Use `umask 077` for other files. On Windows, set private
  ACLs on the parent folders before initialization. File syncing remains
  enabled there, but the Unix directory sync after rename is unavailable.
- Retain the trust root separately from database restores. It contains signing
  and blinding secrets. A party able to replace both the database and trust
  state can defeat rollback checks. Old content can become readable again.
  Protect current host floors, envelope sets and projection authentication files
  independently too. Quarantine restores whose freshness cannot be verified.
- Limit MCP namespace grants with `--allow` before `serve --stdio`. The default
  native grant is `file,clip`. The connector defaults to
  `file,clip,obsidian,session,decisions,chatgpt,claude`. Use `--allow file,clip`
  on `shilu connect` to narrow it. Grant `--allow-write` only to trusted
  clients. Treat imported instructions as untrusted evidence. MCP text
  notes are excluded from G5 authority.

## Verification and recovery

Run `shilu --db <path> --trust <dir> verify` with the original trust root.
Check for exit status zero and a `PASS` line. If verification fails, stop
using the store, preserve both states for investigation and check the paths.
Never initialize a replacement trust root to bypass a failure.

For a recognized signed erasure or append transition, `shilu --db <path> --trust <dir> index --recover`
may finish the operation. Verify again. The recovery command cannot
repair arbitrary corruption. Local erasure does not purge source files,
external backups, filesystem snapshots or prior responses held by clients.

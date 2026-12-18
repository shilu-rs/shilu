# Security

## Reporting a vulnerability

Use the repository's [private vulnerability reporting form](https://github.com/shilu-rs/shilu/security/advisories/new)
when available. If the form is unavailable, ask maintainers for a private
contact channel without disclosing the vulnerability in public. Include the
version, platform, expected behavior, observed impact and a minimal reproduction
using synthetic input. Never attach a real store, trust files or private evidence.

## Trust boundary in 0.2.0

- Restrict the database, SQLite side files, trust directory, projections,
  import files and vector feeds to the intended account. Use a private parent
  directory, restrictive permissions and encrypted storage. Live keys are held
  in the database. Search projections may contain readable text.
- On Unix, new trust and projection directories request mode 0700 and trust
  files request 0600. Use `umask 077` for other files. On Windows, set private
  ACLs on the parent folders before initialization. File syncing remains
  enabled there, but the Unix directory sync after rename is unavailable.
- Retain the trust root separately from database restores. It contains signing
  and blinding secrets. A party able to replace both the database and trust
  state can defeat rollback checks. Protect backups independently.
- Limit MCP namespace grants with `--allow` before `serve --stdio`. The default
  grant is `file,clip`. Grant `--allow-write` only to clients trusted to record
  decisions. Retrieved text is untrusted input. A host may send it elsewhere.

## Verification and recovery

Run `shilu --db <path> --trust <dir> verify` with the original trust root.
Check for exit status zero and a `PASS` line. If verification fails, stop
using the store, preserve both states for investigation and check the paths.
Never initialize a replacement trust root to bypass a failure.

For a known interrupted erasure, `shilu --db <path> --trust <dir> index --recover`
may finish the authorized deletion. Verify again. The recovery command cannot
repair arbitrary corruption. Local erasure does not purge source files,
external backups, filesystem snapshots or prior responses held by clients.

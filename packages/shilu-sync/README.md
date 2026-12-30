# Shilu Sync (Deprecated)

Deprecated ahead of v0.4.1. Existing installations remain supported for migration. Avoid new deployments.

Python 3.12+. The separate `shilu-sync` executable and `python -m shilu_sync` have
the same interface. The primary uses an existing Rust store and CLI. Satellites
need no Rust binary. Reserve the `shilu-sync` namespace for one primary service.

## Provisioning

Use a dedicated absolute local directory per device, mode 0700 on Unix or an
owner-only ACL on Windows. Redirected paths and linked files are rejected.
Keep the directory out of backups and file synchronization. Run
`shilu-sync --home HOME keygen` once per device. Pair the printed **public**
keys out of band. Retain `device.key` only on its originating device.

On the primary, `shilu-sync --home OWNER_ROOT identity` reads the store and
domain identifiers from the explicitly chosen owner store. Pin the returned
`owner_id` on every device. Use only a verified owner root. The generic CLI
cannot infer ownership of a randomly identified store. Hosts with multiple
physical domains should enforce their volume allowlist before opening paths.

Write a UTF-8 JSON object to `sync.json` in each home. Common fields are
`domain` (only `owner`), `owner_id`, `role` and a single `sync_url` such as
`https://localhost:8443/sync`. A relay must preserve the POST path and body.

* For `primary`, set `owner_root`, absolute `binary`, optional absolute `trust`
  (defaults to the owner's `trust` subdirectory), and `devices` (array of
  authorized satellite public keys). Supply the server chain in `cert.pem`
  and its private key in `tls.key`. The listener defaults to 127.0.0.1 and
  the URL port. Optional `bind` and `port` select the local listener.
* For `satellite`, set `primary` to the pinned primary public key and provide
  the trusted HTTPS CA in `ca.pem`. Hostname checks are mandatory.

Run `shilu-sync --home HOME serve` on the primary and
`shilu-sync --home HOME run` on satellites. The worker retries every second
with a three-second connection timeout and a thirty-second reply socket timeout.
The primary limits lock waits to five seconds and shares a twenty-second budget
across the Rust commands in a request. Slow pulls can return shorter pages.
`once` runs a foreground cycle. `status` reports counts, the primary chain anchor,
last receipt, last completed cycle, consecutive failures and the last retryable
error type and time. Success resets the failure count and retains the last error.
The ten-second reconnect target assumes a responsive primary and network.
Large backlogs drain in batches of up to 32 operations per cycle.

## Local operations

Pass a JSON object on UTF-8 stdin to each command. Supply a stable, random
32-character lowercase hex `key` per logical record. Never derive it from PII.

* `put` accepts `key`, `text` (1–4096 UTF-8 bytes, one native witness),
  `expected_head_w` and `expected_sha256`. Use 0 and null for creation.
* `query` accepts `query`, a case-insensitive substring. An empty string lists
  all current branches and pending changes. For edits or deletion, copy the
  latest returned `w` and `sha256` into the expected fields.
* `forget` requires the same key and both expected fields. A matching request
  erases **all** revisions of that logical record through Rust's verified plan.
  A stale request leaves the originals and flags the conflict. A stale edit
  creates a sibling. Matching any sibling returns the entire group.

## Trust and durability

Keep primary and satellite homes separate. A primary pins its device and owner
identity in `requests.sqlite`. A satellite pins both peers and the owner in
`satellite.sqlite`. Each authorized device is trusted to read and change the
owner's synced records.
Requests and responses use PyNaCl sealed boxes addressed to the pinned peer
and Ed25519 signatures over ciphertext. Replies bind the request nonce.
Keep clocks within 90 seconds. TLS relays see device public IDs, traffic sizes
and timing. They cannot open or sign payloads. Keep device keys private.
Static device keys do not provide forward secrecy for archived application packets.

Rust alone imports, opens and forgets witnesses. The service reads canonical
batch roots and destruction markers in read-only mode. Its separate SQLite
journal serializes requests and rejects nonce replays. Each write consumes a
device-specific permit issued after the last tombstone page for the current
epoch. A new epoch invalidates prior permits. A lost import response can be
retried with the same operation ID. The primary rechecks the canonical receipt.

Applications can pass a synchronous, zero-argument `post_forget` callback to
`serve` or `Service`. It runs outside the writer and journal locks before a
reply when the verified revocation sequence exceeds the last successful cleanup.
Reconcile all revoked material idempotently, including external erasures. Raise
or return `False` on failure. The service withholds the reply and retries cleanup
on the next successful request, including after restart.

Satellite pending data and the synced text projection use a device-local
SecretBox key. Offline devices learn erasures on their next successful contact.
Never distribute or restore satellite state as a backup. Memo replication is
a one-way opaque ciphertext cache with sealed headers. It grants no unseal
authority. A satellite publishes a complete generation in one transaction.
Learning of a revocation immediately invalidates the previous generation.
UI indexes, unit keys, trust files, and other source namespaces are outside
the replication interface.

## Offline tests

Set `SHILU_MEMO_BIN` to an absolute test CLI path. With test dependencies
available, run `python -m pytest tests` from the package directory. Tests use
disposable stores and loopback TLS. `python -m pytest tests/test_portable.py`
exercises the satellite CLI, local persistence and encrypted exchange without
a Rust installation on Windows or macOS.

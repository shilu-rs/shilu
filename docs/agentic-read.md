# Scoped reading (`read_full` & `unified_read`)

Use `shilu_rightbrain.unified_read.unified_read` for scale-invariant snapshot-bound reading (and `shilu_rightbrain.read_first.read_full` for low-level native tool exchanges). The host supplies the authorized snapshot, verified seed, model transport and current grant generation.

- **`mode="fast"`**: reads authorized stores `≤450 KiB` whole when possible and falls back to `read_full` (`≤16 KiB` seed, at most two follow-up tool calls) for larger stores.
- **`mode="deep"`**: reads stores `≤450 KiB` whole; for `450 KiB – 1.05 MiB` (`scan`) or `>1.05 MiB` (`outline` + multi-branch neighborhood), runs concurrent two-pass verbatim ID coordinate sieving (`derived_bytes_to_reader = 0`, mandatory B0 seed retention) strictly bounded at `≤36,000` bytes (`audience="standard"`) or `≤32,000` bytes (`audience="decision"`).
- **Visual binding**: physical-page PNGs (up to 8 pages, 110 DPI) are paired adjacently with `[Physical Page N]` text labels; PDFs `≤450 KiB` retain full text context and larger PDFs prioritize selected pages and ±1 neighbors within `36,000` bytes.

```python
result = read_full(
    host, reader=(system, question), seed=verified_packet, call=transport,
    namespaces=allowed, known_at=sequence, now=aware_datetime,
    binding=current_grants,
)
```

The synchronous transport receives phase, messages, model options and the tuple of PNGs encoded in that request. Send the messages as supplied. Do not append the PNGs again. Return an answer string in the answer field or a single native function call in tool_call, optionally with the exact request digest in request. The SDK checks the dialogue and never parses an answer as an action. A short preamble accompanying a valid action is discarded. Never log that text.

Seed text consists of framed originals, titled attachments or page captions. The seed includes text, images, ids, direct, snapshot and any pages, docs and included_docs. The host must bind the PDF and renderer to the same scope. An independent grant change aborts the call. Inspect binding for the answer digest, first-pass proofs, subsequent tool views, actual terminal images, image history and coverage warnings. Always surface conflict and unknown_after_erasure. A successful answer is not a guarantee of complete coverage.

Search returns whole authorized originals within a 16 KiB per-step allowance. Long originals return a centered section and an eligible handle for a focused open. Use open for titled attachments and specific sections, neighbors for verified adjacent turns, and page for unseen pages. These actions use the existing scoped read interface. The first two requests may answer directly. Following a second action, the final request retains text and native tool exchanges with tool choice none and no tools. Previously sent images are never resent. Actual provider cache hits and continued visual availability depend on the transport.

For scripted investigations, pass a local transport to `read_full`. Never reuse a result after permission, epoch, scope or original verification fails.

Supply `snapshot` as a three-element sequence containing the cursor string, nonnegative integer revocation epoch and nonnegative integer searchable sequence, in that order. The reader rejects an absent or inconsistent snapshot before model disclosure.

When a native open identifies a split text capture, the reader verifies all siblings before dispatch. It excludes the entire capture if private tags are present or if more than 16 witnesses would be required. Inspect `trace.excluded` for exclusions. Keep individual records small. The canonical store still contains the original bytes and authorized low-level opens can return them. Redact before import if the original must never be stored.

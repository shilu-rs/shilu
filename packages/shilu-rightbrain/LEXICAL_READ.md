# Bounded lexical reads

Pass `lexical=LexicalRead()` to `unified_read` for the exact control. Supply a
question-only transport to enable synonym or Han/Latin expansion. The default
`lexical=None` keeps existing routing. This option is for text and rejects PDF
pages and explicit tool IDs. It registers no MCP or UI handler.

```python
from shilu_rightbrain.unified_read import LexicalRead, unified_read

result = unified_read(
    host, question, seed=seed, now=now, namespaces=grants,
    binding=current_permission_generation, reader=reader,
    lexical=LexicalRead(expand=approved_transport, corpus_script="han"),
)
```

The host supplies the same pinned seed and authorization callback as for other
reads. A seed with no matches still needs a current snapshot, empty IDs, empty
text and an empty image tuple. Pass a script hint only when known for the
authorized corpus. Mixed-script questions do not trigger mismatch alone.

The host may supply trusted Latin-to-Han name pairs for this read, for example
`LexicalRead(expand=approved_transport, entity_aliases=(("Tokyo", "东京"),))`.
The expansion response cannot create aliases. A translated name has to appear
in both the matching rewrite and the same visible interval. Without an approved
translation the original name is required. Codes, numbers and quoted phrases
always require literal matches.

## Retrieval and disclosure

With a seed or a native hit and scan support, a complete authorized store fitting
`min(16_000, whole_max_bytes)` serialized bytes goes directly to the reader.
Set `whole_max_bytes=0` for an isolated ranking comparison. Otherwise the
following steps apply. Han-to-Latin expansion requires trusted alias bindings
when the original subject cannot be verified literally.

1. Locate the original question in relevance order, up to 12 distinct witnesses
   over at most four pages. Append unique seed IDs in the supplied order. Open
   and authenticate originals before allocating any supplement bytes.
2. Reserve framed slots in that order within 16,000 UTF-8 bytes. Long originals
   share the available space. If a record needs clipping, choose a contiguous
   window in one safe interval. Prefer the tightest cluster covering the most
   distinct query terms, allowing for UTF-8, quoting and headers. Center the
   window around the hits and use remaining space on either side. A seed with
   no fitting match retains its prefix. The exact packet stays a byte prefix
   of the expanded packet.
3. With space left, invoke the supplied transport at most once for fewer than
   two distinct eligible index hits, a script mismatch or explicit
   `mode="deep"`. The transport receives `("expand", messages, {}, ())` with
   instructions and the question only. It returns a dictionary whose `answer`
   is a JSON string such as `{"queries":["alternative phrase"]}`. The caller
   approves the destination and enforces the timeout. A timeout or malformed
   response leaves the exact packet intact.
4. Accept at most seven alternatives of 512 bytes each. Locate up to four
   hits per alternative over two pages and reopen at most 12 new witnesses.
   Only original ranges may appear in the answer prompt. Require all search
   terms and every explicit identity anchor in one visible interval. This
   includes capitalized names, codes, numbers and quoted phrases. Select
   supplemental windows using their matching rewrite and question anchors.
   Drop a supplement if they cannot fit together. Multi-term questions need
   lexical overlap or a cross-script alternative with at least two terms.
   These lexical checks cannot establish semantic equivalence or guarantee a
   correct answer.
5. The final transport receives phase `final.lexical`. With no visible proof,
   the reader is skipped and the result is `Not answerable`. An optional
   publication gate can reject refusals. Discard any pending answer on
   `EvidenceChanged`. Never reuse output across authorization changes.

## Measurement

`binding.packet_bytes` counts the framed evidence sent to the reader, excluding
the question and system instructions. `binding.lexical` records the gate,
whether expansion ran, exact and supplemental IDs, continuation calls, fully
opened bytes, packed original bytes and the fraction of delivered witnesses
with fewer visible bytes than their full length. This fraction includes privacy
omissions. Each `visible_ranges` entry binds the offset and length in the
original UTF-8 bytes and the SHA-256 digest of exactly that slice, before
JSON escaping. A witness may span up to 64 authenticated replies and 65,536 bytes.
Capture companions can be opened for privacy checks without being delivered.

`latency_ms.total` spans entry to the end of publication checks, including
reader and expansion transport waits. Component times cover native locate and
open calls, expansion, packing and the reader. Remaining time includes local
verification and orchestration. Seed creation and transport setup upstream of
the call are outside this measurement.

## Offline paired checks

Run from the repository root with a built binary, local benchmark files and
a writable scratch directory. BEAM requires pyarrow.

```sh
python3 packages/shilu-rightbrain/tests/replay_lexical.py target/debug/shilu "$LONGMEM_JSON" "$SCRATCH"
python3 packages/shilu-rightbrain/tests/replay_lexical.py target/debug/shilu "$HALUMEM_JSONL" "$SCRATCH" --suite halumem
python3 packages/shilu-rightbrain/tests/replay_lexical.py target/debug/shilu "$BEAM_PARQUET" "$SCRATCH" --suite beam
```

The replay uses local rewrite rules and a reader that hashes the delivered
packet. It checks prefix preservation on LongMemEval-S and rejects any added
exposure on HaluMem-Medium Memory Boundary and BEAM-100K abstention questions.
It measures neither live model latency nor model-scored false-memory rates.

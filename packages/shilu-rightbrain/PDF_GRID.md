# Reading a PDF with a physical page audit

Install the `pdf` extra. Use `read_pdf` for an investigation of one known document. The host provides a scoped, open `NativeReader`, the first witness of the original capture, the original bytes, a transport and a trusted verifier.

```python
from shilu_rightbrain.pdf_grid import GridCache, read_pdf, field_verifier

with GridCache() as cache:
    result = read_pdf(host, "Revenue", witness=first_witness, pdf=original_bytes,
                      reader=transport, verify=field_verifier(local_ocr),
                      model=model_revision, cache=cache, precision_crop=True)
    show(result["answer"])
```

The full native capture must match the bytes directly or as a lossless
`data:application/pdf;base64,...` URI. Every split part is checked against
its authenticated SHA-256 before preprocessing. An unrelated document,
a partial capture or an extracted text block cannot authorize a PDF.
Existing text and presentation reads need no migration. This API performs no ingestion.

## Transport and verification

Use the same four transport arguments as `unified_read`. The transport
returns a dictionary whose `answer` is a JSON string. Both stages treat
the document as untrusted input.

* `pdf.scout` returns `{"pages":[17,18]}`. It sees up to four 4×4 grids.
  The scout runs for more than eight pages, sparse text on at least half
  the pages, substantial graphics, or less than half the query terms on
  the best lexical page. On longer documents the grid samples up to 64
  pages, reserving room for the final eight. The Reader window prioritizes
  explicit user pages and then valid Scout hits in order. Local lookups
  fill unused slots with the lexical lead and its neighbors. Setting
  `whole_document=True` asks the Scout for distinct sections and spreads
  unused slots across the document. Check `coverage_complete` before relying on complete coverage.
* `pdf.reader` receives only the question and up to eight labeled original
  page renders by default. Whole-document reads allow 32 pages. Full pages use
  110 DPI through 16 pages and 90 DPI above that. A render set exceeding
  24 MiB causes abstention. It returns `{"answer":"Not answerable."}` or a cited answer
  with explicit observations, e.g.
  `{"answer":"742 [Page 17]","conflict":false,"evidence":[{"page":17,"box":[100,200,700,280],"observation":"Revenue: 742"}]}`.
  Box edges are integer thousandths of page width and height from the top left.
  The set of integer `evidence[].page` values must equal the canonical
  citation set and be a subset of the inspected original pages.

The host checker receives the question, proposed answer, immutable
`(page, PNG)` pairs and observations. Only `Verdict.SUPPORTED` releases
an answer after the page and visible-region checks. The included field
checker uses local OCR of full images and the proposed region for exact
label/value forms. For other questions supply a checker that verifies every
claim against the images and checks all inspected pages for contradictions.
Never let the transport attest its own output. Any external transport must
already have permission to process the question and images.

### Precision verification

Set `precision_crop=True` for dense charts and tables. The default is off.
The verifier receives each observation with its `crop_png` rendered directly
from the authenticated PDF at 300 DPI. Verify the claimed value and label
in the crop, then check the original pages for competing values, mismatched
units or a different reporting period. The field checker can accept a clear
crop when the full-page OCR missed the label. Contradictions block release.
Blank crops, boxes that require downsampling under the renderer's safety
limits, and deliveries above 16 million crop pixels (32 million when the host
explicitly sets `whole_document=True` and observations span more than 8
distinct pages) cause abstention.

## Cache lifetime and measurements

Use a single cache per store. The default cache is in memory. Passing a
private directory enables disposable SQLite storage containing sensitive
rendered images and model outputs. Keys are hashed. An ephemeral MAC
prevents reuse of tampered entries or entries from earlier handles.
Every request checks live authorization and repeats verification on hits.
An observed epoch advance securely deletes rows before further access,
including when the original is already gone. A stale handle cannot write
an older epoch. There is no background listener. Reconciliation happens
on reads, and cannot erase filesystem backups or copies held by callers.

`ms.wall` measures from entry through the last native check. Phase counters
include native authentication, preprocessing, rendering or visual slot
access, successful transport calls, failed transport attempts under
`retry`, and the release check. Unattributed time includes orchestration,
cache access and serialization. A transport's internal retries count
toward its own elapsed time. The host opens the native process and cache
outside the call. `ms.crop_render` and `crop_pixels` count only new
renders. `crop_delivered_pixels` includes cached crops sent to the verifier.
The verifier runs again on cache hits. The result contains no crop bytes.

The optional offline regression test uses `SHILU_TRACK5` for the directory
of scored records and `SHILU_TRACK5_FILES` for a JSON mapping of document
hash suffixes to local originals. It checks retained page delivery and
replays recorded answers. Fresh model accuracy requires a separate blind
evaluation. The OCR calibration test uses the local Vision framework when available.

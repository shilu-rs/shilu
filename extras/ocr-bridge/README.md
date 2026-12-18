# Import scanned pages as evidence

Start with a private working directory and an initialized store. Keep the
original document and page numbers so any quotation can be checked visually.
OCR errors are particularly common in dates, tables and proper names.

## Extract a page locally

For a PDF with selectable text, use Poppler's
`pdftotext -f 1 -l 1 -enc UTF-8 report.pdf page-001.txt` first. For a scan,
render a single page with
`pdftoppm -f 1 -l 1 -singlefile -r 300 -png report.pdf page-001`.
Install Poppler from your platform's package manager or a trusted Windows
distribution, then check that the commands are on PATH.

- **macOS** · Use a local Vision app or a Swift helper with
  `VNRecognizeTextRequest`. Set accurate recognition and the document's
  languages. Run the request with `VNImageRequestHandler` on the rendered
  PNG, then save the top candidate for each observation in reading order
  to `page-001.txt` as UTF-8. Review column order manually.
- **Windows** · Use the Windows OCR API with the appropriate installed
  language pack, or install Tesseract and the required trained data.
  For Tesseract in PowerShell run
  `tesseract.exe page-001.png page-001 -l eng+chi_sim`.
- **Linux** · Install Tesseract and the English and Simplified Chinese
  language packs. Run `tesseract page-001.png page-001 -l eng+chi_sim`.
  Select the languages present in your document.

## Import reviewed text

Save the following as `import_page.py` beside the reviewed text. Run it with
`python import_page.py`. Change the stable document and page identifiers for
each page. The example uses the default connector paths.

```python
import json
from pathlib import Path
import subprocess

store = Path.home() / ".shilu"
text = Path("page-001.txt").read_text(encoding="utf-8-sig")
if not text.strip():
    raise SystemExit("Review blank OCR output before importing")
row = {"namespace": "file", "source": "report-ocr-page-001", "text": text,
       "private_meta": {"page": 1, "method": "reviewed OCR"}}
subprocess.run(
    ["shilu", "--db", store / "canonical.db", "--trust", store / "trust",
     "import", "--jsonl", "-"],
    input=(json.dumps(row, ensure_ascii=False) + "\n").encode(), check=True,
)
```

Inspect the receipt's `witness_ids` and use `open` to verify the transcript.
An identical replay is idempotent. Corrected text with the same source
creates a new revision. Retain or dispose of the PDF, PNG and text files
according to your own policy. Shilu cannot erase files outside its store.

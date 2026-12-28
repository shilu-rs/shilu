"""Pure final-answer check. Publish only ExitReceipt.answer.

The host supplies trusted target, actual delivery, preverified proposition
bindings and all final claim spans. This checks membership, not entailment.
"""
import re
from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from unicodedata import normalize

from .decision_receipt import PositiveRead
from ._validation import invalid_if

class Status(StrEnum):
    VALID = "VALID"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    MISSING_CITATION = "MISSING_CITATION"
    MALFORMED_PAGE = "MALFORMED_PAGE"
    REFUSAL = "REFUSAL"

@dataclass(frozen=True)
class PageAudit:
    status: Status
    cited: tuple[int, ...] = ()
    invalid: tuple[int, ...] = ()

_PAGE = re.compile(r"(?<!\[)\[Page ([1-9][0-9]{0,8})\](?!\])")
_SUSPECT = re.compile(r"(?:\[|【|\()\s*(?:p\s*a\s*g\s*e|pg\b|p\.|p\s*\d)|\bpage\s*[-+]?\d+\]", re.I)
REFUSAL = "Not answerable."

_DIGITS = dict(zip("零一二三四五六七八九", range(10)))
_DIGITS.update({"〇": 0, "两": 2})
_UNITS = {"十": 10, "百": 100, "千": 1000}
_NUM = r"(?:[0-9]+|[〇零一二两三四五六七八九十百千万]+)"
_SEP = r"\s*(?:[-‐‑‒–—−~～至到]|\bto\b)\s*"
_END = r"页(?!\s*(?:签|岩|眉|脚|码栏))"
# Count phrases (e.g. '共18页') need an ordinal or an explicit reference cue.
_ZH = re.compile(
    rf"(?:第|另见|参见|详见|请见|翻到|见|参考|翻至)\s*({_NUM})"
    rf"(?:\s*(?:页)?{_SEP}(?:第\s*)?({_NUM}))?\s*{_END}"
)
_EN = re.compile(
    rf"(?<![A-Za-z0-9_])(?:pages?|pp?|pg)\.?\s*([0-9]+)"
    rf"(?:{_SEP}(?:(?:pages?|pp?|pg)\.?\s*)?([0-9]+))?(?![a-zA-Z0-9_])",
    re.I | re.ASCII,
)
_PAGE_FIRST = re.compile(rf"页(?:码|次)?\s*[:#]\s*({_NUM})(?:{_SEP}({_NUM}))?")

def _number(s):
    invalid_if(len(s) > 16, "oversize")
    if s.isascii():
        return int(s)
    if all(c in _DIGITS for c in s):
        return int("".join(str(_DIGITS[c]) for c in s))
    high = part = 0
    last, pending = 10000, None
    for c in s:
        if c in _DIGITS:
            invalid_if(pending, "adjacent digits")
            pending = _DIGITS[c]
        elif c == "万":
            invalid_if(high or not (part or pending), "bad section")
            high, part, pending, last = (part + (pending or 0)) * 10000, 0, None, 10000
        else:
            unit = _UNITS[c]
            invalid_if(unit >= last or pending == 0 or (pending is None and unit != 10), "bad unit")
            part += (pending or 1) * unit
            last, pending = unit, None
    return high + part + (pending or 0)

def _residual_pages(text, delivered, cited):
    # Preserve the exact signed answer. Only scan a normalized residual copy.
    text = re.sub("[\u200b-\u200f\u2060\ufeff]", "", text)
    for pattern in (_ZH, _EN, _PAGE_FIRST):
        for m in pattern.finditer(text):
            try:
                lo = _number(m[1])
                hi = _number(m[2]) if m[2] else lo
            except ValueError:
                return PageAudit(Status.MALFORMED_PAGE, cited)
            # Sorting covers reversed ranges. Bound work by the delivery size.
            lo, hi = sorted((lo, hi))
            missing = next((p for p in range(lo, hi + 1) if p not in delivered), None)
            if missing is not None:
                return PageAudit(Status.OUT_OF_SCOPE, cited, (missing,))
    return PageAudit(Status.VALID, cited)

def audit_pages(answer: str, pages) -> PageAudit:
    """Visual mode, including an empty delivered set. Keep duplicate citations."""
    if answer.strip() == REFUSAL:
        return PageAudit(Status.REFUSAL)
    cited = tuple(map(int, _PAGE.findall(answer)))
    residual = normalize("NFKC", _PAGE.sub(" ", answer))
    if _SUSPECT.search(residual):
        return PageAudit(Status.MALFORMED_PAGE, cited)
    if not cited:
        return PageAudit(Status.MISSING_CITATION)
    if not isinstance(pages, (list, tuple)) or any(type(p) is not int or p < 1 for p in pages):
        return PageAudit(Status.OUT_OF_SCOPE, cited, cited)
    delivered = set(pages)
    invalid = tuple(sorted(set(cited) - delivered))
    if invalid:
        return PageAudit(Status.OUT_OF_SCOPE, cited, invalid)
    return _residual_pages(residual, delivered, cited)

@dataclass(frozen=True)
class Support:
    """Issued support for one structured proposition, scoped to one witness."""

    witness: str
    subject: str
    domain: str
    proposition: str
    pages: tuple[int, ...] = ()
    coordinates: tuple[tuple[int, int, int, int, int], ...] = ()
    revoked: bool = False
    ranges: tuple[PositiveRead, ...] = ()

@dataclass(frozen=True)
class Claim:
    witness: str
    proposition: str
    text: str
    coordinates: tuple[tuple[int, int, int, int, int], ...] = ()
    ranges: tuple[PositiveRead, ...] = ()

def _citation_error(text, pages, coordinates, issued):
    """Coordinates are exact issued (page, x0, y0, x1, y1) pixel rectangles."""
    tokens = _PAGE.findall(text)
    if re.search(r"\[\s*page", _PAGE.sub("", text), re.I):
        return "malformed_page"
    cited = set(map(int, tokens))
    if (pages or coordinates or issued) and not cited:
        return "missing_page"
    if any(type(p) is not int or p < 1 for p in pages) or not cited.issubset(pages):
        return "out_of_scope"
    for box in (*issued, *coordinates):
        if not isinstance(box, tuple) or len(box) != 5 or any(type(v) is not int or v < 0 for v in box):
            return "invalid_box"
        p, x0, y0, x1, y1 = box
        if p not in pages or x0 >= x1 or y0 >= y1:
            return "invalid_box"
    for box in coordinates:
        if box[0] not in cited or box not in issued:
            return "unissued_box"
    return None

def _binding_error(claim, support, subject, domain):
    if not all(x.strip() for x in (subject, domain, claim.witness, claim.proposition, claim.text)):
        return "unsupported"
    if support.revoked:
        return "revoked"
    if support.subject != subject:
        return "wrong_subject"
    if support.domain != domain:
        return "wrong_domain"
    return _citation_error(claim.text, support.pages, claim.coordinates, support.coordinates)

@dataclass(frozen=True)
class ExitReceipt:
    status: Status
    answer: str | None
    reason: str
    pages: PageAudit | None
    claim_index: int | None = None

def _range_error(claim, support, delivered):
    issued = getattr(support, "ranges", ())
    cited = getattr(claim, "ranges", ())
    if not all(isinstance(xs, (tuple, list)) for xs in (issued, cited)):
        return "invalid_range"
    if not (support.pages or issued):
        return "no_evidence"
    if issued and not cited:
        return "missing_range"
    if not all(isinstance(p, PositiveRead) and p.verified_shape() and str(p.w) == support.witness
               and p.domain.scope == support.domain for p in (*issued, *cited)):
        return "invalid_range"
    if any(p not in delivered for p in issued) or any(p not in issued for p in cited):
        return "unissued_range"
    return None

def exit_gate(
    answer: str, *, pages, claims, packet, subject: str, domain: str, delivered_ranges=(), page_sizes=None
) -> ExitReceipt:
    """Use pages=None for text only. Claim texts must concatenate to the exact final answer.

    No free-form refusal classifier. A refusal has no publishable factual answer.
    Page-only audit success cannot release an unsupported claim.
    """
    visual = pages is not None
    if not isinstance(answer, str):
        return ExitReceipt(Status.OUT_OF_SCOPE, None, "malformed_answer", None)
    delivered = pages if visual else ()
    audit = audit_pages(answer, delivered)
    if not visual and audit.status == Status.MISSING_CITATION:
        audit = None

    def block(reason, index=None, status=None):
        if status is None:
            status = {"missing_page": Status.MISSING_CITATION, "missing_range": Status.MISSING_CITATION,
                      "malformed_page": Status.MALFORMED_PAGE}.get(reason, Status.OUT_OF_SCOPE)
        return ExitReceipt(status, None, reason, audit, index)

    if audit and audit.status == Status.REFUSAL:
        return block("refusal", status=Status.REFUSAL)
    if audit and audit.status != Status.VALID:
        return block(audit.status.value, status=audit.status)
    try:
        claims, packet, ranges = tuple(claims), tuple(packet), tuple(delivered_ranges)
        if not claims or "".join(c.text for c in claims) != answer:
            return block("unbound_answer")
        if audit and tuple(int(p) for c in claims for p in _PAGE.findall(c.text)) != audit.cited:
            return block("unbound_citation")
        if not all(isinstance(p, PositiveRead) and p.verified_shape() for p in ranges):
            return block("invalid_delivery")
        index = {(s.witness, s.proposition): s for s in packet}
        if len(index) != len(packet):
            return block("ambiguous")
        for i, claim in enumerate(claims):
            support = index.get((claim.witness, claim.proposition))
            if support is None:
                return block("unsupported", i)
            bindings = (support.pages, support.coordinates, claim.coordinates)
            if not all(isinstance(xs, (tuple, list)) for xs in bindings):
                return block("malformed_binding", i)
            if error := _binding_error(claim, support, subject, domain):
                return block(error, i)
            if support.revoked is not False:
                return block("unknown_revocation", i)
            if not set(support.pages).issubset(delivered):
                return block("undelivered_page", i)
            if page_sizes is not None:
                for page, _, _, right, bottom in support.coordinates:
                    width, height = page_sizes[page]
                    if right > width or bottom > height:
                        return block("outside_image", i)
            if error := _range_error(claim, support, ranges):
                return block(error, i)
    except (AttributeError, KeyError, TypeError, ValueError):
        return block("malformed_binding")
    return ExitReceipt(Status.VALID, answer, "", audit)

def tally(receipts):
    """Keep the full denominator, refusals and rejected attempts for external FMR scoring."""
    counts = Counter(r.status for r in receipts)
    total = counts.total()
    return dict(total=total, attempted=total - counts[Status.REFUSAL],
                **{status.value: counts[status] for status in Status})

class ExitRejected(ValueError):
    """A rejected attempt or refusal, with no publishable answer."""

    def __init__(self, receipt: ExitReceipt):
        super().__init__(receipt.reason)
        self.receipt = receipt

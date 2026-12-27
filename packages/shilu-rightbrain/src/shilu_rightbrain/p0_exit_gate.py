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
    invalid = tuple(sorted(set(cited).difference(pages)))
    return PageAudit(Status.OUT_OF_SCOPE if invalid else Status.VALID, cited, invalid)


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
    tokens = re.findall(r"\[Page ([1-9][0-9]{0,8})\]", text)
    if re.search(r"\[\s*page", re.sub(r"\[Page [1-9][0-9]{0,8}\]", "", text), re.I):
        return "malformed_page"
    cited = set(map(int, tokens))
    if (pages or coordinates or issued) and not cited:
        return "missing_page"
    if any(type(p) is not int or p < 1 for p in pages) or not cited.issubset(pages):
        return "out_of_scope"
    for box in (*issued, *coordinates):
        if (
            not isinstance(box, tuple)
            or len(box) != 5
            or any(type(v) is not int or v < 0 for v in box)
        ):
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
    if not all(
        isinstance(p, PositiveRead)
        and p.verified_shape()
        and str(p.w) == support.witness
        and p.domain.scope == support.domain
        for p in (*issued, *cited)
    ):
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

    def block(reason, index=None, status=Status.OUT_OF_SCOPE):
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
            if not all(
                isinstance(xs, (tuple, list))
                for xs in (support.pages, support.coordinates, claim.coordinates)
            ):
                return block("malformed_binding", i)
            error = _binding_error(claim, support, subject, domain)
            if error:
                status = {
                    "missing_page": Status.MISSING_CITATION,
                    "malformed_page": Status.MALFORMED_PAGE,
                }.get(error, Status.OUT_OF_SCOPE)
                return block(error, i, status)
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
                status = (
                    Status.MISSING_CITATION if error == "missing_range" else Status.OUT_OF_SCOPE
                )
                return block(error, i, status)
    except (AttributeError, KeyError, TypeError, ValueError):
        return block("malformed_binding")
    return ExitReceipt(Status.VALID, answer, "", audit)


def tally(receipts):
    """Keep the full denominator, refusals and rejected attempts for external FMR scoring."""
    counts = Counter(r.status for r in receipts)
    total = counts.total()
    return dict(
        total=total,
        attempted=total - counts[Status.REFUSAL],
        **{status.value: counts[status] for status in Status},
    )


class ExitRejected(ValueError):
    """A rejected attempt or refusal, with no publishable answer."""

    def __init__(self, receipt: ExitReceipt):
        super().__init__(receipt.reason)
        self.receipt = receipt

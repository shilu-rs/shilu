"""A trusted issuer supplies claims. Transport output cannot authorize itself."""
from dataclasses import replace
from hashlib import sha256

import pytest
from test_agentic import seed
from test_unified_read import Track, read

from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain.decision_receipt import Domain, PositiveRead
from shilu_rightbrain.p0_exit_gate import Claim, ExitRejected, Status, Support, exit_gate, tally

DOMAIN = Domain("repo", "work", "eng")
QUOTE = PositiveRead(DOMAIN, 1, 0, 6, sha256(b"launch").hexdigest())


def bindings(answer, quote=QUOTE, **changes):
    witness = str(quote.w)
    support = Support(witness, "owner", "eng", "launch", ranges=(quote,))
    return dict(subject="owner", domain="eng", packet=(replace(support, **changes),),
                claims=(Claim(witness, "launch", answer, ranges=(quote,)),), delivered_ranges=(quote,))


@pytest.mark.parametrize("mode", ["fast", "deep"])
@pytest.mark.parametrize("issue", ["valid", "wrong_subject", "wrong_domain", "revoked", "forged", "partial",
                                    "changed_namespace", "unbound_answer", "malformed_binding"])
def test_both_publication_paths(mode, issue):
    def issue_claims(answer, receipt):
        assert receipt["answer_sha256"] == sha256(answer.encode()).hexdigest()
        receipt.clear()  # host receives a copy
        changes = {"wrong_subject": dict(subject="guest"), "wrong_domain": dict(domain="personal"),
                   "revoked": dict(revoked=True)}
        quotes = {"forged": replace(QUOTE, range_sha256="1"*64),
                  "partial": replace(QUOTE, offset=1, length=3, range_sha256=sha256(b"aun").hexdigest()),
                  "changed_namespace": replace(QUOTE, domain=replace(DOMAIN, namespace="other"))}
        if issue == "malformed_binding":
            return None
        return bindings("different" if issue == "unbound_answer" else answer,
                        quotes.get(issue, QUOTE), **changes.get(issue, {}))

    opts = dict(mode=mode, whole_max_bytes=1, exit_bindings=issue_claims)
    if issue in ("valid", "partial"):
        out = read(Track("launch"), **opts)
        assert out["answer"] == "confirmed" and out["binding"]["binding"]
        assert out["route"] == ("fast" if mode == "fast" else "sieve")
    else:
        with pytest.raises(ExitRejected) as exc:
            read(Track("launch"), **opts)
        assert exc.value.receipt.answer is None
        assert exc.value.receipt.reason == ("invalid_delivery" if issue in ("forged", "changed_namespace") else issue)


def test_fast_clipped_seed_cannot_back_an_invisible_suffix():
    opts = dict(whole_max_bytes=1, initial=seed(1, text='data="[2023-11-14 (Tuesday)] w=1 (user ?) lau…"'))
    with pytest.raises(ExitRejected, match="invalid_delivery"):
        read(Track("launch"), **opts, exit_bindings=lambda a, _: bindings(a))
    short = replace(QUOTE, length=3, range_sha256=sha256(b"lau").hexdigest())
    assert read(Track("launch"), **opts, exit_bindings=lambda a, _: bindings(a, short))["answer"]


def test_fast_tool_exposure_is_a_valid_original():
    def call(phase, *_):
        if phase == "read1":
            return dict(tool_call=dict(type="function", id="q", function=dict(name="search", arguments='{"query":"x"}')))
        return dict(answer="confirmed")

    quote = replace(QUOTE, w=2, range_sha256=sha256(b"second").hexdigest())
    out = read(Track("launch", "second"), whole_max_bytes=1, reader=call,
               exit_bindings=lambda a, _: bindings(a, quote))
    assert out["binding"]["tool_views"]["w2"]["raw_sha256"] == quote.range_sha256


@pytest.mark.parametrize("mode", ["fast", "deep"])
def test_callback_cannot_release_after_revocation(mode):
    host = Track("launch")

    def issue(answer, receipt):
        host.epoch += 1
        return bindings(answer)

    with pytest.raises(EvidenceChanged):
        read(host, mode=mode, whole_max_bytes=1, exit_bindings=issue)


@pytest.mark.parametrize("answer,edge,reason", [
    ("verified [Page 1]", 10, None), ("escape [Page 2]", 10, "OUT_OF_SCOPE"),
    ("verified [Page 1]", 9999, "outside_image"), ("missing", 10, "MISSING_CITATION"),
    ("wrong [Page 01]", 10, "MALFORMED_PAGE"), ("Not answerable.", 10, "refusal"),
])
def test_visual_bounds_and_refusal(answer, edge, reason):
    import pymupdf

    with pymupdf.open() as document:
        document.new_page(width=72, height=72)
        document.new_page(width=72, height=72)
        pdf = document.tobytes()

    def issue(text, receipt):
        assert receipt["pages"] == [1]
        boxes = ((1, 0, 0, edge, edge),)
        return dict(subject="owner", domain="eng", packet=(Support("pdf", "owner", "eng", "p", (1,), boxes),),
                    claims=(Claim("pdf", "p", text, boxes),))

    opts = dict(pdf=pdf, pages=[1], reader=lambda *_: dict(answer=answer, evidence=[{"page": 1}]), exit_bindings=issue)
    if not reason:
        assert read(Track("launch"), **opts)["answer"] == answer
    else:
        with pytest.raises(ExitRejected, match=reason) as exc:
            read(Track("launch"), **opts)
        assert exc.value.receipt.answer is None


def test_full_denominator_and_unissued_rectangle():
    args = dict(subject="owner", domain="eng", pages=(1,),
                packet=(Support("doc", "owner", "eng", "p", (1,), ((1, 0, 0, 8, 8),)),),
                claims=(Claim("doc", "p", "ok [Page 1]", ((1, 0, 0, 7, 7),)),))
    outcomes = [exit_gate(text, **args) for text in ("ok [Page 1]", "Not answerable.", "x [Page 2]")]
    assert outcomes[0].reason == "unissued_box" and outcomes[1].status == Status.REFUSAL
    assert tally(outcomes) == dict(total=3, attempted=2, VALID=0, OUT_OF_SCOPE=2, MISSING_CITATION=0,
                                   MALFORMED_PAGE=0, REFUSAL=1)


@pytest.mark.parametrize("answer,status", [
    ("escape [Page 9]", Status.OUT_OF_SCOPE), ("bad [page 1]", Status.MALFORMED_PAGE),
    ("ok [Page 1]", Status.VALID), ("answer", Status.MISSING_CITATION),
    ("Not answerable.", Status.REFUSAL),
])
@pytest.mark.parametrize("strict", [False, True])
def test_visual_publication_without_host(monkeypatch, answer, status, strict):
    from shilu_rightbrain.read_first import encode
    monkeypatch.setattr("shilu_rightbrain.unified_read.render_region", lambda *a, **k: b"image")
    opts = dict(pdf=b"doc", pages=(1, 2), reader=lambda *_: dict(answer=answer, evidence=[{"page": 1}]))
    if strict:
        opts["strict_visual_citations"] = True
    if status not in (Status.VALID, Status.REFUSAL) or strict and status != Status.VALID:
        with pytest.raises(ExitRejected) as error:
            read(Track("launch"), **opts)
        receipt = error.value.receipt
        assert receipt.answer is None and receipt.pages.status == receipt.status == status
        if status == Status.OUT_OF_SCOPE:
            assert receipt.pages.invalid == (9,)
    else:
        result = read(Track("launch"), **opts)
        binding = result["binding"]
        assert result["answer"] == answer and binding["visual_page_audit"] == status.value
        assert binding.pop("binding") == sha256(encode(binding)).hexdigest()


@pytest.mark.parametrize("mention, allowed", [
    ("另见第十八页", False), ("页码：９９", False), ("详见P.12", False),
    ("第1至3页", False), ("pages 3 to 1", False), ("见第9\u200b9页", False),
    ("第1至999999999999页", False), ("第 18 页签", True),
    ("共 18 页", True), ("详见 P3", True), ("见第一页", True),
])
def test_visual_residual_references(mention, allowed):
    answer = "[Page 1] " + mention
    support = Support("doc", "owner", "pdf", "value", (1, 3))
    receipt = exit_gate(answer, pages=[1, 3], claims=[Claim("doc", "value", answer)],
                        packet=[support], subject="owner", domain="pdf")
    assert receipt.answer == (answer if allowed else None)

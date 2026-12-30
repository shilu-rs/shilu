"""Synthetic, in-memory protocol reads. No external store or model."""
import json

import pytest

from shilu_adapter import Adapter, OpenAITransport, ProtocolError, ReaderCapability
from shilu_adapter.boundary import Snapshot
from shilu_adapter.guard import search, source_groups, validate_answer
from shilu_adapter.protocol import digest

GUARDED = "thin+counterevidence"
SLOT = dict(scope="lab", subject="bridge", key="opening")
CAP = ReaderCapability(8192, ("text",), False, 1, 1, 1000, ("mail", "file"))


class Native:
    allow = {"mail", "file"}
    capabilities = dict(domain_id="local", store_id="demo")
    head = dict(capabilities, root="pin", epoch=0, searchable_s=5)
    bodies = {1: "Open the bridge.", 2: "撤回，除非通过复查。", 3: "Bridge inventory",
              4: "Confidential", 5: "The crossing must stay closed."}

    def __init__(self):
        self.calls = []

    def export(self, op, witnesses=()):
        if op == "diagnostics":
            return self.head
        assert op == "visibility"
        rows = [dict(w=w, seq=w, namespace="mail" if w == 1 else "file", r=1, source="same",
                     kind=1, visible=True, destroyed=False) for w in witnesses]
        return dict(self.head, rows=rows)

    def page(self, *ids, **fields):
        return dict(cursor="pin", revocation_epoch=0, evidence=[dict(w=w) for w in ids], **fields)

    def locate(self, **opts):
        self.calls.append(opts)
        if "order" not in opts:
            return self.page(2)
        if opts["query"] != "bridge":
            return self.page()
        assert opts["collapse"] == "all_revisions"
        if not opts.get("start"):
            return self.page(1, next_start=1, next_page_token="page2", reason="budget_truncated")
        assert opts["cursor"] == "pin" and opts["page_token"] == "page2"
        return self.page(3, 4, 5)

    def resolve(self, **opts):
        assert opts["limit"] == 32
        page = self.page(1, 5, conflict=True, unknown_after_erasure=False)
        for row in page["evidence"]:
            row.update(authority=1, challenged=False)
        return page

    def open(self, w, **opts):
        assert w != 4 and opts["cursor"] == "pin"
        page = self.page(w, read_sigma=dict(authorized=[w], opened=[w], delivered=[w]))
        text = self.bodies[w]
        sha = digest(text.encode())
        size = len(text.encode())
        page["evidence"][0].update(namespace="mail" if w == 1 else "file", source="same",
                                   revision=1, text=text, offset=0, kind=1, derived=False,
                                   length=size, total_bytes=size, quote_sha256=sha, range_sha256=sha)
        return page


class Reader:
    structured_citations = True

    def __init__(self, raw):
        self.raw = raw
        self.messages = None

    def __call__(self, messages, emit):
        self.messages = messages
        emit(self.raw[:3])
        emit(self.raw[3:])
        return self.raw


def adapter(client, reader=None):
    return Adapter(client, CAP, domain_id="local", transport=reader, privacy=lambda r: r["w"] != 4)


def claim(**overrides):
    return dict({"text": "Opening was withdrawn pending inspection.", "support": [5],
                 "conflict": [1], "boundary": [2], "relation": "reversal"}, **overrides)


def response(*claims):
    return json.dumps(dict(claims=claims, irrelevant=[dict(w=3, reason="inventory only")]))


def test_cross_source_claims_retain_all_roles_and_primary_only_boundary():
    assert OpenAITransport.structured_citations
    native = Native()
    raw = response(claim(), claim(relation="corroboration", support=[1, 5], conflict=[]))
    reader, tokens = Reader(raw), []
    result = adapter(native, reader).read("Status?", query="bridge", path=GUARDED, slot=SLOT,
                                          on_token=tokens.append)
    assert result["answers"] == tokens == [raw]
    assert result["citations"] == [5, 1, 2]
    assert result["guard_calls"] == 10
    assert {"conditional_scope", "conflicting_authority", "possible_reversal"} <= set(result["guard_flags"])
    assert "coverage_incomplete" not in result["guard_flags"]
    assert 2 not in result["guard_trace"] and 4 not in result["ledger"]["opened"]
    system, question, *originals = reader.messages
    assert system["role"] == "system" and "boundary" in system["content"]
    assert json.loads(system["content"].splitlines()[-1]) == {
        "required": [1, 5], "originals": [[2, 1], [1, 2], [5, 1], [3, 1]]}
    assert question["content"] == "Status?"
    assert [m["content"] for m in originals] == [native.bodies[w] for w in (2, 1, 5, 3)]
    assert "Confidential" not in json.dumps(reader.messages)


@pytest.mark.parametrize("raw", [
    response(claim(boundary=[])),  # silently dropped condition
    response(claim(conflict=[])),
    response(claim(conflict=[4])),
    response(claim(conflict=[True])),
    response(claim(conflict=[1, 1])),
    response(claim(), claim(relation="corroboration", support=[2, 5], conflict=[], boundary=[])),
    response(claim(), claim(relation="reversal", conflict=[2], boundary=[])),
    response(claim(), claim(relation="synthesis", conflict=[])),
    response(claim(relation="single")),
    response(claim()).replace('"claims":', '"claims":[],"claims":'),
    "unstructured",
])
def test_invalid_answer_never_streams(raw):
    tokens = []
    with pytest.raises(ProtocolError):
        adapter(Native(), Reader(raw)).read("Status?", query="bridge", path=GUARDED,
                                            slot=SLOT, on_token=tokens.append)
    assert tokens == []


def test_resolved_witness_cannot_be_dismissed_as_irrelevant():
    answer = response(claim())
    assert validate_answer(answer, {1: 1, 2: 2, 3: 3, 5: 2}, set()) == [5, 1, 2]
    with pytest.raises(ProtocolError):
        validate_answer(answer, {1: 1, 2: 2, 3: 3, 5: 2}, {3})


def test_source_identity_and_default_path():
    base = dict(namespace="file", source="one", revision=2)
    assert source_groups({1: base, 2: dict(base, source="two"), 3: dict(base, revision=1),
                          4: dict(base, namespace="mail"), 5: base}) == {1: 1, 2: 2, 3: 3, 4: 4, 5: 1}
    client, reader = Native(), Reader("text")
    result = adapter(client, reader).read("Status?", query="bridge", slot=SLOT)
    assert result["path"] == "thin" and len(client.calls) == 1
    assert result["answers"] == ["text"] and "citations" not in result
    assert reader.messages[0] == {"role": "user", "content": "Status?"}


def test_search_bounded_and_reopens_underrepresented_namespace():
    class Crowded(Native):
        def locate(self, query, namespaces, **opts):
            if query != "bridge":
                return self.page()
            if namespaces == ["mail"]:
                return self.page(1)
            return self.page(2, next_start=opts.get("start", 0) + 1)

    snap = Snapshot(Crowded(), "local", CAP.auth_clearance, lambda r: True)
    hits, _, flags, calls = search(snap, "bridge", None)
    assert set(hits) == {1, 2} and calls == 24
    assert "coverage_incomplete" in flags


def test_nonadvancing_native_cursor_is_rejected():
    client = Native()
    client.locate = lambda **opts: client.page(1, next_start=1)
    with pytest.raises(ProtocolError):
        adapter(client).read("Status?", query="bridge", path=GUARDED)


def test_offline_and_legacy_hosts_get_the_contract_without_a_false_attestation():
    offline = adapter(Native()).read("Status?", query="bridge", path=GUARDED, slot=SLOT)
    legacy = Reader("plain answer")
    legacy.structured_citations = False
    plain = adapter(Native(), legacy).read("Status?", query="bridge", path=GUARDED, slot=SLOT)
    assert plain["citation_request"] == offline["citation_request"]
    assert plain["citation_request"]["role"] == "system"
    assert "citations" not in plain and "citations" not in offline
    assert legacy.messages[0] == {"role": "user", "content": "Status?"}


def test_late_page_snapshot_change_aborts_before_reader():
    class Moved(Native):
        def locate(self, **opts):
            page = super().locate(**opts)
            if opts.get("start"):
                page["cursor"] = "other"
            return page

    reader = Reader(response(claim()))
    with pytest.raises(ProtocolError):
        adapter(Moved(), reader).read("Status?", query="bridge", path=GUARDED)
    assert reader.messages is None

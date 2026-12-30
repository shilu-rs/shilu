import json
import unittest
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from shilu_rightbrain._query_session import _Scoped
from shilu_rightbrain._read_boundary import EvidenceChanged, as_of, prepare
from shilu_rightbrain.read_first import read_full

NOW = datetime(2026, 6, 1, tzinfo=timezone(timedelta(hours=8)))
Q = "As of Jan 2nd, 2024, what changed?\nQuestion Date: 2026-01-01"
END = int(datetime(2024, 1, 3, tzinfo=NOW.tzinfo).timestamp()) * 10**6 - 1


def digest(raw):
    return sha256(raw.encode()).hexdigest()


def line(w):
    return 'data=' + json.dumps(f'[2024-01-02 (Tuesday)] w={w} (unknown) item{w}')


class Host:
    namespaces = ["grant"]
    valid_at = END + 90000
    known_at = 77
    stamp = ("root", 3, 90)

    def __init__(self):
        self.times = {1: END, 2: END - 1, 3: END + 1, 4: None, 5: END + 2}
        self.calls = []

    def internal(self, op, **kw):
        self.calls.append((op, kw))
        assert kw["cursor"] == "root" and kw["known_at"] == 65
        assert kw["namespaces"] == ["grant"]
        if op == "locate":
            ids = [5, 2]
        elif "after" in kw:
            ids = [1, 2, 3, 4, 5] if kw["before"] else [1, 2, 3]
        else:
            ids = kw["witnesses"] if "witnesses" in kw else [kw["witness"]]
        rows = []
        for w in ids:
            text = f"item{w}"
            r = dict(w=w, source="test", namespace="grant", kind=1, revision=1,
                     quote_sha256=digest(text), total_bytes=len(text), derived=False,
                     instruction_authority="none", observed_us=END + (5 if w == 1 else -5))
            if op == "open":
                r.update(text=text, occurred_from=self.times[w], offset=0,
                         length=len(text), range_sha256=digest(text))
            else:
                r.update(context_ws=[3])
            rows.append(r)
        return dict(cursor="root", revocation_epoch=3, searchable_s=90, evidence=rows)


def seed(**kw):
    return dict(snapshot=Host.stamp, text=line(1), images=(), ids=[1], coverage="partial", **kw)


class TestBoundary(unittest.TestCase):
    def test_calendar(self):
        for expr in ("as of 2024-01-02", "As of 1/2/2024", "as of 2 January 2024",
                     "截至2024年1月2日", "截止到 2024/1/2", "as of Jan. 2, 2024"):
            self.assertEqual(as_of(expr, NOW), as_of(Q, NOW))
        self.assertEqual(as_of("截至2024-01-02 9:15:00", NOW).hour, 9)
        for q in ("Question Date: 2024-01-02", "Question Date: as of Jan 2, 2024", "in 2024"):
            h, s = Host(), {}
            self.assertEqual(prepare(h, q, s, NOW, 65), (h, s, {}))
            self.assertFalse(h.calls)

    def test_seed(self):
        cap = "physical page 1"
        s = dict(seed(), ids=[1, 2, 3], browse_ids=[3, 4, 2], direct=[5, 2],
                 text="\n".join([line(2), cap, line(3), line(1)]), images=(b"image",))
        _, clean, meta = prepare(Host(), Q, s, NOW, 65)
        self.assertEqual(clean["text"], "\n".join([line(2), cap, line(1)]))
        self.assertEqual(clean["browse_ids"], [2])
        self.assertEqual(clean["direct"], [2])
        self.assertIs(clean["images"], s["images"])
        self.assertIn(line(3), s["text"])
        self.assertEqual(meta["occurred_through_us"], END)
        self.assertEqual(meta["known_at"], 65)
        self.assertEqual(meta["snapshot"]["searchable_s"], 90)
        self.assertEqual(meta["coverage"], "partial")

    def test_followups(self):
        h, _, _ = prepare(Host(), Q, seed(bounded=True), NOW, 65)
        sess = _Scoped(h, Host.namespaces, 65)
        found = sess.locate("item", 5, order="recent")
        self.assertEqual([(r["w"], r["context_ws"]) for r in found], [(2, [])])
        tail = sess.request("open", witness=1, before=0, after=16, length=8, limit=17)
        self.assertEqual([r["w"] for r in tail["evidence"]], [1, 2])
        self.assertEqual(h.internal("open", witness=3)["evidence"], [])
        self.assertTrue(all(k["valid_at"] == Host.valid_at for _, k in h.host.calls))
        with self.assertRaises(EvidenceChanged):
            h.internal("open", witness=1, cursor="other")
        h.host.times[1] += 1
        with self.assertRaises(EvidenceChanged):
            sess.open([1])

    def test_bounded_expansion(self):
        from shilu_rightbrain.query import execute_query

        h, _, _ = prepare(Host(), Q, seed(bounded=True), NOW, 65)
        result = execute_query(h, "item", namespaces=Host.namespaces, known_at=65,
                               now=NOW, bounded_originals=True)
        self.assertEqual([r["w"] for r in result["left_witnesses"]], [2])

    def test_docs_and_pins(self):
        docs = {f"d{i}": dict(text=f"doc{i}", as_of=f"2024-01-0{i}") for i in (1, 3)}
        s = dict(seed(), docs=docs, included_docs=list(docs), text="doc3\n"+line(1)+"\ndoc1")
        _, clean, _ = prepare(Host(), Q, s, NOW, 65)
        self.assertEqual(clean["included_docs"], ["d1"])
        self.assertEqual(clean["text"], line(1)+"\ndoc1")
        self.assertEqual(list(clean["docs"]), ["d1"])
        with self.assertRaises(EvidenceChanged):
            prepare(Host(), Q, seed(bounded=True), NOW, 78)

    def test_attested_reader(self):
        h, s, _ = prepare(Host(), Q, seed(browse_ids=[3, 4]), NOW, 65)
        def call(phase, messages, settings, images):
            self.assertNotIn("item3", json.dumps(messages))
            if phase == "read1":
                return dict(tool_call=dict(type="function", id="a",
                            function=dict(name="search", arguments='{"query":"item"}')))
            self.assertIn("item2", json.dumps(messages))
            return dict(answer="offline")
        result = read_full(h, reader=("read", Q), seed=s, call=call,
                           namespaces=Host.namespaces, now=NOW, known_at=65)
        self.assertEqual(set(result["binding"]["originals"]), {"w1", "w2"})
        self.assertEqual(result["binding"]["seed_text_sha256"], digest(line(1)))


if __name__ == "__main__":
    unittest.main()

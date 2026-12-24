from shilu_parsers import format_page_label
from shilu_parsers.visual_slot import VisualPageSlot, expand_adjacent_pages


def test_rich_visual_match_has_provenance_margin_and_calibration(tmp_path):
    slots = VisualPageSlot(tmp_path / "slots.db", revocation_epoch=7)
    digest = slots.add_page("doc", 1, b"page-one", [1, 0], "one.png")
    slots.add_page("doc", 2, b"page-two", [0, 1], "two.png")
    match = slots.search_visual_pages_rich([1, 0], top_k=1)[0]
    assert match.doc_source == "doc" and match.page_num == 1
    assert match.page_sha256 == digest and match.revocation_epoch == 7
    assert match.score > 0.99 and match.margin > 0 and match.abstain_reason is None
    assert match.label == "[PDF page 1]"

    empty = slots.search_visual_pages_rich([1, 0], doc_source="missing")
    assert empty[0].abstain_reason == "empty_slot"
    assert slots.search_visual_pages([1, 0], doc_source="missing") == []


def test_adjacent_page_fusion_is_bounded_by_pages_and_bytes():
    expanded = expand_adjacent_pages(
        [("doc", 2, 1.0, "two.png")],
        page_count=5,
        max_pages=2,
        text_by_page={2: "表格上半", 3: "表格下半", 4: "多余"},
        max_bytes=20,
    )
    assert [item["page_num"] for item in expanded] == [2, 3]
    assert [item["source"] for item in expanded] == ["direct", "adjacent"]
    assert [item["label"] for item in expanded] == ["[PDF page 2]", "[PDF page 3]"]
    assert len(expanded) <= 2
    assert sum(len(item["text"].encode()) for item in expanded) <= 20


def test_adjacent_pages_are_second_pass_and_direct_hits_keep_the_budget():
    expanded = expand_adjacent_pages(
        [1, 2, 4, 5],
        page_count=6,
        max_pages=4,
        text_by_page={page: f"p{page}" for page in range(1, 7)},
    )
    assert [item["page_num"] for item in expanded] == [1, 2, 4, 5]
    assert all(item["source"] == "direct" for item in expanded)
    assert format_page_label(6) == "[PDF page 6]"


def test_physical_selection_retains_direct_positions_and_visual_rank():
    import pytest
    from shilu_parsers.visual_slot import select_evidence_pages

    def choose(**overrides):
        options = {
            "explicit": [12],
            "visual": [23, 8, 9, 14, 40, 2],
            "lexical": [40, 2],
            "page_count": 40,
        }
        return select_evidence_pages(**(options | overrides))

    result = choose()
    assert result[:3] == [12, 23, 8] and len(result) == len(set(result)) == 5
    assert 40 in result and 9 in choose(lexical=[40])
    assert choose(explicit=[], visual=[]) == [40, 2]
    assert choose(explicit=[], visual=[], lexical=[]) == []
    assert choose(explicit=[8, 23, 8], limit=2) == [8, 23]
    with pytest.raises(ValueError):
        choose(visual=[0])


def test_layout_anchors_respect_numbering_and_skip_prose_mentions():
    from shilu_parsers.visual_slot import layout_anchors

    pages = [
        "We summarize Table 1 and Table 2.",
        "Table 1: Annual visits",
        "Table 2. Average cost",
        "Table 20: trend",
    ]
    assert layout_anchors("Compare Table 1 and Table 2", pages, [4, 1]) == [2, 3]
    assert layout_anchors("See Table 2", pages + ["Table 2: a repeat"], [1]) == []
    assert layout_anchors("Which is the second topic?", pages, [2, 1]) == [2, 3, 4]
    assert layout_anchors("What is the 3rd topic?", pages, [3]) == [3, 4]
    assert (
        layout_anchors("What is the second topic?", ["word " * 50, "tail"], [1]) == []
    )
    assert layout_anchors("Read FIG. 4A", ["Figure 4a: Diagram"], [1]) == [1]
    assert layout_anchors("Read chapter 8", ["Chapter 8.1: A subsection"], [1]) == []


def test_structured_field_navigation_does_not_count_prose_references():
    from shilu_parsers.visual_slot import layout_anchors

    pages = ["contact list", "mail@example.org", "www.example.com", "https://example.org www.example.net"]
    assert layout_anchors("Find email addresses", pages, [1]) == [2]
    assert layout_anchors("Which websites are listed?", pages, [1]) == [4, 3]
    assert not layout_anchors("Where is the contact list?", pages, [2])


def test_visual_overflow_is_bounded_only_for_cross_page_evidence():
    import pytest
    from shilu_parsers.visual_slot import select_evidence_pages

    def pick(**kw):
        return select_evidence_pages(**({"explicit": [], "visual": list(range(1, 14)),
                                         "lexical": [], "page_count": 13} | kw))

    assert len(pick()) == len(pick(limit=8, question="Which color?")) == 5
    assert pick(explicit=[10, 9, 8, 7, 6, 5])[:6] == [10, 9, 8, 7, 6, 5]
    assert len(pick(question="Count all the contacts")) == 8
    assert len(pick(question="一共有多少项？", limit=6)) == 6
    assert len(pick(question="How many?", limit=3)) == 3
    assert len(pick(explicit=[4]*20)) == 5
    for limit in (0, True, 9):
        with pytest.raises(ValueError):
            pick(limit=limit)

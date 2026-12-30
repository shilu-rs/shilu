import pytest

from shilu_rightbrain import query


@pytest.mark.parametrize(
    "question",
    [
        "What is the order in which the launches occurred?",
        "In which order did the teams finish?",
        "Give me a comprehensive summary of the launch",
        "What changed over the course of the launch?",
        "Summarise our discussions",
        "按先后顺序梳理发布进展",
    ],
)
def test_overview_cannot_stop_on_a_single_exact_hit(question):
    assert query.global_intent(question)
    assert not query.should_early_stop(question, [{"text": question}])


def test_topic_and_temporal_scope():
    for question in (
        "Give me a comprehensive summary of our conversations",
        "Can you list the order in which events occurred?",
        "请给我全面总结",
    ):
        assert not query._focus(question, None)
    assert query._focus("Give a comprehensive summary of Orchid", None) == {"orchid"}
    for question in (
        "What happened next?",
        "What was my earliest appointment?",
        "最早的会议",
    ):
        assert not query.should_early_stop(question, [{"text": question}])
    assert not query.global_intent("What was the order number?")


def test_quoted_prose_expands_without_turning_apostrophes_into_options():
    for question in (
        """Mira opened the door. What happens next? ["Mira didn't enter.", "She left."]""",
        """Mira opened the door. What happens next? ['Mira ran.', 'She left.']""",
        "Mira opened the door. What happens next? “Mira ran.” or “She left.”",
    ):
        assert not query.should_early_stop(question, [{"text": question}])
        stem, options = query._variants(question)
        assert "door" in stem and "left" not in stem
        assert "Mira" in options and "left" in options and "door" not in options
    assert query._variants('Who wrote "The Moonstone"?')[0] == "The Moonstone"
    assert not query._variants('Please find "ERR-184"')
    assert query.should_early_stop("Mira's project", [{"text": "Mira's project"}])

import pytest

from shilu_rightbrain.native_reader import EvidenceChanged
from shilu_rightbrain.on_demand import classify, redial_predict, redial_recall_at_5
from rfc002_store import Corpus, event


@pytest.mark.parametrize("flag", [False, None, 1, "true"])
def test_no_normal_path_or_truthy_enable(flag):
    assert classify(None, "question", pytest.fail, namespace="test") is None
    assert classify(None, "question", pytest.fail, namespace="test", on_demand=flag) is None
    assert redial_predict(None, 0, "question", pytest.fail, namespace="test", on_demand=flag) is None


def test_controls_share_exact_wrapper_and_log_evidence(binary, tmp_path):
    text = ["transfer from account\nlabel: send", "transfer to account\nlabel: receive"]
    rows = [event(t) for t in text] + [
        event("transfer <private>hidden</private>\nlabel: private"),
        event("transfer\nlabel: forbidden", namespace="other"),
        event("transfer hello"),
    ]
    messages = []
    def ask(prompt):
        messages.append(prompt)
        return {"label": "ABSTAIN"}
    with Corpus(binary, tmp_path, rows).reader() as host:
        for negative in (False, True):
            got = classify(host, "transfer", ask, namespace="test", on_demand=True, negative=negative)
            assert got["derived_bytes_to_reader"] == 0
            assert set(got["selected_w"]) == {1, 2}
            assert got["negative"] == negative and got["outcome"] == "evidence_abstention"
        blank = classify(host, "unrelatedword", pytest.fail, namespace="test", on_demand=True, negative=True)
        assert blank["outcome"] == "empty_retrieval" and blank["selected_w"] == []
        ood = classify(host, "transfer telescope", ask, namespace="test", on_demand=True, negative=True)
        assert ood["outcome"] == "evidence_abstention"
    assert len(messages) == 3 and messages[0] == messages[1]
    assert messages[2][0] == messages[0][0]
    assert messages[2][1]["content"] == messages[0][1]["content"] + " telescope"
    assert messages[0][1]["content"] == ("Retrieved examples:\n" + "\n\n".join(text)
                                        + "\n\nClassify this input:\ntransfer")


def test_competing_labels_under_budget(binary, tmp_path):
    rows = [event(f"account balance {i}\nlabel: balance") for i in range(12)]
    rows.append(event("account details\nlabel: profile"))
    with Corpus(binary, tmp_path, rows).reader() as host:
        got = classify(host, "account balance", lambda _: {"label": "profile"},
                       namespace="test", on_demand=True, budget=70)
        assert len(got["selected_w"]) == 2 and 13 in got["selected_w"]


@pytest.mark.parametrize("movie", [False, True])
def test_generation_inside_native_pin(binary, tmp_path, movie):
    text = "account film " + "long " * 500 + "\nlabel: example"
    corpus = Corpus(binary, tmp_path, [event(text)])
    with corpus.reader() as host:
        def generate(messages):
            assert text in messages[1]["content"]
            assert host.process.poll() is None
            corpus.forget()
            return {"movies": ["A"]} if movie else {"label": "example"}
        with pytest.raises(EvidenceChanged):
            if movie:
                redial_predict(host, 9, "film", generate, namespace="test", on_demand=True)
            else:
                classify(host, "account", generate, namespace="test", on_demand=True)


CATALOG = {"<http://dbpedia.org/resource/King_Kong_(1933_film)>": 1,
           "King Kong (2005)": 2, "Moon (film)": 3, "Sunrise (1927 film)": 4}


def test_redial_per_item_years_and_rank_cutoff(binary, tmp_path):
    with Corpus(binary, tmp_path, [event("cinema dialogue")]).reader() as host:
        def predict(qi, titles):
            return redial_predict(host, qi, "cinema", lambda _: {"movies": titles},
                                  namespace="test", on_demand=True)
        predictions = [predict(42, ["King Kong", "Moon", "Moon", "Sunrise (2001)", "?", "King Kong (2005)"]),
                       predict(8, ["king kong (1933)", "King Kong", "Sunrise"])]
    gold = {8: [1, 2, 4], 42: [2, 3]}
    result = redial_recall_at_5(gold, predictions, CATALOG)
    assert result["recall_at_5"] == pytest.approx((2/3 + 1/2)/2)
    a, b = result["items"]
    assert (a["qi"], a["movies"], a["resolved_ids"], a["matched_ids"]) == (
        8, predictions[1]["movies"], ["1", None, "4"], ["1", "4"])
    assert (b["qi"], b["resolved_ids"], b["gold_ids"]) == (42, [None, "3", "3", None, None], ["2", "3"])
    assert result == redial_recall_at_5(gold, predictions[::-1], dict(reversed(list(CATALOG.items()))))
    assert all(p["selected_w"] == [1] and p["derived_bytes_to_reader"] == 0 for p in predictions)


@pytest.mark.parametrize("indices", [[1], [1, 1], [1, 2, 3], [1, 3], [True, 2]])
def test_redial_rejects_partial_duplicate_and_foreign_items(indices):
    with pytest.raises(ValueError):
        redial_recall_at_5({1: [1], 2: [2]}, [{"qi": i, "movies": []} for i in indices], CATALOG)

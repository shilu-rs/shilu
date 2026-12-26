"""Image budget and invalid page tests split from test_agentic.py for LOC headroom."""

import pytest
from test_agentic import PNG, STOP, Host, read, script, seed


@pytest.mark.parametrize("action", [
    {"op": "page", "page": True}, {"op": "page", "page": 0},
    {"op": "page", "page": 3}, {"op": "page", "page": 1.0},
    {"op": "page", "page": 1, "dpi": 500}, {"op": "thumbnails", "start": 1},
    {"op": "crop", "page": 1, "box": [0, 0, 1, 1]},
])
def test_invalid_image_request_never_renders(action):
    with pytest.raises(ValueError, match="invalid native action sequence"):
        read(Host(), script(action), pdf=b"doc", page_count=2, initial=seed(),
             render=lambda *a, **kw: pytest.fail("unexpected render"))


@pytest.mark.parametrize("full", ["count", "bytes"])
def test_image_budget_cannot_earn_page_credit(full):
    images = (PNG,) * 16 if full == "count" else (PNG,)
    initial = seed(images=images, text="\n".join(f"physical page {i+1}" for i in range(len(images))))

    def render(*args, **kwargs):
        assert full == "bytes"
        return PNG + bytes(24 << 20)

    result = read(Host(), script({"op": "page", "page": 1}, STOP), pdf=b"doc",
                  page_count=2, initial=initial, render=render)
    assert result["images"] == images and not result["pages"] and result["text"] == initial["text"]
    assert result["trace"]["image_bytes"] == sum(map(len, images))
    assert "page" not in result["trace"]["steps"][0]


def test_invalid_seed_or_render_does_not_become_an_invalid_action():
    for initial in (seed(text="风" * 6000), seed(images=(PNG,) * 17), seed(images=(b"junk",))):
        with pytest.raises(ValueError):
            read(Host(), script(), initial=initial)
    with pytest.raises(ValueError):
        read(Host(), script({"op": "page", "page": 1}), pdf=b"doc", page_count=1,
             initial=seed(), render=lambda *a, **kw: b"not PNG")

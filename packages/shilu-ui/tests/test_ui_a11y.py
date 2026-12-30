import pytest
import json
import threading


def test_a11y_keyboard_erasure_flow(browser, store):
    """End-to-end screen-reader (ARIA live/roles/focus) & real pure-keyboard verification."""
    from shilu_ui.server import serve

    def tab_until(page, predicate_js, limit=45):
        for _ in range(limit):
            if page.evaluate(predicate_js):
                return
            page.keyboard.press("Tab")
        raise AssertionError(f"Keyboard Tab did not reach target: {predicate_js}")

    with serve(store[0], ["clip", "file"], 0, gaps=["external-mail"]) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            p = browser.new_page(locale="en-US")
            p.set_default_timeout(6000)
            p.goto(server.url)
            p.wait_for_selector(".rows[role='listbox'] .row[role='option']")
            assert p.locator(".rows[role='listbox']").count() == 1
            assert p.locator(".rows[role='listbox'] button, .rows[role='listbox'] textarea").count() == 0
            assert p.locator("#notice[role='status'][aria-live='polite']").count() == 1
            assert p.locator("#sr[role='status'][aria-live='polite']").count() == 1

            p.keyboard.press("/")
            assert p.evaluate("() => document.activeElement.id") == "q"
            p.keyboard.type("zzzznotfound")
            p.wait_for_function("() => (document.querySelector('#sr')?.textContent || '').includes('No match')")
            sr_empty = p.locator("#sr").inner_text()
            assert "No match" in sr_empty and "Source not covered" in sr_empty and "external-mail" in sr_empty

            p.keyboard.press("Control+a")
            p.keyboard.press("Meta+a")
            p.keyboard.press("Backspace")
            p.wait_for_function("() => document.querySelectorAll('.row').length >= 2")
            tab_until(p, "() => document.activeElement?.getAttribute('role') === 'option'")
            first_w = p.evaluate("() => document.activeElement.dataset.w")
            p.keyboard.press("ArrowDown")
            p.wait_for_function("(w) => document.activeElement?.dataset?.w && document.activeElement.dataset.w !== w", arg=first_w)
            second_w = p.evaluate("() => document.activeElement.dataset.w")
            assert p.evaluate("() => document.activeElement.getAttribute('aria-selected')") == "true"
            p.wait_for_function("(w) => (document.querySelector('article')?.textContent || '').includes('w=' + w)", arg=second_w)
            p.keyboard.press("End")
            p.keyboard.press("Home")
            p.wait_for_function("(w) => document.activeElement?.dataset?.w === w", arg=first_w)
            p.keyboard.press("ArrowDown")
            p.wait_for_function("(w) => document.activeElement?.dataset?.w === w", arg=second_w)

            p.keyboard.press("Tab")
            assert p.evaluate("() => document.activeElement?.type === 'checkbox'")
            p.keyboard.press("Space")
            assert p.evaluate("() => document.activeElement.checked === true")
            p.keyboard.press("Space")
            assert p.evaluate("() => document.activeElement.checked === false")
            p.keyboard.press("Shift+Tab")
            assert p.evaluate("() => document.activeElement?.dataset?.w") == second_w

            p.keyboard.press("e")
            p.wait_for_selector("dialog[aria-labelledby='modal-title']")
            assert f"w={second_w}" in p.locator("dialog").inner_text()
            assert "Preview erasure" in p.locator("dialog .dialog-status").inner_text()

            for _ in range(10):
                p.keyboard.press("Tab")
                assert p.evaluate("() => document.activeElement?.closest('dialog') !== null")
            for _ in range(6):
                p.keyboard.press("Shift+Tab")
                assert p.evaluate("() => document.activeElement?.closest('dialog') !== null")
            p.keyboard.press("Escape")
            p.wait_for_function("() => !document.querySelector('dialog')")
            assert p.evaluate("() => document.activeElement?.dataset?.w") == second_w

            p.keyboard.press("/")
            p.keyboard.type("secret")
            p.wait_for_function("() => document.querySelectorAll('.row').length === 1")
            p.wait_for_selector("article blockquote")
            assert "secret" in p.locator("article blockquote").inner_text()
            tab_until(p, "() => document.activeElement?.getAttribute('role') === 'option'")
            p.keyboard.press("e")
            p.wait_for_selector("dialog button.danger")
            assert "plaintext_unerasable" in p.locator("dialog").inner_text()
            tab_until(p, "() => document.activeElement?.matches('dialog button.danger')", limit=15)
            p.keyboard.press("Enter")

            p.wait_for_selector("#unlock")
            assert p.evaluate("() => document.activeElement.id") == "unlock"
            sr_lock = p.locator("#sr").inner_text()
            assert "No longer readable" in sr_lock and "Epoch 1" in sr_lock and "Locked" in sr_lock

            p.keyboard.press("Enter")
            p.wait_for_selector(".row")
            assert p.evaluate("() => document.activeElement !== document.body")
            assert "secret" not in p.content()
            tab_until(p, "() => document.activeElement?.id === 'dependencies'", limit=60)
            p.keyboard.press("Enter")
            p.wait_for_selector("main details")
            assert "Epoch 1" in p.locator("main").inner_text()
            p.wait_for_function("() => (document.querySelector('#sr')?.textContent || '').includes('No longer readable')")
            p.close()
        finally:
            server.shutdown()
            thread.join()


def test_erasure_visibility_race_and_partial_receipt_denominator(browser, ui):
    """Visibility-triggered polling cannot drop a /forget receipt, and partial/0-epoch failures lock with exact requested denominator."""
    p = browser.new_page(locale="en-US")
    p.set_default_timeout(6000)
    p.goto(ui)
    p.wait_for_selector(".row")
    head_during_forget = {"count": 0}
    in_forget = {"active": False}

    def intercept_head(route):
        if in_forget["active"]:
            head_during_forget["count"] += 1
        route.continue_()

    def intercept_forget_partial(route):
        in_forget["active"] = True
        p.evaluate("() => { Object.defineProperty(document, 'hidden', {configurable: true, value: false}); document.dispatchEvent(new Event('visibilitychange')); }")
        body = json.loads(route.request.post_data)
        assert len(body["ids"]) == 2
        in_forget["active"] = False
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"receipts": [{"epoch": 1, "verified": True}], "failed": body["ids"][1], "epoch": 1, "seq": 5, "store_id": "s", "allow": ["clip", "file"]}),
        )

    p.route("**/head", intercept_head)
    p.route("**/forget", intercept_forget_partial)
    boxes = p.locator(".row input[type='checkbox']")
    boxes.nth(0).check()
    boxes.nth(1).check()
    p.click("#batch button.danger")
    p.wait_for_selector("dialog button.danger")
    p.click("dialog button.danger")
    p.wait_for_selector("#unlock")
    assert head_during_forget["count"] == 0
    sr_partial = p.locator("#sr").inner_text()
    assert "1/2" in sr_partial and "Epoch 1" in sr_partial and "Locked" in sr_partial

    p.unroute("**/forget")
    p.route(
        "**/forget",
        lambda route: route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"receipts": [], "failed": 1, "epoch": 0, "seq": 4, "store_id": "s", "allow": ["clip", "file"]}),
        ),
    )
    p.click("#unlock")
    p.wait_for_selector(".row")
    boxes = p.locator(".row input[type='checkbox']")
    boxes.nth(0).check()
    boxes.nth(1).check()
    p.click("#batch button.danger")
    p.wait_for_selector("dialog button.danger")
    p.click("dialog button.danger")
    p.wait_for_selector("#unlock")
    sr_zero = p.locator("#sr").inner_text()
    assert "0/2" in sr_zero and "Epoch 0" in sr_zero and "Locked" in sr_zero
    p.close()


def tab_to(p, selector, key="Tab"):
    for _ in range(40):
        if p.locator(selector+":focus").count():
            return
        p.keyboard.press(key)
    pytest.fail(f"Unreachable by {key}: {selector}")


def test_a11y_epoch_before_receipt(page,monkeypatch):
    """A polling lock must clear immediately, then disclose only verification counts."""
    from shilu_ui.adapter import Projection
    finish=threading.Event()
    original=Projection.forget
    def delayed(self,**data):
        result=original(self,**data)
        finish.wait(10)
        return result
    monkeypatch.setattr(Projection,"forget",delayed)
    page.keyboard.press("e")
    page.wait_for_selector("dialog")
    tab_to(page,"dialog button.danger")
    page.keyboard.press("Enter")
    try:
        page.wait_for_selector("#unlock:focus")
        assert "secret" not in page.content()
        assert "pending" in page.inner_text("#sr")
    finally:
        finish.set()
    page.locator("#sr").filter(has_text="1/1").wait_for(state="attached")
    assert "Epoch 1" in page.inner_text("#sr") and "secret" not in page.content()

def test_a11y_stale_preview_and_description(page, store):
    page.keyboard.press("e")
    page.wait_for_selector("dialog #impact")
    assert page.get_attribute("dialog", "aria-describedby") == "impact"
    impact = page.inner_text("#impact")
    assert all(label in impact for label in ("Permanent", "w=3", "Unit", "Related decisions")), impact
    assert page.locator("dialog button:focus").inner_text() == "Cancel"
    store[1]("clip", "changed")
    tab_to(page, "dialog button.danger")
    page.keyboard.press("Enter")
    page.wait_for_selector("dialog [role=alert] button:focus")
    assert "preview again" in page.inner_text("dialog [role=alert]")
    assert "secret" in store[1]("open", "3")


def test_a11y_narrow_search_enter_uses_current_query(page):
    page.set_viewport_size(dict(width=390, height=844))
    page.keyboard.press("Escape")
    page.keyboard.press("/")
    page.keyboard.type("Monday")
    page.keyboard.press("Enter")
    page.wait_for_selector("article:focus blockquote")
    assert "Monday" in page.inner_text("article")
    assert page.url.endswith("#/w/1")
    page.keyboard.press("Escape")
    page.wait_for_selector(".row.selected:focus")

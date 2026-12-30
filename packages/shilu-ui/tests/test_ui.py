import json
import re
import subprocess
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from .conftest import ROOT, SLOT, SRC

APP = SRC / "shilu_ui"


def rpc(url, op, **data):
    req = Request(url.rsplit("/",2)[0]+"/"+op, json.dumps(data).encode(), {"Content-Type":"application/json",
                  "Origin":url.rsplit("/",2)[0],"Cookie":"shilu="+url.split("/")[-2]})
    with urlopen(req) as r:
        assert r.headers["Cache-Control"] == "no-store"
        return json.load(r)


@pytest.mark.parametrize("gate", ["ban-font","ban-copy","ban-color","ban-sql","ban-logo","gate-pwa"])
def test_static(gate):
    files = {p.name:p.read_text() for p in APP.iterdir() if p.is_file() and p.suffix!=".png"}
    all_code = "\n".join(files.values())
    assert files
    if gate == "ban-logo":
        for name in ["logo.svg","logo-dark.svg"]:
            assert files[name] == (ROOT/"docs/assets"/name).read_text()
            assert name in files["local.js"]
        assert re.search(r"img\s*\{[^}]*28px[^}]*28px[^}]*background:\s*transparent",files["style.css"])
    if gate == "ban-font":
        assert "Georgia" not in all_code and "PingFang SC" in all_code
    if gate == "ban-copy":
        assert not re.search("0 Write Tokens|0 Text Vectors|Local Only|eyebrow", all_code, re.I)
    if gate == "ban-color":
        for cls in ["danger","retired"]:
            assert re.search(r"\."+cls+r"\b[^{]*\{[^}]*color:\s*var\(--danger\)",files["style.css"])
    if gate == "ban-sql":
        assert not re.search(r"sqlite3|\.db\b|version\s*==\s*4", all_code, re.I)
    if gate == "gate-pwa":
        bundle = files["kernel.js"] + files["readonly.js"]
        assert not re.search("POST|erase|forget|logical|localStorage|fetch|confirm",bundle,re.I)
        for slot in ["briefSlot","detailSlot"]:
            assert slot+": null" in files["readonly.js"]


@pytest.mark.parametrize("event", ["offline","401","403","epoch","pagehide"])
def test_gate_clear(page, event):
    page.fill("#q","secret")
    if event.isdigit():
        page.route("**/head", lambda r:r.fulfill(status=int(event)))
    elif event == "epoch":
        page.route("**/head", lambda r:r.fulfill(json={"epoch":99}))
    else:
        page.evaluate("e => dispatchEvent(new Event(e))",event)
    page.wait_for_selector("#unlock")
    assert "secret" not in page.content() and not page.query_selector("input")
    assert page.evaluate("import('./local.js').then(m=>m.retained())") == 0
    page.wait_for_timeout(200)
    assert not page.query_selector("blockquote")


@pytest.mark.parametrize("width", [1220,390])
def test_gate_i18n(page,width):
    page.set_viewport_size(dict(width=width,height=844))
    for dark in (False, True):
        page.evaluate("""d => {
          document.documentElement.classList.toggle('dark',d)
          document.querySelector('blockquote').textContent='中文日本語 العربية English👨‍👩‍👧‍👧'.repeat(80)
          for (const b of document.querySelectorAll('.task')) if (!b.dataset.long) {
            b.textContent+=b.textContent; b.dataset.long=1
          }
        }""",dark)
        assert page.evaluate(r"""() => {
          const rgb=s=>s.match(/[\d.]+/g).map(Number)
          const lum=c=>c.slice(0,3).reduce((a,n,i)=>a+[.2126,.7152,.0722][i]*
            (n<=10?n/3294.6:((n/255+.055)/1.055)**2.4),.05)
          return document.documentElement.scrollWidth<=innerWidth &&
           [...document.querySelectorAll('button,blockquote,h2,small,label')].every(e=>{
             if(!e.clientWidth)return true
             let b=e, bg
             do { bg=rgb(getComputedStyle(b).backgroundColor); b=b.parentElement }while(b && bg[3]===0)
             const r=lum(rgb(getComputedStyle(e).color))/lum(bg)
             const pass=(bg.length===4 || Math.max(r,1/r)>=4.5) && (e.tagName!=='BUTTON' ||
                getComputedStyle(e).whiteSpace==='nowrap' && e.scrollWidth<=e.clientWidth+1)
             if(!pass) throw new Error([e.outerHTML.slice(0,150),r,e.scrollWidth,e.clientWidth].join(" "))
             return pass
           })
        }""")
    page.click("#lang")
    page.wait_for_function("document.documentElement.lang==='zh-CN'")
    assert page.evaluate("import('./kernel.js').then(m=>m.short('👨‍👩‍👧‍👧测试',1))") == "👨‍👩‍👧‍👧…"


def test_gate_brief_zero_llm(page,ui):
    requests = []
    page.on("request", lambda r:requests.append(r.url))
    page.click("#brief")
    page.wait_for_selector(".brief a")
    assert "derived=true, instruction_authority=none" in page.locator(".brief p").first.get_attribute("aria-description")
    assert page.locator(".brief .warn").count()
    assert all(r.startswith(ui.rsplit("/",2)[0]+"/") for r in requests)
    assert not page.query_selector("#generate")
    page.click("#prompt")
    clip=page.evaluate("navigator.clipboard.readText()")
    assert re.search(r"\[\d{4}-\d\d-\d\d · clip · w=3\]",clip)
    assert "quote_sha256=" in clip and "http" not in clip and "secret" not in clip
    page.click("#destroy")
    assert not page.query_selector(".brief a")


def test_gate_brief_epoch(page,store):
    page.click("#brief")
    page.wait_for_selector(".brief a")
    assert "secret" in page.inner_text("main")
    page.click('[data-ns="file"]')
    page.wait_for_function("!document.body.innerText.includes('secret')")
    page.click('[data-ns="clip"]')
    page.wait_for_selector(".brief a")
    run = store[1]
    cmd = ["forget","--witness","3","--format","json"]
    run(*cmd,"--expected",json.loads(run(*cmd))["plan"])
    page.wait_for_selector("#unlock")
    assert page.evaluate("import('./local.js').then(m=>m.retained())") == 0
    page.click("#unlock")
    page.wait_for_selector(".row")
    assert "secret" not in page.content()


def test_native(ui,store):
    from shilu_ui.server import serve
    with pytest.raises(ValueError):
        serve(store[0],["clip"],0,"0.0.0.0")
    assert urlopen(ui).headers["Cache-Control"] == "no-store"
    with pytest.raises(HTTPError):
        urlopen(Request(ui+"head",b"{}"))
    assert "LEXICAL_VERSION: u32 = 8" in (ROOT/"crates/shilu-read/src/lib.rs").read_text()
    assert [i["w"] for i in rpc(ui,"timeline",query="alpha",ns="clip")["items"]] == [1,2,3]
    rows = rpc(ui,"timeline",query="alpha",ns="clip",order="recent")["items"]
    assert [i["w"] for i in rows] == [3,2,1]
    assert [i["w"] for i in rpc(ui,"timeline",source=rows[0]["source"])["items"]] == [3]
    assert rpc(ui,"timeline",time_to=1)["items"] == []
    assert rpc(ui,"open",w=3)["item"]["text"].endswith("机密")
    with pytest.raises(HTTPError):
        rpc(ui,"open",ns="file",w=3)
    assert rpc(ui,"dependencies")["heads"][0]["conflict"]
    assert rpc(ui,"dependencies",as_of=2,valid_at=1)["heads"][0]["active"] == [1]
    review = dict(w=1,slot=SLOT)
    old = rpc(ui,"review",**review)
    assert len(old["choices"]) == 2
    store[1]("remember","--json",json.dumps(dict(SLOT,text="alpha Wednesday")))
    with pytest.raises(HTTPError):
        rpc(ui,"confirm",**review,seal=old["seal"])
    new = rpc(ui,"review",**review)
    assert len(new["choices"]) == 3
    result = rpc(ui,"confirm",**review,seal=new["seal"])
    assert result["g5"]["status"] == "VALID"
    assert [e["w"] for e in result["resolve"]["evidence"]] == [1]
    next_choice = dict(w=3,slot=SLOT)
    seal = rpc(ui,"review",**next_choice)["seal"]
    result = rpc(ui,"confirm",**next_choice,seal=seal)
    assert result["resolve"]["evidence"][0]["w"] == 3
    assert rpc(ui,"check",receipt=result["receipt"])["g5"]["status"] == "VALID"


def test_batch(ui,store):
    plan = rpc(ui,"preview",ids=[1,3])
    assert len(plan["targets"]) == 2 and plan["targets"][0]["retired_action_ids"]
    with pytest.raises(HTTPError):
        rpc(ui,"forget",ids=[1,2],seal=plan["seal"])
    store[1]("clip","late")
    with pytest.raises(HTTPError):
        rpc(ui,"forget",ids=[1,3],seal=plan["seal"])
    plan = rpc(ui,"preview",ids=[1,3])
    result = rpc(ui,"forget",ids=[1,3],seal=plan["seal"])
    assert result["epoch"] == 2
    assert rpc(ui,"recheck",epoch=2)["verified"]
    assert [r["verified"] for r in result["receipts"]] == [True,True]
    assert rpc(ui,"dependencies")["events"][-1]["epoch"] == 2
    assert rpc(ui,"dependencies")["counts"] == [2,2]
    assert {i["w"] for i in rpc(ui,"timeline")["items"]}.isdisjoint([1,3])


def test_install_and_quicksearch(page,ui):
    manifest = json.load(urlopen(ui+"manifest.webmanifest"))
    assert manifest["display"]=="standalone" and manifest["scope"]==manifest["start_url"]=="/"
    for n in [180,192,512]:
        assert urlopen(ui+str(n)+".png").read()[16:24]==n.to_bytes(4,"big")*2
    assert {"logo.svg","logo-dark.svg"} <= {i["src"] for i in manifest["icons"]}
    page.goto(ui+"quicksearch")
    page.wait_for_selector("#q")
    requests=[]
    page.on("request",lambda r:requests.append(r.url))
    page.dispatch_event("#q","compositionstart")
    page.fill("#q","not-yet")
    page.wait_for_timeout(300)
    assert not page.query_selector(".row") and not any(x.endswith("/timeline") for x in requests)
    page.fill("#q","alpha")
    page.dispatch_event("#q","compositionend")
    page.wait_for_selector(".row")
    assert page.locator(".row").count()==3
    assert "Historical quote" in page.inner_text("main") and "Needs review" in page.inner_text("main")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    page.wait_for_selector("blockquote")
    assert not page.query_selector("article, iframe, object, embed, .row img")
    page.keyboard.press("Control+c")
    page.wait_for_function("async()=> (await navigator.clipboard.readText()).includes(' · clip · w=2]')")
    page.keyboard.press("Escape")
    assert not page.query_selector(".row")
    page.evaluate("dispatchEvent(new Event('blur'))")
    page.wait_for_selector("#unlock")


def test_refutation_and_agent(ui,store):
    result=rpc(ui,"refute",slot=SLOT,valid_at=1,as_of=2)
    assert [x["w"] for x in result["then"]["evidence"]]==[1]
    assert result["hindsight"]["conflict"] and not result["g5"]["reusable"]
    assert rpc(ui,"refute",slot=SLOT,valid_at=1)["then"] is None
    store[1]("remember","--agent","--json",json.dumps(dict(SLOT,text="proposal")))
    with pytest.raises(HTTPError):
        rpc(ui,"review",w=5,slot=SLOT)


def test_owner_dialog(page):
    page.click("article .decision > summary")
    page.click("article .decision details summary")
    for key,val in zip(["slot","subject","key"],SLOT.values()):
        page.fill(f"article [name={key}]",val)
    page.click("article .primary")
    page.wait_for_selector("dialog .pair")
    assert page.locator("dialog blockquote").count()==3
    page.click("dialog .primary")
    page.wait_for_selector("dialog .active")
    assert "VALID" in page.inner_text("dialog")
    page.keyboard.press("Escape")
    page.keyboard.press("e")
    page.wait_for_selector("dialog .danger")
    page.click("dialog button.danger")
    page.wait_for_selector("#unlock")
    page.click("#unlock")
    page.wait_for_selector(".row")
    assert "Originals verified unreadable" in page.inner_text("#notice")
    page.click("#dependencies")
    page.wait_for_selector("main details")
    page.click("main summary")
    page.click("main details button")
    page.wait_for_selector("main details .active")
    assert "secret" not in page.content()


@pytest.mark.parametrize("ui",["fixture"],indirect=True)
def test_local_brief(page,monkeypatch):
    from shilu_ui import server
    calls=[]
    def generate(port,model,rows):
        calls.append(rows)
        return {"3":"Summary.","1":"Replace conflict","4":"Outside grant"}
    monkeypatch.setattr(server,"generate",generate)
    page.click('[data-ns="clip"]')
    page.click("#brief")
    page.wait_for_selector("#generate")
    assert not calls
    page.click("#generate")
    page.wait_for_selector(".brief p:has-text('Summary.') a[href='#/w/3']")
    assert list(calls[0])==["3"] and len(calls)==1
    assert "Replace conflict" not in page.content() and "Outside grant" not in page.content()
    page.click("#destroy")
    assert "Summary." not in page.content()


def test_large_query_and_empty(monkeypatch):
    from shilu_ui.adapter import Projection
    api = Projection([], ["clip"])
    monkeypatch.setattr(api, "export", lambda *a, **k: dict(root="r", heads=[], rows=[]))
    calls = []
    def locate(op, **kw):
        calls.append(kw)
        return dict(total=100001, evidence=[], visible_empty=False, next_start=None,
                    unknown_after_erasure=False)
    monkeypatch.setattr(api, "read", locate)
    result = api.timeline(query="needle")
    assert result["order"] == "relevance" and all(c["time_from"] is None for c in calls)
    assert result["empty"] != "noMatch"
    monkeypatch.setattr(api, "read", lambda *a, **k: dict(total=0, visible_empty=True,
                        evidence=[], next_start=None, unknown_after_erasure=False))
    assert api.timeline()["empty"] == "visibleEmpty"


def test_tail_and_decision(ui, store):
    store[1]("clip", "background " * 400 + "needle")
    assert "needle" in rpc(ui,"timeline",query="needle")["items"][0]["text"]
    assert "Tuesday" in rpc(ui,"dependencies")["heads"][0]["summary"]
    assert {r["w"] for r in rpc(ui,"timeline",query="launch")["items"]} == {1,2}
    assert rpc(ui,"timeline",ns="clip,file")["items"]
    with pytest.raises(HTTPError):
        rpc(ui,"timeline",ns="clip,private")


def test_reading_and_filters(page,ui,store):
    records = [dict(logical=str(i),text="neighbor "+str(i)) for i in range(13)]
    records[6].update(text="background "*90+"needle", occurred_from=1700000000000000,
                      private_meta={"speaker":"assistant"})
    data = dict(namespace="file",source="thread",records=records)
    subprocess.run([*store[0],"import","--jsonl","-"],input=json.dumps(data)+"\n",text=True,check=True)
    item = rpc(ui,"open",w=11)["item"]
    assert [x["w"] for x in item["context"]] == list(range(7,16))
    assert len(rpc(ui,"open",w=11,before=16,after=16)["item"]["context"]) == 13
    with pytest.raises(HTTPError):
        rpc(ui,"open",w=11,before=17)
    page.fill("#q","needle")
    page.wait_for_selector(".row mark")
    page.wait_for_selector("article .hit mark")
    assert not page.locator(".proof").evaluate("e=>e.open")
    assert page.inner_text(".row mark") == "needle"
    assert page.inner_text(".row time") == page.inner_text("article time")
    assert "2023" in page.inner_text("article time") and "Captured" not in page.inner_text("article time")
    assert page.locator("article .neighbor").count() == 8
    page.click("article .conversation button:first-child")
    page.locator("article .neighbor").nth(9).wait_for()
    assert page.locator("article .neighbor").count()==10
    page.click("#cite")
    page.wait_for_function("async()=> (await navigator.clipboard.readText()).includes('2023-11')")
    page.evaluate("window.originalQ=document.querySelector('#q')")
    page.click('[data-humans=true]')
    page.wait_for_selector("#list p")
    assert not page.query_selector(".row")
    assert page.evaluate("document.activeElement===originalQ && originalQ.value==='needle'")
    page.click('[data-humans=false]')
    page.wait_for_selector(".row mark")
    page.fill("#q","Tuesday")
    page.click("#decisions")
    page.wait_for_selector(".row h3 mark")
    assert "Tuesday" in page.inner_text(".row h3")


def test_labels_and_groups(browser,store,tmp_path):
    from shilu_ui.server import serve
    path = tmp_path/"labels.json"
    path.write_text(json.dumps(dict(groups=[dict(id="chat",label={"en":"Chats","zh-CN":"聊天"})],
        namespaces={n:dict(group="chat",label=n.title()+" messages") for n in ["clip","file","private"]})))
    allow = ["clip","file"]+[f"sample-{i}" for i in range(13)]
    with serve(store[0],allow,0,labels_json=path,gaps=["missing"]) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            assert "private" not in rpc(server.url,"head")["labels"]["namespaces"]
            p=browser.new_page(locale="en-US",viewport=dict(width=1220,height=780))
            p.set_default_timeout(8000)
            p.goto(server.url)
            p.wait_for_selector(".row")
            assert not p.locator(".sources details").evaluate("e=>e.open")
            assert p.locator("#dependencies").bounding_box()["y"] < 744
            p.click(".sourceGroup button:first-child")
            assert p.inner_text('[data-ns="clip"]')=="Clip messages"
            p.click('[data-ns="clip,file"]')
            p.wait_for_selector(".row")
            assert p.locator(".row").count()==4 and p.is_visible('[data-ns="clip"]')
            p.fill("#q","nothingmatched")
            p.wait_for_selector("#list .warn")
            assert "missing" in p.inner_text("#list")
            p.close()
        finally:
            server.shutdown()
            thread.join()


def test_incomplete_and_pagination(monkeypatch):
    from shilu_ui.adapter import Projection
    api=Projection([],["clip"])
    head=dict(SLOT,active=[],incomplete=True)
    act=dict(SLOT,authority=1,value_w=1,a=1,erased=False)
    def export(op,**kw):
        if op=="authority":
            return dict(root="r",heads=[head],rows=[act])
        return dict(rows=[dict(w=i) for i in kw["witnesses"]])
    monkeypatch.setattr(api,"export",export)
    def read(op,**kw):
        if op=="open":
            return [dict(w=i,source="abc",observed_us=1,text="test") for i in kw["witnesses"]]
        start=kw.get("start",0)
        return dict(total=100,evidence=[dict(w=i+1) for i in range(start,min(100,start+kw["limit"]))],
                    next_start=None,visible_empty=False,unknown_after_erasure=False)
    monkeypatch.setattr(api,"read",read)
    monkeypatch.setattr(api,"excerpts",lambda ids:{x["w"]:x for x in read("open",witnesses=ids)})
    page=api.timeline(state="incomplete")
    assert not page["items"] and page["end"] and page["empty"]=="unchecked"
    assert api.timeline(end=page["end"],state="incomplete")["items"][0]["state"]=="incomplete"
    assert not api.timeline(end=page["end"],state="retired")["items"]


def test_large_windows_in_both_shells(page,ui,monkeypatch):
    from shilu_ui.adapter import Projection
    original = Projection.read
    def large(self,op,**fields):
        result = original(self,op,**fields)
        if op=="locate" and not fields["query"] and fields["time_from"] is None:
            result["total"]=100001
        return result
    monkeypatch.setattr(Projection,"read",large)
    for route in ["","quicksearch"]:
        page.goto(ui+route)
        page.wait_for_selector("#q")
        if route:
            page.fill("#q","alpha")
            page.wait_for_selector(".row")
            page.fill("#q","")
        page.wait_for_selector("#notice small")
        assert "24h" in page.inner_text("#notice")
        assert page.locator("#tools [data-hours]").count()==4
        assert page.is_visible('[data-hours="24"].on')
        page.fill("#q","Tuesday")
        page.wait_for_selector(".row mark")
        assert page.is_visible('[data-hours="0"].on')
        assert page.input_value("#tools select")=="relevance"
        page.click('[data-hours="168"]')
        page.wait_for_selector('[data-hours="168"].on')
        page.click('[data-hours="0"]')
        page.wait_for_selector('[data-hours="0"].on')


def test_zero_friction_human_projection(page, ui, store):
    """Raw wxid prefixes, JSON decisions, media manifests & single-pane deps never dump raw machine guts."""
    data = dict(namespace="file", source="chat-raw", records=[
        dict(logical="wx1", text="wxid_ijzrlz8a4g3e22:\nApproved shipment", private_meta={"speaker": "import"}),
        dict(logical="wx2", text="wxid_ijzrlz8a4g3e22:\nConfirmed delivery", private_meta={"speaker": "Alice"}),
        dict(logical="js1", text=json.dumps({"quote": "Ship single binary", "reference": "DECISIONS.md#1", "state": "locked"})),
        dict(logical="md1", text=json.dumps({"media_mime": "image/jpeg", "width_px": 1280, "height_px": 960, "byte_len": 327680, "custody_note": "Local asset"})),
    ])
    subprocess.run([*store[0], "import", "--jsonl", "-"], input=json.dumps(data) + "\n", text=True, check=True)
    page.goto(ui)
    page.wait_for_selector(".row")
    page.click('[data-ns="file"]')
    page.wait_for_selector(".row:has-text('Approved shipment')")
    assert "wxid_ijzrlz8a4g3e22" not in page.inner_text("#list")
    assert "Unknown sender" in page.inner_text("#list") and "Alice" in page.inner_text("#list")
    assert "Ship single binary" in page.inner_text("#list") and '{"quote"' not in page.inner_text("#list")
    assert "Image · JPEG · 1280×960 · 320 KB" in page.inner_text("#list")
    page.click(".row:has-text('Approved shipment')")
    page.wait_for_selector("article blockquote:has-text('Approved shipment')")
    assert "wxid_ijzrlz8a4g3e22" not in page.inner_text("article blockquote")
    page.click("#dependencies")
    page.wait_for_selector("body.single-pane #list .summary-card")
    assert "No erasure receipts yet" in page.inner_text("#list")


def test_outline_fast_path_for_large_stores(monkeypatch):
    from shilu_ui.adapter import Projection
    api = Projection([], ["mail"])
    monkeypatch.setattr(api, "export", lambda op, **kw: dict(root="r", heads=[], rows=[], searchable_s=50000) if op == "authority" else dict(rows=[dict(w=i) for i in kw["witnesses"]]))
    calls = []
    def read(op, **kw):
        calls.append((op, kw))
        return dict(
            total=9870, visible_empty=False, unknown_after_erasure=False, next_start=2,
            evidence=[
                dict(w=10, last_w=25, first_occurred_us=100, last_occurred_us=100, source="s1", observed_us=100, namespace="mail"),
                dict(w=30, last_w=35, first_occurred_us=200, last_occurred_us=250, source="s2", observed_us=250, namespace="mail"),
            ],
        )
    monkeypatch.setattr(api, "read", read)
    monkeypatch.setattr(api, "excerpts", lambda ids: {w: dict(w=w, source=f"s{w}", observed_us=w, text=f"body {w}") for w in ids})
    res = api.timeline()
    assert len(calls) == 1 and calls[0][1]["fields"] == "outline" and calls[0][1]["order"] == "recent"
    assert [x["w"] for x in res["items"]] == [10, 35] and res["end"] == 2

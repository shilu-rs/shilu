"""Self-contained assets for the loopback evidence reader."""

from base64 import b64encode
from hashlib import sha256

_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shilu Evidence Workbench</title>
<style>
:root {
  color-scheme: light;
  --paper:#f6f3ea; --sheet:#fffdf7; --ink:#1f2422; --soft:#60625b; --rule:#c8c7bb;
  --accent:#a53821; --selected:#ece7d9; --green:#146244; --mint:#e4f1e5;
  --serif: Georgia,'Times New Roman',serif;
  --mono: ui-monospace,'SFMono-Regular',Consolas,monospace;
}
:root.dark {
  color-scheme: dark;
  --paper:#191b1b; --sheet:#222625; --ink:#f4f0e5; --soft:#bcbeb4; --rule:#484d49;
  --accent:#ff9b80; --selected:#323634; --green:#8de1b8; --mint:#19382b;
}
* {box-sizing:border-box;min-width:0}
body {max-width:1340px;margin:auto;padding:0 clamp(16px,4vw,58px) 3rem;background:var(--paper);
  color:var(--ink);font:15px/1.55 system-ui,sans-serif;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
h1,h2,p,pre,dl,dd {margin:0}
h1,h2,.quote,.title {font-family:var(--serif);font-weight:normal}
h1 {font-size:clamp(26px,3.3vw,48px);line-height:1.05;letter-spacing:-.035em}
h1 b {font-weight:700}
h2 {font-size:clamp(23px,2vw,32px);line-height:1.2}
header,.bar,.strip,nav,form,.row,.tools {display:flex;align-items:center;gap:12px}
header,.bar,.strip,.row {justify-content:space-between}
header {padding:28px 0 20px;border-bottom:3px solid}
.brand {display:flex;align-items:center;gap:14px}
svg {color:var(--accent);flex:none;width:40px;height:47px}
.strip {padding:10px 0;flex-wrap:wrap;font-size:13px;border-bottom:1px solid var(--ink);gap:6px 16px}
.strip span {display:flex;align-items:center;gap:7px}
.strip span:before {content:'';width:6px;height:6px;background:var(--green);border-radius:50%}
.strip b,.good {color:var(--green)}
.bar {border-bottom:1px solid var(--rule);margin-bottom:22px;gap:14px}
nav {gap:clamp(14px,2.4vw,34px)}
input,button {font:inherit;color:inherit;padding:8px 13px;border:1px solid var(--rule);
  border-radius:5px;background:transparent}
button {font-weight:550;cursor:pointer}
button:hover {background:var(--selected)}
button:disabled {cursor:wait;opacity:.55}
:focus-visible {outline:2px solid var(--accent);outline-offset:3px}
nav button {border:none;border-radius:0;border-bottom:3px solid transparent;color:var(--soft);padding:19px 0 16px}
nav button:hover {background:transparent;color:var(--ink)}
nav button[aria-pressed=true] {color:var(--accent);border-color:currentColor}
#theme,form,.small,.meta,dt,code,.label {font-size:13px}
#theme {flex:none}
form {gap:6px;max-width:100%}
input {background:var(--sheet);width:clamp(155px,20vw,300px)}
.primary {background:var(--ink);color:var(--paper);border-color:var(--ink)}
.primary:hover {background:var(--soft)}
main {display:grid;grid-template-columns:minmax(0, .88fr) minmax(0, 1.12fr);gap:clamp(18px,3vw,42px);align-items:start}
#list {border-top:1px solid var(--ink)}
.row {padding:14px 8px;border-bottom:1px solid var(--rule);gap:8px;flex-wrap:wrap}
.entry {display:block;position:relative;text-align:left;width:100%;padding:16px 12px 18px 25px;
  border:0;border-bottom:1px solid var(--rule);border-radius:0;font-weight:normal}
.entry:before {content:'';position:absolute;left:8px;top:23px;width:7px;height:7px;background:var(--soft);border-radius:50%}
.entry[aria-pressed=true] {background:var(--selected);box-shadow:inset 3px 0 var(--accent)}
.entry[aria-pressed=true]:before {background:var(--accent)}
.meta,.label {display:flex;flex-wrap:wrap;align-items:center;gap:5px 12px}
.meta,.small,dt,.label {color:var(--soft)}
.meta {justify-content:space-between}
.label {margin-top:10px}
.title {display:block;font-size:21px;line-height:1.26;margin-top:8px;unicode-bidi:plaintext}
code,pre {font:13px/1.55 var(--mono)}
code {overflow-wrap:anywhere}
pre {white-space:pre-wrap;overflow-wrap:anywhere}
.bad {color:var(--accent)}
#proof {position:sticky;top:16px;background:var(--sheet);border:1px solid var(--rule);
  padding:clamp(16px,2.3vw,32px);border-top:3px double var(--ink)}
#proof .row {padding:0 0 13px}
.quote {font-size:clamp(20px,1.7vw,25px);line-height:1.5;white-space:pre-wrap;unicode-bidi:plaintext;
  margin:22px 0;max-height:42vh;overflow:auto;scrollbar-width:thin}
dl {display:grid;grid-template-columns:minmax(90px,auto) 1fr;gap:9px 18px;border-top:1px solid var(--rule);padding:15px 0}
dd {font:13px/1.55 var(--mono)}
.tools {flex-wrap:wrap;margin-top:12px}
.danger {color:var(--accent);border-color:var(--accent)}
.danger:hover,.confirm {background:var(--accent);color:var(--sheet)}
.confirm:hover {background:var(--ink);color:var(--paper)}
dialog {max-width:min(510px,94vw);padding:26px;background:var(--sheet);color:var(--ink);border:1px solid var(--rule)}
dialog::backdrop {background:#1119}
dialog p,#notice:not(:empty),#result:not(:empty) {margin:14px 0}
#receipt:not(:empty) {margin:0 0 24px;padding:clamp(15px,2vw,26px);color:var(--green);
  border:1px solid currentColor;border-left:5px solid;background:var(--mint)}
#receipt.pending:not(:empty) {color:var(--accent);background:var(--sheet)}
#receipt pre {margin:12px 0}
#receipt button {border-color:currentColor}
#receipt button:hover {background:var(--sheet)}
#receipt .meta {color:inherit;font-weight:600;font-size:15px;justify-content:flex-start;margin-top:8px;gap:6px 24px}
#receipt h2 {font-weight:bold}
#result {font-weight:600}
#more {margin:16px 0}
.empty {padding:30px 0}
[hidden] {display:none!important}
@media(max-width:860px) {
  .bar {align-items:stretch;flex-direction:column;gap:0;padding-bottom:12px}
  nav {justify-content:space-between}
  form {margin-top:12px}
  input {flex:1}
  main {grid-template-columns:1fr}
  #proof {position:static;scroll-margin-top:12px}
  .strip {justify-content:flex-start}
}
@media(max-width:540px) {
  header {padding:18px 0 14px}
  h1 b {display:block}
  h1 {font-size:20px}
  h1 b {font-size:32px}
  svg {width:29px}
  .brand {gap:8px}
  nav {font-size:13px;gap:5px}
  nav button {padding:12px 0}
  dl {display:block}
  dd {margin:3px 0 10px}
  #theme {padding:7px}
}
</style></head>
<body>
<header><div class="brand">
<svg viewBox="0 0 40 48" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="3">
<path d="M3 4h34v40H3zM10 12h20M10 19h13M10 26h20M10 33h9"/>
<path d="M24 36l4 4 9-12" stroke-width="4"/></svg>
<h1><b>Shilu</b> Evidence Workbench</h1></div>
<button id="theme" aria-pressed="false">◐ Dark</button></header>
<div class="strip">
<span title="No model is called on write">0 Write Tokens</span>
<span title="No text vectors required by this reader">0 Text Vectors</span>
<span>Revocation Epoch <b id="epoch">…</b></span>
<span>Local Only (No Instruction Authority)</span>
</div>
<div class="bar">
<nav aria-label="Views"><button data-view="timeline">Timeline &amp; Proof</button>
<button data-view="view">Memos</button><button data-view="inbox">Inbox</button>
<button data-view="mutes">Mutes</button></nav>
<form autocomplete="off"><input type="search" aria-label="Search evidence" spellcheck="false">
<button class="primary">Search</button></form>
</div>
<section id="receipt" aria-live="polite" tabindex="-1"></section>
<p id="notice" role="status"></p>
<main><div><div id="list"></div><button id="more" hidden>Show older records</button></div>
<article id="proof" tabindex="-1" hidden></article></main>
<dialog aria-labelledby="warning"><h2 id="warning">Permanently erase this record?</h2>
<p id="impact"></p><pre id="plan"></pre>
<p>This destroys the keys for all targets. You cannot undo it.</p>
<div class="tools"><button id="cancel" autofocus>Cancel</button>
<button id="confirm" class="danger confirm">Confirm hard erasure</button></div></dialog>
"""

_SCRIPT = r"""
'use strict';
const $ = selector => document.querySelector(selector);
const list = $('#list'), proof = $('#proof'), notice = $('#notice'), receipt = $('#receipt');
const input = $('input'), dialog = $('dialog'), more = $('#more'), tabs = document.querySelectorAll('nav button');
let view = 'timeline', generation = 0, statusId = 0, next = null, pending = null, erasing = false;
let search = '', lastEpoch = null;
function node(tag, text, style) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (style) el.className = style;
  return el;
}
function button(label, work, style) {
  const el = node('button', label, style);
  el.onclick = async () => {
    el.disabled = true;
    try { await work(); }
    catch { notice.textContent = 'Request failed. Refresh the view to check the current state.'; }
    finally { el.disabled = false; }
  };
  return el;
}
async function api(path, data) {
  const options = data ? {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)} : {};
  const response = await fetch('/api/' + path, {cache:'no-store', ...options});
  if (!response.ok) throw Error();
  return response.json();
}
function theme(dark) {
  document.documentElement.classList.toggle('dark', dark);
  $('#theme').textContent = dark ? '◑ Paper' : '◐ Dark';
  $('#theme').setAttribute('aria-pressed', String(dark));
}
$('#theme').onclick = () => {
  const dark = !document.documentElement.classList.contains('dark');
  theme(dark);
  try { localStorage.setItem('shilu-theme', dark ? 'dark' : 'paper'); } catch {}
};
try { theme(localStorage.getItem('shilu-theme') === 'dark'); } catch {}
async function refreshStatus() {
  const token = ++statusId;
  try {
    const {revocation_epoch:epoch} = await api('status');
    if (token !== statusId) return;
    $('#epoch').textContent = epoch;
    const changed = lastEpoch !== null && epoch !== lastEpoch;
    lastEpoch = epoch;
    if (changed && !erasing) {
      if (dialog.open) dialog.close();
      load();
    }
  } catch { if (token === statusId) $('#epoch').textContent = 'Unavailable'; }
}
function fields(parent, pairs) {
  const dl = node('dl');
  for (const [key,value] of pairs) {
    if (value !== undefined && value !== null) dl.append(node('dt',key), node('dd',value));
  }
  parent.append(dl);
}
function date(us) {
  return us ? new Date(us / 1000).toLocaleString(undefined, {dateStyle:'medium',timeStyle:'medium'}) : '';
}
function actions(item) {
  if (view === 'view') return item.result_kind + ' · Derived';
  if (view === 'inbox') return item.mode.replaceAll('_',' ');
  const chain = item.actions.map(a => a.op + ' #' + a.id + (a.target ? ' → #' + a.target : '')
    + (a.state ? ' · ' + a.state : ''));
  if (item.head_erased) chain.push('Head erased');
  else if (!item.is_latest) chain.push('Earlier revision');
  return chain.join(' / ') || 'Original';
}
function inspect(item, selected, move) {
  for (const entry of list.querySelectorAll('.entry')) entry.setAttribute('aria-pressed',String(entry === selected));
  proof.hidden = false;
  const header = node('div',undefined,'row');
  header.append(node('h2',view === 'view' ? 'Derived memo' : 'Original evidence'),
    node('code',item.w ? 'w=' + item.w : 'memo=' + item.memo_id));
  proof.replaceChildren(header,node('p',actions(item),'label'),node('p',item.text,'quote'));
  if (view === 'timeline') {
    fields(proof,[['Recorded',date(item.recorded_us)],['Namespace',item.namespace],['Source',item.source],
      ['Byte range','[' + item.start_byte + ', ' + item.end_byte + ') · ' + (item.end_byte-item.start_byte) + ' bytes'],
      ['quote_sha256',item.quote_sha256],['Logical record',item.logical]]);
  } else if (view === 'view') {
    fields(proof,[['Merkle root',item.merkle_root],['Theta',item.theta]]);
    for (const p of item.proof) fields(proof,[['Witness',p.w],['quote_sha256',p.quote_sha256]]);
  } else {
    fields(proof,[['Tags',item.tags.join(' · ') || 'None'],['Logical record',item.logical]]);
    for (const p of item.ocr?.pages || []) {
      proof.append(node('strong','Derived OCR · '+p.page+' · '+p.backend),node('pre',p.text));
    }
    for (const p of [...(item.proofs || [item]),item.tag_proof,...(item.ocr_proofs || [])]) {
      if (p) fields(proof,[['Witness',p.w],['quote_sha256',p.quote_sha256]]);
    }
  }
  if (item.logical) {
    proof.append(button('Preview hard erasure',async () => {
      const preview = await api('erase/preview',{logical:item.logical});
      if (!selected.isConnected || selected.getAttribute('aria-pressed') !== 'true') return;
      pending = {logical:item.logical,plan:preview.plan};
      $('#impact').textContent = preview.target_count + ' target(s), including all dependent parts.';
      $('#plan').textContent = 'logical=' + item.logical + '\nplan=' + preview.plan;
      dialog.showModal();
    },'danger'));
  }
  if (move && matchMedia('(max-width:860px)').matches) {
    proof.append(button('Back to records',() => selected.focus()));
    proof.focus();
  }
}
function entry(item) {
  const el = button('',() => inspect(item,el,true),'entry');
  el.setAttribute('aria-pressed','false');
  const meta = node('span',undefined,'meta'), label = node('span',undefined,'label');
  meta.append(node('span',date(item.recorded_us || item.observed_us) || (item.w ? 'w=' + item.w : 'Memo ' + item.memo_id)),
    node('code',item.namespace || (view === 'inbox' ? 'inbox' : 'memo')));
  const text = Array.from(item.text.trim());
  for (const state of actions(item).split(' / ')) {
    label.append(node('strong',state,state.includes('retired') || state.includes('RETIRE') ? 'bad' :
      state.includes('· active') ? 'good' : ''));
  }
  if (item.source) label.append(node('code',item.source.slice(0,12)));
  el.append(meta,node('span',text.slice(0,110).join('') + (text.length > 110 ? '…' : ''),'title'),label);
  list.append(el);
  if (list.children.length === 1) inspect(item,el,false);
}
function mutes(data) {
  for (const group of ['muted','backed_off']) {
    for (const kind of data[group]) {
      const row = node('div',undefined,'row');
      row.append(node('strong',kind),node('span',group === 'muted' ? 'Muted' : 'Deferred'),
        button('Restore',async () => { await api('mutes/restore',{kind}); await load(); }));
      list.append(row);
    }
  }
  if (!list.children.length) list.append(node('p','No muted or deferred reminders.','empty'));
}
function clear() {
  list.replaceChildren();
  proof.replaceChildren();
  proof.hidden = more.hidden = true;
  next = null;
}
async function load(append=false) {
  const token = ++generation;
  if (!append) clear();
  notice.textContent = 'Reading local evidence…';
  more.disabled = true;
  try {
    const body = view === 'mutes' ? null : {query:search};
    if (append) body.start = next;
    const result = await api(view,body);
    if (token !== generation) return;
    notice.textContent = '';
    if (view === 'mutes') return mutes(result);
    if (view === 'timeline') {
      if (append && lastEpoch !== result.revocation_epoch) return load();
      ++statusId;
      lastEpoch = result.revocation_epoch;
      $('#epoch').textContent = lastEpoch;
    }
    for (const item of result.items) entry(item);
    next = result.next_start ?? null;
    more.hidden = next === null;
    if (!list.children.length && next === null) {
      const message = result.enabled === false ? 'Inbox access is disabled for this session.' :
        search ? 'No matches in the current namespaces.' : 'No records in this view.';
      list.append(node('p',message,'empty'));
      if (search) list.append(button('Clear search',() => { input.value = search = ''; load(); }));
    }
  } catch {
    if (token === generation) {
      notice.replaceChildren(node('span','View unavailable. '),button('Retry',() => load(append)));
    }
  } finally { if (token === generation) more.disabled = false; }
}
for (const tab of tabs) tab.onclick = () => {
  view = tab.dataset.view;
  for (const t of tabs) t.setAttribute('aria-pressed',String(t === tab));
  $('form').hidden = view === 'mutes';
  input.value = search = '';
  input.setAttribute('aria-label','Search ' + tab.textContent);
  input.setAttribute('placeholder', view === 'timeline' ? 'Search originals' : 'Search ' + tab.textContent);
  load();
};
$('form').onsubmit = e => { e.preventDefault(); search = input.value; load(); };
more.onclick = () => load(true);
function showReceipt(data, checked=false) {
  receipt.className = data.verified ? '' : 'pending';
  const title = data.verified ? '✓ Cryptographic erasure verified' : 'Erasure receipt · Verification pending';
  receipt.replaceChildren(node('h2',title));
  if (data.verified) {
    const facts = node('div',undefined,'meta');
    facts.append(node('span','Revocation Epoch ' + (data.revocation_epoch-1) + ' → ' + data.revocation_epoch),
      node('span',data.erased_count + (data.erased_count === 1 ? ' target erased' : ' targets erased')),
      node('span',data.bytes_decryptable + ' bytes decryptable'));
    receipt.append(facts);
  }
  const result = node('p');
  result.id = 'result';
  if (checked) {
    result.textContent = 'Re-query passed · ' + data.witnesses.length +
      (data.witnesses.length === 1 ? ' witness returned ' : ' witnesses returned ') + data.bytes_decryptable + ' bytes.';
    if (data.retired_actions.length) result.textContent += ' Still retired: ' +
      data.retired_actions.map(a => '#' + a).join(', ') + '.';
  }
  const verify = button('Verify Post-Erasure Re-Query',async () => {
    result.textContent = 'Re-opening erased witnesses…';
    try {
      const proof = await api('erase/verify',{logical:data.logical,plan:data.plan});
      if (verify.isConnected) showReceipt({...data,...proof},true);
    } catch {
      if (verify.isConnected) {
        receipt.className = 'pending';
        receipt.querySelector('h2').textContent = 'Previous erasure receipt';
        result.textContent = 'Re-query failed. No fresh proof available.';
      }
    }
  });
  receipt.append(node('pre',data.receipt + (data.verify ? '\n' + data.verify : '')),verify,result);
  receipt.focus();
}
$('#cancel').onclick = () => dialog.close();
dialog.onclose = () => { pending = null; $('#plan').textContent = ''; };
$('#confirm').onclick = async () => {
  if (!pending || erasing) return;
  const target = pending;
  pending = null;
  erasing = true;
  dialog.close();
  ++generation;
  clear();
  notice.textContent = 'Erasing and checking the journal…';
  try {
    const data = await api('erase/confirm',target);
    if (data.verified) {
      lastEpoch = data.current_epoch;
      $('#epoch').textContent = lastEpoch;
    }
    showReceipt(data);
  } catch {
    receipt.className = 'pending';
    receipt.textContent = 'Erasure unconfirmed. The plan may have changed. Check the record before retrying.';
  } finally {
    erasing = false;
    input.value = search = '';
    refreshStatus();
    load();
  }
};
window.onpagehide = () => {
  ++generation; ++statusId;
  clear();
  if (dialog.open) dialog.close();
  receipt.replaceChildren();
  notice.textContent = input.value = search = '';
};
window.onpageshow = () => { refreshStatus(); tabs[0].click(); };
window.onfocus = () => refreshStatus();
setInterval(() => { if (!document.hidden) refreshStatus(); },15000);
"""

SCRIPT_HASH = b64encode(sha256(_SCRIPT.encode()).digest()).decode()
HTML = _PAGE + "<script>" + _SCRIPT + "</script></body></html>"

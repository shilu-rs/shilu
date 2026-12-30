import {detailActions} from './detail.js'
import {groups,formatCoverage} from './decisions.js'
import {components} from './components.js'
import {briefSlot} from './brief.js'
import {sources,toolbar,friendly} from './filters.js'
import {kernel,el,add} from './kernel.js'
import {words} from './words.js'
const $ = s=>document.querySelector(s), body=document.body, html=document.documentElement
const quick = location.pathname.endsWith('/quicksearch')
const link = ()=>Number(location.hash.match(/^#\/w\/(\d+)$/)?.[1] || new URLSearchParams(location.search).get('w'))
history.replaceState(null,'',(quick?'/quicksearch':'/')+location.search+location.hash)
let lang=navigator.language.startsWith('zh')?'zh-CN':'en', dark=matchMedia('(prefers-color-scheme: dark)').matches
let s, view, timer, clock, requestSeq=0, work, pulse, composing=false, safeText=false
const activeBlobs=new Set()
function cleanupMedia() {
  document.querySelectorAll('audio,video').forEach(m=>{try{m.pause();m.removeAttribute('src');m.load()}catch{}})
  if('mediaSession' in navigator) try{navigator.mediaSession.metadata=null}catch{}
  for(const u of activeBlobs) try{URL.revokeObjectURL(u)}catch{}
  activeBlobs.clear()
}
const t = key=>words[key]?.[lang==='en'?0:1] ?? key
const count = n=>view.num(n)
export const retained = ()=>s ? JSON.stringify(s).length : 0
const button = (parent,label,onclick,cls,id='') => Object.assign(add(parent,'button',label,cls),{onclick,id})
const field = (p,name,type='text',value='') => Object.assign(add(add(p,'label',t(name)),'input'),{type,value,name})
const {copy,details,modal}=components(t,button,announce)
function cancel() {
  requestSeq++
  clearTimeout(timer)
  work?.abort()
  work=null
}
function announce(msg) {
  let region=$('dialog .dialog-status') || $('#sr')
  if (!region) {
    region=Object.assign(add(body,'div','','sr-only'),{id:'sr'})
    region.setAttribute('role','status')
    region.setAttribute('aria-live','polite')
    region.setAttribute('aria-atomic','true')
  }
  region.textContent=''
  region.textContent=msg
}
function hardClear(authMiss=false,noticeMsg='') {
  cancel()
  cleanupMedia()
  clearInterval(clock)
  pulse?.abort()
  const previous=s
  const pending=previous?.erasing
  if(previous) for(const key of Object.keys(previous)) delete previous[key]
  pulse=s=view=null
  composing=false
  body.replaceChildren()
  body.className=''
  history.replaceState(null,'',location.pathname)
  const btn=button(body,t('unlock'),start,'primary','unlock')
  btn.title=t('noReply')
  if (noticeMsg) {
    const outcome=add(body,'small',noticeMsg,'status-note')
    outcome.id='outcome'
    btn.setAttribute('aria-describedby','outcome')
    if(pending) previous.outcome=outcome
  }
  else if (authMiss) add(body,'small',t('noReply'))
  announce(noticeMsg || (authMiss?t('unlock')+' · '+t('noReply'):t('unlock')))
  btn.focus()
}
for (const event of ['offline','pagehide',...(quick?['blur']:[])]) addEventListener(event,()=>hardClear())
document.addEventListener('visibilitychange',()=>{
  if (document.hidden && quick) hardClear()
  else if (!document.hidden && s?.head && !s.erasing) poll()
})
function error(key,retryFn=null,targetNode=null) {
  const node=targetNode || $('dialog') || $('#notice') || $('main') || body
  node.querySelector('.error')?.remove()
  const msg=t(words[key]?key:'native')
  const line=add(node,'p',msg,'warn error')
  line.setAttribute('role','alert')
  const retry=button(line,t('retry'),retryFn || (()=>s?.head?reload():start()))
  announce(msg)
  if(line.closest('dialog')) retry.focus()
}
async function api(op,data={},signal=work?.signal) {
  const current=s
  let response, result, tid=null, ctrl=null, onAbort=null
  try {
    let reqSignal=signal
    if(op==='head') {
      ctrl=new AbortController()
      tid=setTimeout(()=>ctrl.abort(),10000)
      onAbort=()=>ctrl.abort()
      signal?.addEventListener('abort',onAbort,{once:true})
      reqSignal=ctrl.signal
    }
    response=await fetch('/'+op,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ns:op==='head'?'':s.ns,...data}),cache:'no-store',signal:reqSignal})
    if ([401,403].includes(response.status)) { if (!signal?.aborted && current===s) hardClear(true); return }
    result=await response.json()
  } catch {
    if (!signal?.aborted && current===s) {
      if (op==='head') hardClear()
      else {
        const ok=await api('head',{},null)
        if (ok && current===s) error('native')
      }
    }
    return
  } finally {
    if(tid) clearTimeout(tid)
    if(onAbort) signal?.removeEventListener('abort',onAbort)
  }
  if (op==='forget' && response.ok && Array.isArray(result.receipts)) {
    const ok=result.receipts.filter(r=>r.verified).length, total=data.ids.length
    const status=t(!result.failed && total>0 && ok===total?'verified':'partial')
    const msg=`${status} · Epoch ${result.epoch} · ${ok}/${total} · ${t('unlock')}`
    if(current===s) hardClear(false,msg)
    else if(!s && current.outcome?.isConnected) {
      current.outcome.textContent=msg
      announce(msg)
    }
    return
  }
  if (!s || current!==s || signal?.aborted) return
  if (!response.ok) {
    if (op==='head') hardClear()
    else {
      const ok=await api('head',{},null)
      if (ok && current===s) { $('#notice')?.replaceChildren(); error(result.error) }
    }
    return
  }
  if (s.head && (result.epoch!==s.head.epoch || result.store_id!==s.head.store_id ||
      (op==='head' && String(result.allow)!==String(s.head.allow)))) {
    hardClear(false,s.erasing?t('reconnectReceipt'):'')
    return
  }
  return result
}
async function poll() {
  if (!s || pulse) return
  pulse=new AbortController()
  const h=await api('head',{},pulse.signal)
  pulse=null
  if(h && h.seq!==s.head.seq && !$('#refresh') && !quick) {
    s.cache=null
    button($('#notice'),t('refresh'),reload,'warn','refresh')
  }
}
async function start() {
  cancel()
  clearInterval(clock)
  s={ns:'',tab:'timeline',filters:{},items:[],selected:new Set(),index:0}
  html.lang=lang
  html.classList.toggle('dark',dark)
  work=new AbortController()
  const h=await api('head')
  if (!h) return
  s.head=h
  if (!quick && Array.isArray(h.allow) && h.allow.length > 4) s.filters.humans=true
  if(!quick && h.result_counts?.[2]) {
    const checked=await api('recheck',{epoch:h.epoch})
    if(!s) return
    h.result_counts[2]=!!checked?.verified
  }
  clock=setInterval(poll,1500)
  layout()
  if(quick) {
    toolbar($('#tools'),s,t,button,reload)
    $('#q').focus()
  }
  else {
    await load(false,link())
    if (document.activeElement===body) ($('.row.selected') || $('#q'))?.focus()
  }
}
function skeletonList(list) {
  const wrap=add(list,'div',null,'skel-list')
  wrap.setAttribute('aria-hidden','true')
  for(let i=0;i<4;i++) {
    const card=add(wrap,'div',null,'skel-card')
    add(card,'div',null,'skel-line skel-sm')
    add(card,'div',null,'skel-line skel-lg')
    add(card,'div',null,'skel-line skel-md')
  }
}
function skeletonDetail(article) {
  article.replaceChildren()
  const wrap=add(article,'div',null,'skel-detail')
  wrap.setAttribute('aria-hidden','true')
  add(wrap,'div',null,'skel-line skel-title')
  add(wrap,'div',null,'skel-line skel-lg')
  add(wrap,'div',null,'skel-line skel-lg')
  add(wrap,'div',null,'skel-line skel-md')
}
let selBefore=''
document.addEventListener('pointerdown',()=>{ selBefore=getSelection?.()?.toString()||'' },true)
document.addEventListener('click',e=>{
  const sel=getSelection?.()?.toString()||''
  if(!sel || sel===selBefore) return
  if(e.target?.closest?.('button,a,input,textarea,select,label,summary')) return
  if(e.target?.closest?.('.row')) e.stopPropagation()
},true)
function layout() {
  view=kernel(lang,t,{detailSlot,briefSlot,name:ns=>friendly(s.head,lang,ns)})
  body.className=quick?'quick':''
  for(const n of [...body.children]) n.remove()
  const main=el('main'), q=Object.assign(el('input'),{id:'q',type:'search',autocomplete:'off',
    placeholder:t('search'),value:s.filters.query||''})
  q.setAttribute('aria-label',t('search'))
  q.onkeydown=async e=>{
    if(quick || composing || e.isComposing || e.key!=='Enter' || s.tab!=='timeline') return
    e.preventDefault()
    const current=s, query=q.value
    await load()
    if(current===s && q.value===query && document.activeElement===q && s.item) {
      body.classList.add('reading')
      history.replaceState(null,'','#/w/'+s.item.w)
      $('article').focus()
    }
  }
  q.addEventListener('compositionstart',()=>{composing=true;cancel()})
  q.addEventListener('compositionend',()=>{composing=false;search()})
  q.oninput=e=>{if(!composing&&!e.isComposing)search()}
  if(quick) {
    main.append(q)
    add(main,'small',t('commands'))
  } else {
    const aside=add(body,'aside'), brand=add(aside,'div',null,'brand')
    aside.setAttribute('aria-label',t('vault')+' · '+t('filters'))
    add(brand,'img').src=dark?'/logo-dark.svg':'/logo.svg'
    add(brand,'strong','Shilu')
    button(brand,t('filters'),()=>aside.classList.toggle('expanded'),'mobile')
    add(button(brand,'',()=>q.focus(),'cmdk'),'kbd','⌘K')
    const alert=button(aside,'',()=>{
      s.filters.state='conflict'
      tab('decisions')
    },'conflict-card','conflict-card')
    add(alert,'span',t('conflict'))
    add(alert,'bdi','0').id='conflict-count'
    add(aside,'label',t('vault'))
    sources(aside,s,lang,t,button,ns=>{
      s.ns=ns
      s.cache=null
      if(['decisions','dependencies'].includes(s.tab)) {
        s.tab='timeline'
        delete s.filters.state
      }
      if(ns && /ai-conv|codex|claude|gemini/i.test(ns)) s.filters.humans=false
      history.replaceState(null,'',location.pathname)
      reload()
    })
    const roles=add(aside,'div',null,'roles')
    for(const humans of [false,true]) {
      const b=button(roles,t(humans?'people':'allRoles'),()=>{s.filters.humans=humans;reload()})
      b.dataset.humans=humans
    }
    add(aside,'label',t('status'))
    const states=add(aside,'div',null,'states')
    for(const name of ['active','conflict','challenged','retired']) {
      const b=button(states,t(name),()=>{
        s.filters.state=s.filters.state===name?'':name
        reload()
      })
      b.dataset.state=name
    }
    const advanced=details(aside,t('advanced'))
    for(const [key,label] of [['time_from','from'],['time_to','to'],['source','source'],['as_of','as_of'],['valid_at','valid_at']]) {
      const type=key==='source'?'text':key==='as_of'?'number':'datetime-local'
      const value=s.filters[key]
      const local=value && new Date(value/1000)
      const formatted=type==='datetime-local' && local?new Date(+local-local.getTimezoneOffset()*60000).toISOString().slice(0,16):value
      field(advanced,label,type,formatted).onchange=e=>{
        const v=e.target.value
        if(key.startsWith('time_')) s.hours=null
        if(v) s.filters[key]=type==='text'?v:type==='number'?+v:new Date(v).getTime()*1000
        else delete s.filters[key]
        reload()
      }
    }
    button(aside,t('reset'),reset,'reset-btn')
    const foot=add(aside,'footer')
    const dot=add(foot,'span',null,'host-pill')
    add(dot,'span','●','dot-ok')
    dot.append(' '+t('hostReady'))
    add(foot,'bdi',s.head.epoch?('Epoch '+count(s.head.epoch)):t('statusOk')).id='epoch-tag'
    const resizer=add(aside,'div',null,'aside-resize')
    resizer.onpointerdown=e=>{
      e.preventDefault()
      const move=ev=>{
        const w=Math.max(184,Math.min(320,ev.clientX))
        html.style.setProperty('--aside-w',w+'px')
      }
      const up=()=>{ removeEventListener('pointermove',move); removeEventListener('pointerup',up) }
      addEventListener('pointermove',move)
      addEventListener('pointerup',up)
    }
    const header=add(body,'header')
    const nav=add(header,'nav')
    nav.setAttribute('aria-label',t('timeline'))
    for(const [key,word] of [['timeline','timeline'],['decisions','decisions'],['brief','topicTab'],['dependencies','dependencies']])
      button(nav,t(word),()=>tab(key),'task',key)
    const right=add(header,'div',null,'header-right')
    if(s.head.has_resolver) {
      button(right,t(safeText?'safeTextOn':'safeTextOff'),()=>{
        safeText=!safeText
        if(safeText) cleanupMedia()
        $('#safe-mode').textContent=t(safeText?'safeTextOn':'safeTextOff')
        if(s.item) renderDetail(s.item)
      },'','safe-mode')
    }
    button(right,'中文 / EN',()=>{lang=lang==='en'?'zh-CN':'en';html.lang=lang;layout();$('#lang').focus();reload()},'','lang')
    button(right,t(dark?'light':'dark'),()=>{dark=!dark;html.classList.toggle('dark',dark);$('.brand img').src=dark?'/logo-dark.svg':'/logo.svg';$('#theme').textContent=t(dark?'light':'dark')},'','theme')
  }
  body.append(main)
  if(!quick) {
    const art=add(body,'article')
    art.setAttribute('aria-label',t('proof'))
    art.tabIndex=-1
    const find=add(main,'div',null,'find-bar')
    find.append(q)
  }
  add(main,'div',null,'flex').id='tools'
  for(const id of ['notice','batch','list']) add(main,'div').id=id
  const notice=$('#notice')
  notice.setAttribute('role','status')
  notice.setAttribute('aria-live','polite')
}
function tab(key) {
  history.replaceState(null,'',location.pathname)
  if(['decisions','dependencies'].includes(key)) s.ns=''
  s.tab=key
  reload()
}
function reset() {
  s.filters={}
  s.hours=null
  for(const i of document.querySelectorAll('#q,aside input')) i.value=''
  s.ns=''
  reload()
}
function reload() {
  const active=document.activeElement
  if(active?.closest('aside,#tools')&&!active.matches('input,select')) $('#q').focus({preventScroll:true})
  return load()
}
function search() {
  cancel()
  if(Boolean(s.filters.query)!==Boolean($('#q').value.trim())) delete s.filters.order
  s.filters.query=$('#q').value.trim()
  s.cache=null
  if(quick) {
    s.index=0
    $('#notice').replaceChildren()
    $('#list').replaceChildren()
    s.items=[]
    s.item=null
    if(!s.filters.query && !$('#tools .on')) return
  }
  timer=setTimeout(()=>load(),180)
}
async function load(more=false,w=0,generate=false) {
  cancel()
  const id=requestSeq
  work=new AbortController()
  const list=$('#list')
  const scroll=$('main').scrollTop
  if(!more) toolbar($('#tools'),s,t,button,reload)
  if(!quick) {
    const find=$('.find-bar')
    if(find) find.hidden=s.tab==='dependencies'
    $('.roles').hidden=s.tab==='decisions'||s.tab==='dependencies'
    for(const n of document.querySelectorAll('[data-ns]')) n.classList.toggle('on',n.dataset.ns===s.ns)
    for(const n of document.querySelectorAll('[data-state]')) n.classList.toggle('on',n.dataset.state===s.filters.state)
    for(const n of document.querySelectorAll('[data-humans]')) n.classList.toggle('on',n.dataset.humans===String(!!s.filters.humans))
    for(const n of document.querySelectorAll('.task')) n.classList.toggle('on',n.id===s.tab)
    body.classList.toggle('single-pane',s.tab==='dependencies')
    $('#conflict-card')?.classList.toggle('active-alert',s.tab==='decisions'&&s.filters.state==='conflict')
  }
  if(!more) {
    s.selected.clear()
    Object.assign(s,{items:[],index:0,item:null,dep:null})
    $('#batch').replaceChildren()
    list.replaceChildren()
    if(!quick) {
      skeletonList(list)
      if(s.tab!=='dependencies' && $('article')) skeletonDetail($('article'))
      else $('article')?.replaceChildren()
    }
    body.classList.remove('reading')
    if(!w) history.replaceState(null,'',location.pathname)
  }
  $('#notice').replaceChildren()
  const decisions=['decisions','dependencies'].includes(s.tab)
  const {as_of,valid_at}=s.filters
  const result=await api(decisions?'dependencies':'timeline',decisions?{as_of,valid_at,query:s.filters.query}:
      {...s.filters,...(more?{end:s.end,cursor:s.cursor,...(s.windowFrom?{time_from:s.windowFrom}:{})}:generate?{generate_brief:true,cursor:s.cursor}:{})})
  if(!result || id!==requestSeq) return
  $('#notice').replaceChildren()
  s.head.seq=result.seq
  if((result.window_hours || more && s.windowFrom) && !decisions) add($('#notice'),'small',t('recentWindow').replace('{h}',result.window_hours||24))
  s.heads=result.heads
  if(!quick) {
    const conflicts=result.heads.filter(h=>h.conflict||h.challenged?.length).length
    $('#decisions').textContent=t('decisions')+(conflicts?' · '+count(conflicts):'')
    const cc=$('#conflict-count'), card=$('#conflict-card')
    if(cc) cc.textContent=count(conflicts)
    if(card) {
      card.hidden=conflicts===0
      card.classList.toggle('has-conflicts',conflicts>0)
    }
    const ep=$('#epoch-tag')
    if(ep) ep.textContent=s.head.epoch?('Epoch '+count(s.head.epoch)):t('statusOk')
    const receipt=s.head.result_counts
    if(receipt) {
      const [n,m,ok]=receipt
      add($('#notice'),'p',ok?[t('removed')+' '+n,t('unreadable'),t('retiredCount')+' '+m].join(' · '):t('partial'),ok?'active':'warn')
      s.head.result_counts=null
    }
  }
  if(!decisions) {
    $('#tools select').value=result.order
    for(const b of document.querySelectorAll('[data-hours]')) b.classList.toggle('on',
      +b.dataset.hours===((result.window_hours||(more&&s.windowFrom?24:s.hours))??(s.filters.time_from||s.filters.time_to?-1:0)))
  }
  if(decisions) {
    s.dep=result
    groups(list,{s,t,count,button,modal,error,api,audit,details,view,compare,reset,announce})
    $('main').scrollTop=scroll
    if(w) select(w,true)
    return
  }
  s.items.push(...result.items)
  Object.assign(s,{end:result.end,cursor:result.cursor,windowFrom:more?s.windowFrom:result.window_from})
  list.replaceChildren()
  if(s.tab==='brief') view.brief(list,result,{s,t,copy,citation,load,button,cancel,reload,view,name:ns=>friendly(s.head,lang,ns)})
  else {
    renderRows(list)
    if(!quick && !more && !w && document.activeElement===body) ($('.row.selected') || $('#q'))?.focus()
  }
  if(!s.items.length && !result.end) {
    $('article')?.replaceChildren()
    const box=add(list,'div',null,'empty-state')
    add(box,'p',t(result.empty))
    const gapNotes=[]
    for(const k of ['gaps','pending']) if(result[k]?.length) {
      const msg=t(k==='gaps'?'uncovered':k)+' · '+formatCoverage(result[k],t)
      const note=add(box,'p',msg,'warn')
      note.title=result[k].join(', ')
      gapNotes.push(msg)
    }
    if(!result.gaps?.length&&!result.pending?.length) add(box,'small',t('unknown'))
    if(!quick) button(box,t('reset'),reset)
    announce([t(result.empty),...gapNotes].join(' · '))
  } else {
    announce(t(s.tab)+' · '+count(s.items.length))
  }
  if(result.unknown) add($('#notice'),'p',t('mismatch'),'warn')
  if(result.end) {
    add(list,'small',t('unchecked'))
    button(list,t('more'),()=>load(true))
  }
  if(result.limited) {
    add(list,'p',t('scanLimit'),'warn')
    if(result.order!=='scan') button(list,t('more'),()=>{s.filters.order='scan';reload()})
  }
  $('main').scrollTop=scroll
  if(!quick && !more && (w||s.items.length)) await select(w||s.items[0].w,!!w)
}
function renderRows(list) {
  const box=add(list,'div',null,'rows')
  box.setAttribute('role','listbox')
  box.setAttribute('aria-label',t('timeline'))
  let day
  s.items.forEach((x,i)=>{
    const d=view.day(x)
    if(d && day!==d) add(box,'h3',day=d,'day')
    const node=view.row(box,x,i===s.index,s.filters.query)
    node.dataset.w=String(x.w)
    node.setAttribute('role','option')
    node.setAttribute('aria-selected',String(i===s.index))
    node.tabIndex=i===s.index?0:-1
    node.onclick=()=>select(x.w,true)
    node.onkeydown=e=>{
      if(e.target!==node) return
      if(e.key==='Enter'||e.key===' ') { e.preventDefault(); select(x.w,true,4,4,true) }
    }
    if(quick) return
    const check=Object.assign(el('input'),{type:'checkbox',checked:s.selected.has(x.w)})
    check.setAttribute('aria-label',t('selected')+' w='+x.w)
    check.onclick=e=>e.stopPropagation()
    check.onkeydown=e=>{ if(e.key===' ') e.stopPropagation() }
    check.onchange=()=>{
      if(check.checked) s.selected.add(x.w)
      else s.selected.delete(x.w)
      batch()
    }
    node.prepend(check)
  })
}
function batch() {
  const bar=$('#batch')
  bar.className='flex danger'
  bar.replaceChildren()
  if(!s.selected.size) return
  const picks=s.items.filter(x=>s.selected.has(x.w))
  const n=new Set(picks.flatMap(x=>x.actions)).size
  add(bar,'span',t('selected')+' '+count(picks.length)+' · '+count(new Set(picks.map(x=>x.u)).size)+' Unit · '+t('affected')+' '+count(n))
  button(bar,t('bulk'),()=>preview([...s.selected]),'danger')
}
const {select,renderDetail,citation,detailSlot,audit,preview,compare}=detailActions({
  $,body,quick,t,count,button,field,copy,details,modal,cancel,cleanupMedia,announce,skeletonDetail,api,error,hardClear,activeBlobs,tab,reload,
  get s(){return s}, get view(){return view}, get lang(){return lang},
  get requestSeq(){return requestSeq}, get safeText(){return safeText},
  get work(){return work}, set work(v){work=v},
  get pulse(){return pulse}, set pulse(v){pulse=v}
})
addEventListener('hashchange',()=>{
  if(!s || quick) return
  $('dialog')?.remove()
  if(link()) select(link(),true)
  else reload()
})
addEventListener('keydown',e=>{
  if(!s?.head || composing || e.isComposing || $('dialog[open]')) return
  const cmd=e.metaKey||e.ctrlKey, key=e.key.toLowerCase(), input=e.target.matches('input,textarea')
  if(cmd&&key==='k' || !input&&key==='/') {
    e.preventDefault()
    $('#q').focus()
  } else if(key==='escape') {
    if(quick) {
      $('#q').value=''
      search()
      cancel()
      dispatchEvent(new Event('shilu-dismiss'))
    } else {
      const wasReading=body.classList.contains('reading')
      body.classList.remove('reading')
      s.selected.clear()
      batch()
      document.querySelectorAll('.row input').forEach(n=>n.checked=false)
      if(wasReading) $('.row.selected')?.focus()
    }
  } else if((!input||quick) && s.items.length && ['arrowdown','arrowup','home','end'].includes(key)) {
    e.preventDefault()
    const i=key==='home'?0:key==='end'?s.items.length-1:Math.max(0,Math.min(s.items.length-1,s.index+(key==='arrowdown'?1:-1)))
    if(quick) {
      cancel()
      s.index=i
      s.item=null
      $('.context')?.remove()
      const rows=[...document.querySelectorAll('.row')]
      rows.forEach((n,idx)=>{
        n.classList.toggle('selected',idx===i)
        n.setAttribute('aria-selected',String(idx===i))
        n.tabIndex=idx===i?0:-1
      })
      rows[i]?.scrollIntoView({block:'nearest'})
    } else {
      select(s.items[i].w,true,4,4,true)
    }
  } else if(!quick&&!input&&key==='e') {
    const rowEl=document.activeElement?.closest?.('.row')
    const targetW=rowEl?Number(rowEl.dataset.w):(s.item?.w||s.items[s.index]?.w)
    if(targetW) preview([targetW])
  }
  else if(quick&&s.items.length) {
    const x=s.item||s.items[s.index]
    if(key==='enter' && x) {
      if(s.item) location.assign('/?w='+x.w)
      else select(x.w,true)
    } else if(cmd&&key==='c'&&x) {
      e.preventDefault()
      navigator.clipboard.writeText([x.text,citation(x),x.source,'quote_sha256='+x.quote_sha256].join(' · '))
    }
  }
})
start()
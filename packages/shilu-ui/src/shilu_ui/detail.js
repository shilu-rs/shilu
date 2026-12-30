import {decisionLabel} from './decisions.js'
import {friendly} from './filters.js'
import {el,add,bdi,short} from './kernel.js'

export function detailActions(ctx) {
  const {$,body,quick,t,count,button,field,copy,details,modal,cancel,cleanupMedia,announce,skeletonDetail,api,error,hardClear,activeBlobs,tab,reload}=ctx
  async function select(w,focus=false,before=4,after=4,moveFocus=false) {
    cancel()
    cleanupMedia()
    const id=ctx.requestSeq
    ctx.work=new AbortController()
    ctx.s.index=ctx.s.items.findIndex(x=>x.w===w)
    ctx.s.item=null
    $('.context')?.remove()
    const rows=[...document.querySelectorAll('.row')]
    rows.forEach((n,i)=>{
      n.classList.toggle('selected',ctx.s.index===i)
      n.setAttribute('aria-selected',String(ctx.s.index===i))
      n.tabIndex=ctx.s.index===i?0:-1
    })
    const row=rows[ctx.s.index]
    if(focus) row?.scrollIntoView({block:'nearest'})
    if(!quick) {
      if(focus) {
        body.classList.add('reading')
        history.replaceState(null,'','#/w/'+w)
      }
      if(moveFocus) {
        if(getComputedStyle($('main')).display==='none') $('article')?.focus()
        else row?.focus()
      }
      skeletonDetail($('article'))
    }
    const match=ctx.s.items.find(x=>x.w===w)
    const payload={w,before,after,...(quick?{quick:true}:{}),...(match?.nav_w?{nav_w:match.nav_w}:{})}
    const result=await api('open',payload)
    if(id!==ctx.requestSeq || !ctx.s) return
    if(!result) {
      if(!quick && $('article') && ctx.s?.head) {
        const art=$('article')
        art.replaceChildren()
        back(art)
        error('unavailable',()=>select(w,focus,before,after,moveFocus),art)
      }
      return
    }
    const item={...result.item,
      ...(match?.state?{state:match.state}:{}),
      ...(match?.doc_meta?{doc_meta:match.doc_meta}:{}),
      ...(match?.nav_w?{nav_w:match.nav_w}:{}),
    }
    const contextRows=item.context?.length?item.context:[item]
    const idx=contextRows.findIndex(v=>v.w===item.w)
    item.hasMoreBefore=before>0 && idx===before
    item.hasMoreAfter=after>0 && (contextRows.length-idx-1)===after
    ctx.s.item=item
    if(quick) {
      if(row) {
        const box=add(row.lastChild,'div',null,'context')
        box.onclick=e=>e.stopPropagation()
        ctx.view.context(box,ctx.s.item,ctx.s.filters.query,dir=>expandContext(dir),before,after)
        bdi(box,'quote_sha256 '+short(ctx.s.item.quote_sha256,12))
        const go=add(box,'a',t('openInWorkbench'),'quick-open')
        go.href='/?w='+ctx.s.item.w
      }
    } else {
      renderDetail(ctx.s.item,true)
    }
    announce((!focus?t('results')+' · '+count(ctx.s.items.length)+' · ':'')+t('proof')+' · w='+ctx.s.item.w)
  }
  function renderDetail(item,resetScroll=false) {
    const article=$('article')
    if(!article || !item) return
    const prevTop=article.scrollTop
    ctx.view.detail(article,item,ctx.s.filters.query,dir=>expandContext(dir),0,0)
    if(item.truncated) {
      const conv=article.querySelector('.conversation')
      if(conv) button(conv,t('loadMoreText'),()=>loadMoreText(),'turn-more')
    }
    if(resetScroll) {
      article.scrollTop=0
      const hit=article.querySelector('.hit mark,.hit blockquote')
      if(hit && hit.offsetTop>article.clientHeight) article.scrollTop=hit.offsetTop-article.clientHeight/3
    } else {
      article.scrollTop=prevTop
    }
  }
  async function expandContext(dir) {
    if(!ctx.s?.item) return
    const cur=ctx.s.item
    if((dir==='before' && cur._expBefore) || (dir==='after' && cur._expAfter)) return
    if(dir==='before') cur._expBefore=true; else cur._expAfter=true
    try {
      const startRows=cur.context?.length?cur.context:[cur]
      const edge=dir==='before'?startRows[0]:startRows[startRows.length-1]
      const r=await api('open',{w:cur.w,anchor_w:edge.w,before:dir==='before'?16:0,after:dir==='after'?16:0,...(quick?{quick:true}:{})})
      if(!r || ctx.s?.item!==cur) return
      const latest=cur.context?.length?cur.context:[cur]
      const merged=new Map(latest.map(x=>[x.w,x]))
      let added=0
      for(const x of (r.item.context||[])) {
        if(!merged.has(x.w)) added++
        merged.set(x.w,x)
      }
      cur.context=[...merged.values()].sort((a,b)=>a.w-b.w)
      if(dir==='before') cur.hasMoreBefore=added>=16
      else cur.hasMoreAfter=added>=16
      if(quick) {
        const box=$('.context')
        if(box) {
          box.replaceChildren()
          ctx.view.context(box,cur,ctx.s.filters.query,d=>expandContext(d),0,0)
          bdi(box,'quote_sha256 '+short(cur.quote_sha256,12))
          const go=add(box,'a',t('openInWorkbench'),'quick-open')
          go.href='/?w='+cur.w
        }
      } else {
        renderDetail(cur,false)
      }
    } finally {
      if(dir==='before') cur._expBefore=false; else cur._expAfter=false
    }
  }
  async function loadMoreText() {
    if(!ctx.s?.item?.truncated || ctx.s.item._loadingMore) return
    const cur=ctx.s.item, reqOffset=cur.next_offset
    cur._loadingMore=true
    try {
      const r=await api('open',{w:cur.w,offset:reqOffset,before:0,after:0})
      if(!r || ctx.s?.item!==cur || cur.next_offset!==reqOffset) return
      cur.text=(cur.text||'')+(r.item.text||'')
      cur.length=(cur.length||0)+(r.item.length||0)
      cur.truncated=!!r.item.truncated
      cur.next_offset=r.item.next_offset
      renderDetail(cur,false)
    } finally {
      cur._loadingMore=false
    }
  }
  async function loadVerifiedOriginal(box,x,orig) {
    const current=ctx.s, reqItem=ctx.s?.item
    if(!current || ctx.safeText) return
    const targetW=orig.paired_audio_w || x.w
    const btn=box.querySelector('.orig-load')
    if(btn) btn.disabled=true
    let resp
    try {
      resp=await fetch('/original',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({w:targetW,nav_w:x.nav_w||null,ns:ctx.s.ns}),cache:'no-store',signal:ctx.work?.signal})
      if([401,403].includes(resp.status)) { if(current===ctx.s) hardClear(true); return }
      if(!resp.ok) {
        const err=await resp.json().catch(()=>({error:'unavailable'}))
        const ok=await api('head',{},null)
        if(ok && current===ctx.s && ctx.s.item===reqItem && !ctx.safeText) {
          if(btn) btn.disabled=false
          error(err.error||'unavailable',()=>loadVerifiedOriginal(box,x,orig),box)
        }
        return
      }
      const ep=Number(resp.headers.get('X-Shilu-Epoch')||'-1')
      const st=resp.headers.get('X-Shilu-Store')||''
      if(!ctx.s?.head || current!==ctx.s || (ep>=0 && ep!==ctx.s.head.epoch) || (st && st!==ctx.s.head.store_id)) {
        hardClear()
        return
      }
      const blob=await resp.blob()
      if(!ctx.s || current!==ctx.s || ctx.s.item!==reqItem || ctx.safeText || !box.isConnected) return
      cleanupMedia()
      const url=URL.createObjectURL(blob)
      activeBlobs.add(url)
      const mime=(resp.headers.get('Content-Type')||orig.mime||'').split(';')[0].trim().toLowerCase()
      const fname=decodeURIComponent(resp.headers.get('X-Shilu-Filename')||orig.filename||'original')
      box.querySelector('.orig-viewer')?.remove()
      const viewEl=add(box,'div',null,'orig-viewer')
      if(mime.startsWith('audio/')) {
        if('mediaSession' in navigator) try{navigator.mediaSession.metadata=null}catch{}
        const a=add(viewEl,'audio')
        a.controls=true
        a.preload='metadata'
        a.src=url
        if(orig.audio_start_ms) {
          a.addEventListener('loadedmetadata',()=>{try{a.currentTime=orig.audio_start_ms/1000}catch{}},{once:true})
        }
        a.addEventListener('play',()=>{if('mediaSession' in navigator) try{navigator.mediaSession.metadata=null}catch{}})
      } else if(mime.startsWith('image/')) {
        const img=add(viewEl,'img')
        img.alt=fname
        img.src=url
      } else if(mime==='application/pdf') {
        const fr=add(viewEl,'iframe')
        fr.title=fname
        fr.src=url
      } else {
        const dl=add(viewEl,'a',t('downloadFile')+' · '+fname,'official-link')
        dl.href=url
        dl.download=fname
        dl.click()
      }
      if(btn) btn.disabled=false
    } catch {
      if(current===ctx.s) {
        const ok=await api('head',{},null)
        if(ok && current===ctx.s) {
          if(btn) btn.disabled=false
          error('unavailable',()=>loadVerifiedOriginal(box,x,orig),box)
        }
      }
    }
  }
  function citation(x) {
    const us=x.occurred_from??(x.observed_us||null)
    const date=us!=null?new Intl.DateTimeFormat('sv-SE',{dateStyle:'short'}).format(us/1000):'—'
    return (x.occurred_from==null?t('captured')+' ':'')+'['+date+' · '+x.namespace+' · w='+x.w+']'
  }
  function back(parent) {
    const b=button(parent,t('back'),()=>{
      body.classList.remove('reading')
      history.replaceState(null,'',location.pathname)
      $('.row.selected')?.focus()
    },'back')
    parent.prepend(b)
  }
  function hashes(group,values) {
    const full=el('div')
    for(const [label,value] of Object.entries(values)) {
      const line=add(group,'p',label)
      bdi(line,value.slice(0,6)+'…'+value.slice(-5))
      copy(line,'copy',value)
      bdi(add(full,'p',label+' '),value)
    }
    details(group,t('expand')).append(full)
  }
  function detailSlot(parent,x,group,actions) {
    copy(actions,'cite',x.text+'\n'+friendly(ctx.s.head,ctx.lang,x.namespace)+' · '+ctx.view.when(x)+' '+citation(x),'cite')
    button(actions,t('brief'),()=>tab('brief'))
    back(parent)
    if(!quick && x.original) {
      const orig=x.original
      const box=add(parent,'div',null,'original-box')
      const conv=parent.querySelector('.conversation')
      if(conv) parent.insertBefore(box,conv)
      const row=add(box,'div',null,'flex')
      if(ctx.safeText) {
        add(row,'small',t('safeTextOn'))
      } else {
        if(orig.has_original && !orig.deferred_large) {
          const lbl=orig.paired_audio_w?t('pairedAudio'):orig.kind==='audio'?t('playAudio'):orig.kind==='image'?t('previewImage'):orig.kind==='pdf'?t('previewPdf'):t('openOriginal')
          button(row,lbl,()=>loadVerifiedOriginal(box,x,orig),'primary orig-load')
        }
        if(orig.official_url && orig.official_host) {
          const a=add(row,'a',t('openOfficial')+' ('+orig.official_host+')','official-link')
          a.href=orig.official_url
          a.target='_blank'
          a.rel='noopener noreferrer'
        }
        if(orig.deferred_large) add(box,'small',t('deferred_large'),'warn-text')
        else if(!orig.has_original && !orig.official_url) add(box,'small',t('originalMissing'))
        if(orig.has_original || orig.official_url) add(box,'small',t('mediaBoundary'))
      }
    }
    hashes(group,{Source:x.source,quote_sha256:x.quote_sha256,'Logical record':x.logical})
    const coord=add(group,'p','Unit')
    bdi(coord,'r='+x.r+' · Unit '+x.u+' · bytes ['+x.offset+', '+x.length+')')
    const ver=add(group,'p',t('bytes'))
    bdi(ver,short(x.version,18)).title=x.version
    const ids=ctx.s.items.find(row=>row.w===x.w)?.actions||[]
    const current=ctx.s.heads.find(h=>!h.incomplete&&[...h.active,...(h.challenged||[])].some(id=>ids.includes(id)))
    if(x.kind===1 && !x.derived && !['agent','assistant','tool'].includes(x.actor)) controls(actions,x.w,current)
    const local=add(parent,'div',null,'local')
    const hint=add(local,'span',t('localSlot')+' ','slot-hint')
    add(hint,'kbd','E')
    button(local,t('preview'),()=>preview([x.w]),'danger')
  }
  function controls(parent,w,head) {
    const form=details(parent,t('decision'))
    form.className='decision'
    const picker=add(form,'select')
    add(picker,'option',t('topic')).value=''
    const heads=ctx.s.heads.filter(h=>!h.incomplete)
    heads.forEach((h,i)=>{
      add(picker,'option',short(h.summary||h.scope+' / '+h.key,42)).value=i
      if(h===head) picker.value=i
    })
    const custom=details(form,t('custom'))
    const scope=field(custom,'slot','text',head?.scope)
    const subject=field(custom,'subject')
    const fields=[scope,subject,field(custom,'key','text',head?.key)]
    function showSubject() {
      if(head) form.insertBefore(subject.parentElement,custom)
      else custom.insertBefore(subject.parentElement,fields[2].parentElement)
      subject.title=t('choose')
    }
    showSubject()
    picker.onchange=()=>{
      head=heads[picker.value]
      fields[0].value=head?.scope||''
      fields[2].value=head?.key||''
      subject.value=''
      showSubject()
      custom.open=!head
    }
    function slot() {
      const [scope,subject,key]=fields.map(i=>i.value.trim())
      return {scope,subject,key}
    }
    const btns=add(form,'div',null,'flex')
    if(w) button(btns,t('review'),()=>{
      if(!head && !custom.open) { custom.open=true; scope.focus(); return }
      review({w,slot:slot(),subject_tag:head?.subject})
    },'primary')
    button(btns,t('refute'),async()=>{
      const r=await api('refute',{slot:slot(),query:ctx.s.filters.query,valid_at:ctx.s.filters.valid_at||Date.now()*1000,as_of:ctx.s.filters.as_of})
      if(!r) return
      const box=modal(t('refute')), pair=add(box,'div',null,'pair')
      for(const k of ['then','hindsight','latest','candidates']) {
        const col=add(['latest','candidates'].includes(k)?box:pair,'div')
        add(col,'h3',t(k))
        if(r[k]) evidence(col,r[k])
        else add(col,'p',t('noCut'),'warn')
      }
      audit(box,r)
    })
  }
  function evidence(parent,frame) {
    if(!frame.evidence.length) add(parent,'p',t(frame.unknown_after_erasure?'mismatch':'noMatch'))
    for(const v of frame.evidence) {
      const p=add(parent,'p',v.text,frame.conflict?'warn':'')
      ctx.view.cite(p,v.w)
    }
  }
  function audit(parent,r) {
    add(parent,'h3',t('action')+' · G5 '+r.g5.status,r.g5.reusable?'active':'warn')
    add(details(parent,t('receipt')),'pre',JSON.stringify({receipt:r.receipt,result:r.g5},null,2))
  }
  async function review(input) {
    const r=await api('review',input)
    if(!r) return
    const d=modal(t('decision'))
    add(d,'h3',Object.values(input.slot).join(' / '))
    add(d,'blockquote',r.candidate.text)
    ctx.view.cite(d,input.w)
    const pair=add(d,'div',null,'pair')
    for(const x of r.choices) {
      const col=add(pair,'div')
      add(col,'small','#'+x.action+' · '+ctx.view.date(x.effective))
      add(col,'blockquote',x.text)
      ctx.view.cite(col,x.w)
    }
    add(d,'p',t('valid_at')+' · '+t('now'))
    const foot=add(d,'div',null,'modal-foot')
    button(foot,t('confirm'),async e=>{
      e.currentTarget.disabled=true
      const result=await api('confirm',{...input,seal:r.seal})
      if(!result) return
      d.remove()
      await reload()
      if(!ctx.s) return
      const receipt=modal('resolve · G5')
      evidence(receipt,result.resolve)
      audit(receipt,result)
    },'primary')
  }
  async function preview(ids) {
    const r=await api('preview',{ids})
    if(!r) return
    const d=modal(t('preview')+' · '+count(ids.length),false,true)
    const impact=add(d,'div')
    impact.id='impact'
    d.setAttribute('aria-describedby','impact')
    add(impact,'p',t('irreversible'),'danger-note')
    for(const x of r.targets) {
      const card=add(impact,'section',null,'summary-card')
      const p1=add(card,'p',x.namespace)
      bdi(p1,'w='+x.w+' · r='+x.r+' · '+count(x.targets)+' Unit')
      const p2=add(card,'p',t('affected'))
      add(p2,'span',x.retired_action_ids.join(', ')||'—',x.retired_action_ids.length?'warn-text':'')
      hashes(card,{Source:x.source,version:x.version,plan:x.plan})
    }
    add(d,'p',t('cache'),'muted-note')
    add(d,'p','plaintext_unerasable · '+t('boundary')+' · '+r.plaintext_unerasable.join(', '),'warn')
    const foot=add(d,'div',null,'modal-foot')
    const closeBtn=button(foot,t('cancel'),()=>d.close())
    button(foot,t('erase'),async e=>{
      e.currentTarget.disabled=true
      const cur=ctx.s
      if(cur) cur.erasing=true
      cancel()
      closeBtn.focus()
      ctx.pulse?.abort()
      ctx.pulse=null
      const result=await api('forget',{ids,seal:r.seal},null)
      if(cur && cur===ctx.s) {
        cur.erasing=false
        if(result) error('partial')
      }
    },'danger')
    closeBtn.focus()
  }
  async function compare(h,actions,focus) {
    cancel()
    ctx.work=new AbortController()
    const id=ctx.requestSeq, parent=$('article')
    parent.replaceChildren()
    if(focus) body.classList.add('reading')
    back(parent)
    const head=add(parent,'div',null,'detail-head')
    add(head,'h2',decisionLabel(h,ctx.view,t))
    const status=h.incomplete?'incomplete':h.conflict?'conflict':h.challenged?.length?'challenged':h.active.length?'active':'retired'
    add(head,'span',t(status),'status-tag '+status)
    bdi(details(parent,t('custom')),h.subject)
    const history=actions.filter(x=>x.scope===h.scope&&x.subject===h.subject&&x.key===h.key)
    const pair=add(parent,'div',null,'pair')
    const live=[...h.active,...(h.challenged||[])]
    pair.classList.toggle('single',live.length<=1)
    for(const [idx,i] of live.entries()) {
      const a=history.find(x=>x.a===i)
      const col=add(pair,'div',null,idx===0?'side-a':'side-b')
      const hdr=add(col,'small',null,'meta-row')
      add(hdr,'span','#'+i,idx===0&&!h.conflict?'active':idx>0||h.conflict?'warn-text':'active')
      add(hdr,'time',ctx.view.date(a.valid_from))
      const r=await api('open',{w:a.value_w})
      if(!r || id!==ctx.requestSeq) return
      const parsed=ctx.view.present(r.item.text)
      const formatted=ctx.view.prose(add(col,'blockquote'),parsed.text)
      const shortState=parsed.state && parsed.state.length<=24 && !parsed.text.includes(parsed.state)
      if(shortState || parsed.ref) {
        const extra=add(col,'small',null,'meta-note')
        if(shortState) add(extra,'span',parsed.state,'status-tag active')
        if(parsed.ref) bdi(extra,t('reference')+' · '+parsed.ref)
      }
      if(parsed.stripped || formatted) {
        const rawBox=details(col,t('rawText'))
        add(rawBox,'pre',r.item.text)
      }
      const foot=add(col,'div',null,'flex card-foot')
      ctx.view.cite(foot,a.value_w)
      controls(col,a.value_w,h)
    }
    const chain=add(parent,'section',null,'history-card')
    const chHead=add(chain,'p',t('historyChain'),'card-title')
    bdi(chHead,'Epoch '+count(ctx.s.head.epoch))
    for(const a of history) {
      const st=a.erased?'erasedLabel':h.incomplete?'incomplete':h.active.includes(a.a)?'active':h.challenged?.includes(a.a)?'challenged':'replaced'
      const line=add(chain,'p',null,'history-row')
      const left=add(line,'span')
      bdi(left,'#'+a.a+(a.target_a?' → #'+a.target_a:'')+' · s='+a.seq+' · '+ctx.view.date(a.valid_from))
      if(!a.erased) ctx.view.cite(left,a.basis_w)
      add(line,'span',t(st),'status-tag '+(a.erased?'retired':st))
    }
    const foot=add(parent,'div',null,'local')
    add(foot,'span',t('localSlot'),'slot-hint')
    button(foot,t('dependencies'),()=>tab('dependencies'))
  }
  return {select,renderDetail,citation,detailSlot,audit,preview,compare}
}

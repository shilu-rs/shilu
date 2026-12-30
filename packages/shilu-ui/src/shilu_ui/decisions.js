import {add,short} from './kernel.js'

export function formatCoverage(items,t) {
  const grouped=new Map()
  for(const raw of items) {
    const [src,code]=String(raw).split(':')
    if(!grouped.has(src)) grouped.set(src,new Set())
    if(code) grouped.get(src).add(code)
  }
  return [...grouped.entries()].map(([src,codes])=>{
    const reasons=[...codes].map(c=>t('code_'+c)!=='code_'+c?t('code_'+c):c)
    return reasons.length?`${src}（${reasons.join(' / ')}）`:src
  }).join(' · ')
}

export function decisionLabel(h,view,t) {
  const raw=(h.summary||'').split(' · ').map(p=>view.clean(view.present(p).text)).join(' · ').trim()
  const generic=h.key==='decision' || h.key==='status' || /^sha256:/i.test(h.key||'')
  if(generic && raw) return short(raw.split(/[。！？\n]/)[0]||raw,42)
  return `${h.scope} / ${/^sha256:/i.test(h.key||'')?short(h.key,16):h.key}`
}

export function groups(list,{s,t,count,button,modal,error,api,audit,details,view,compare,reset,announce=()=>{}}) {
  list.replaceChildren()
  const {heads,actions,events}=s.dep
  if(s.tab==='dependencies') {
    add(list,'h2',t('dependencies'))
    const card=add(list,'section',null,'summary-card')
    const wline=add(card,'p',t('water'))
    add(wline,'bdi',count(s.dep.searchable_s)+' / '+count(s.dep.seq))
    if(s.dep.counts) {
      const [ok,total]=s.dep.counts
      const cline=add(card,'p',t('events'))
      const msg=t(ok===total?'verified':'partial')+' · '+count(ok)+' / '+count(total)
      add(cline,'span',msg,ok===total?'active':'warn')
      announce(msg+(events.length?' · Epoch '+count(events[events.length-1].epoch):''))
    }
    for(const k of ['gaps','pending']) if(s.dep[k]?.length) {
      const p=add(list,'p',t(k==='gaps'?'uncovered':k)+' · '+formatCoverage(s.dep[k],t),'warn')
      p.title=s.dep[k].join(', ')
    }
    const actRow=add(list,'div',null,'flex detail-actions')
    button(actRow,t('receipt'),()=>{
      const d=modal(t('receipt'))
      const input=add(d,'textarea')
      input.setAttribute('aria-label',t('receipt'))
      const foot=add(d,'div',null,'modal-foot')
      button(foot,t('receipt')+' · '+t('check'),async()=>{
        let receipt
        try {receipt=JSON.parse(input.value)} catch {return error('invalid')}
        const r=await api('check',{receipt})
        if(r) audit(modal('G5'),r)
      },'primary')
    })
    add(list,'h3',t('events'),'day')
    if(!events.length) {
      const empty=add(list,'section',null,'summary-card')
      add(empty,'p',t('noErasures'))
    }
    for(const ev of events.slice().reverse()) {
      const entry=details(list,'Epoch '+count(ev.epoch)+' · '+t('affected')+' #'+ev.retired_action_ids.join(', '))
      entry.className='proof'
      button(entry,t('check'),async()=>{
        const r=await api('recheck',{epoch:ev.epoch})
        if(r) {
          const msg=r.verified?'✓ '+t('verified'):t('partial')
          add(entry,'p',msg,r.verified?'active':'danger')
          announce(msg+' · Epoch '+count(ev.epoch))
        }
      })
      add(entry,'pre',JSON.stringify(ev,null,2))
    }
    return
  }
  const matches=heads.filter(h=>{
    const f=s.filters
    return [h.scope,h.key,h.summary].join(' ').toLowerCase().includes((f.query||'').toLowerCase()) &&
      (!f.state || (f.state==='conflict'?h.conflict||h.challenged?.length:f.state==='active'?h.active.length:
       f.state==='challenged'?h.challenged?.length:!h.incomplete&&!h.active.length))
  })
  const rows=[]
  matches.forEach((head,idx)=>{
    const row=add(list,'div',null,'row'+(idx===0?' selected':''))
    rows.push(row)
    const box=add(row,'div')
    const meta=add(box,'small',null,'meta-row')
    const metaLabel=/^sha256:/i.test(head.key||'')?head.scope:`${head.scope} / ${head.key}`
    view.highlight(add(meta,'strong'),metaLabel,s.filters.query)
    const status=head.incomplete?'incomplete':head.conflict?'conflict':head.challenged?.length?'challenged':head.active.length?'active':'retired'
    add(meta,'span',t(status),'status-tag '+status)
    const rawSummary=head.summary||t('unavailable')
    const parsedSummary=rawSummary.split(' · ').map(part=>view.clean(view.present(part).text,s.filters.query)).join(' · ')
    view.highlight(add(box,'h3'),s.filters.query?parsedSummary:short(parsedSummary,110),s.filters.query)
    const ids=[...head.active,...(head.challenged||[])].map(i=>'#'+i).join(' vs ')
    if(ids) add(box,'small',null,'row-foot').append(Object.assign(document.createElement('bdi'),{textContent:ids,dir:'ltr'}))
    row.onclick=()=>{
      rows.forEach(r=>r.classList.remove('selected'))
      row.classList.add('selected')
      compare(head,actions,true)
    }
  })
  if(matches.length) compare(matches[0],actions,false)
  else {
    document.querySelector('article')?.replaceChildren()
    const box=add(list,'div',null,'empty-state')
    add(box,'p',t('noMatch'))
    button(box,t('reset'),reset)
  }
}
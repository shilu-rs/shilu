import {add,short} from './kernel.js'

export function label(value,lang) {
  return typeof value==='string'?value:value?.[lang]||value?.en||value?.['zh-CN']
}
export function friendly(head,lang,ns) {
  return label(head.labels?.namespaces?.[ns]?.label,lang) || ns.replace(/[-_.]+/g,' ').replace(/^./,c=>c.toUpperCase())
}
export function sources(aside,s,lang,t,button,choose) {
  const {allow,labels}=s.head
  const area=add(aside,'div',null,'sources')
  function entry(parent,title,ns) {
    const b=button(parent,short(title,18),()=>choose(ns))
    b.dataset.ns=ns
    b.title=title
  }
  entry(area,t('all'),'')
  const groups=(labels?.groups||[]).map(g=>({...g,members:allow.filter(n=>labels.namespaces[n]?.group===g.id)}))
  const loose=allow.filter(n=>!groups.some(g=>g.members.includes(n)))
  let parent=area
  ;[...groups,...loose].forEach((g,i)=>{
    if(i===6) {
      parent=add(area,'details')
      add(parent,'summary',t('moreSources'))
    }
    if(typeof g==='string') return entry(parent,friendly(s.head,lang,g),g)
    const line=add(parent,'div',null,'sourceGroup')
    const toggle=button(line,'▸',()=>{
      children.hidden=!children.hidden
      toggle.textContent=children.hidden?'▸':'▾'
      toggle.setAttribute('aria-expanded',String(!children.hidden))
    })
    const title=label(g.label,lang)||g.id
    toggle.setAttribute('aria-label',title)
    toggle.setAttribute('aria-expanded','false')
    entry(line,title,g.members.join(','))
    const children=add(parent,'div',null,'children')
    children.hidden=true
    for(const ns of g.members) entry(children,friendly(s.head,lang,ns),ns)
  })
}
export function toolbar(bar,s,t,button,reload) {
  bar.replaceChildren()
  bar.hidden=['decisions','dependencies'].includes(s.tab)
  if(bar.hidden) return
  const seg=add(bar,'div',null,'seg-group')
  for(const [hours,key] of [[24,'day'],[168,'week'],[720,'month'],[0,'allTime']]) {
    const b=button(seg,t(key),()=>{
      s.hours=hours
      s.filters.auto=false
      delete s.filters.time_to
      if(hours) s.filters.time_from=(Date.now()-hours*3600000)*1000
      else delete s.filters.time_from
      for(const i of document.querySelectorAll('[type=datetime-local]')) if(i.name!=='valid_at') i.value=''
      reload()
    },'')
    b.dataset.hours=hours
  }
  const sort=add(bar,'select')
  sort.setAttribute('aria-label',t('sort'))
  for(const key of ['relevance','recent','scan']) add(sort,'option',t(key)).value=key
  sort.onchange=()=>{s.filters.order=sort.value;reload()}
}
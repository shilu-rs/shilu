import {add,short} from './kernel.js'

export function briefSlot(list,result,{s,t,copy,citation,load,button,cancel,reload,view,name}) {
  const key=JSON.stringify([s.filters,result.allow,result.epoch,result.seq])
  if(key!==s.cache?.key) s.cache={key}
  if(result.brief) s.cache.brief=result.brief
  const block=add(list,'div',null,'brief')
  add(block,'p',t('briefNote'),'brief-note').setAttribute('aria-description','derived=true, instruction_authority=none')
  const coords=s.items.map(x=>citation(x)+' source='+x.source+' quote_sha256='+x.quote_sha256)
  const actions=add(block,'div',null,'flex brief-actions')
  if(coords.length) copy(actions,'prompt',[t('instructions'),...coords].join('\n'),'prompt')
  if(result.model && s.items.length===result.items.length && coords.length)
    button(actions,t('generate')+' · '+short(result.model,18),()=>load(false,0,true),'primary','generate')
  button(actions,t('clear'),()=>{
    cancel()
    s.cache=s.item=null
    s.items=[]
    list.replaceChildren(t('clean'))
    document.querySelector('article').replaceChildren()
    button(list,t('refresh'),reload)
  },'','destroy')
  const unresolved=add(block,'div',null,'brief-conflicts')
  for(const x of s.items) {
    const conflict=['conflict','challenged','incomplete'].includes(x.state)
    if(conflict && !unresolved.childNodes.length) add(unresolved,'h3',t('conflict'),'warn')
    const p=add(conflict?unresolved:block,'p',null,'brief-item')
    const label=(name?name(x.namespace):x.namespace)+' · '+view.when(x)
    add(p,'small',label).title=citation(x)+' · quote_sha256='+x.quote_sha256
    const body=add(p,'span',null,'brief-text')
    const rawText=s.cache.brief?.[x.w]||view.present(x.text).text
    const cleaned=view.clean(rawText)
    const sentences=Intl.Segmenter?new Intl.Segmenter(document.documentElement.lang||undefined,{granularity:'sentence'}).segment(cleaned):[{segment:cleaned}]
    for(const sentence of sentences) {
      body.append(sentence.segment)
      view.cite(body,x.w)
    }
  }
  if(!unresolved.childNodes.length) unresolved.remove()
}
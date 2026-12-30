// Projection-only renderer. Shell extensions receive a mount point, never credentials.
export const el = (tag,text='',className='') => Object.assign(document.createElement(tag),{textContent:text,className})
export const add = (parent,...args) => parent.appendChild(el(...args))
export const bdi = (parent,text) => Object.assign(add(parent,'bdi',text),{dir:'ltr'})
export function short(value,n=86) {
  const segments = Intl.Segmenter ? new Intl.Segmenter().segment(value) : Array.from(value)
  let str = '', count = 0
  for (const item of segments) {
    if (++count > n) return str+'…'
    str += item.segment ?? item
  }
  return str
}
const RAW_SENDER = /^(?:wxid_[A-Za-z0-9_-]+|[A-Za-z0-9._-]+@chatroom|[\w-]+@openim)\s*[:：]\s*\n?/
const RAW_HANDLE = /^(?=[A-Za-z0-9_-]*[\d_-])[A-Za-z][A-Za-z0-9_-]{4,31}:\n/
const HTML_ENT = /&(?:nbsp|gt|lt|amp|quot|#39|#x27|#(\d+));/gi
const MAIL_QUOTE = /^(?:.{1,80}(?:在\s*\d{4}年.{1,25}写道|wrote)\s*[:：]|[-—–\s]{2,}(?:原始邮件|Original Message|转发邮件)[-—–\s]{2,})\s*$/i
function decodeEntities(s='') {
  if(!HTML_ENT.test(s)) return s
  return s.replace(HTML_ENT,(m,num)=>{
    const k=m.toLowerCase()
    if(k==='&nbsp;') return ' '
    if(k==='&gt;') return '>'
    if(k==='&lt;') return '<'
    if(k==='&amp;') return '&'
    if(k==='&quot;') return '"'
    if(k==='&#39;'||k==='&#x27;') return "'"
    return num?String.fromCodePoint(Number(num)):m
  }).replace(/[ \t]{3,}/g,'  ')
}
function humanBytes(n) {
  if(n==null || isNaN(n)) return ''
  if(n<1024) return n+' B'
  if(n<1048576) return (n/1024).toFixed(n<10240?1:0)+' KB'
  return (n/1048576).toFixed(1)+' MB'
}
function humanDuration(ms,lang) {
  if(!ms || isNaN(ms)) return ''
  const sec=Math.round(ms/1000), m=Math.floor(sec/60), s=sec%60
  return lang==='en'?(m?`${m}m ${s}s`:`${s}s`):(m?`${m}分${s}秒`:`${s}秒`)
}
function extractJsonString(src,key) {
  const m=src.match(new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\])*)`))
  if(!m) return ''
  try { return JSON.parse('"'+m[1]+'"') } catch { return m[1].replace(/\\n/g,'\n').replace(/\\"/g,'"') }
}
function extractJsonNum(src,key) {
  const m=src.match(new RegExp(`"${key}"\\s*:\\s*(\\d+)`))
  return m?Number(m[1]):0
}
export function kernel(lang, t, {detailSlot=null,briefSlot=null,name=x=>x}={}) {
  const date = us => {
    if(!us) return '—'
    const d=new Date(us/1000), now=new Date()
    if(d.toDateString()===now.toDateString())
      return new Intl.DateTimeFormat(lang,{hour:'2-digit',minute:'2-digit'}).format(d)
    if(d.getFullYear()===now.getFullYear())
      return new Intl.DateTimeFormat(lang,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}).format(d)
    return new Intl.DateTimeFormat(lang,{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}).format(d)
  }
  const num = value => new Intl.NumberFormat(lang).format(value)
  const cite = (parent,w) => Object.assign(add(parent,'a','[w='+w+']','cite-pill'),{dir:'ltr',href:'#/w/'+w})
  function present(raw='') {
    if(!raw) return {kind:'plain',text:'',stripped:false}
    if(RAW_SENDER.test(raw)) {
      const rest=decodeEntities(raw.replace(RAW_SENDER,'').trim())
      return {kind:'chat',text:rest||raw,stripped:true}
    }
    if(RAW_HANDLE.test(raw)) {
      const rest=decodeEntities(raw.replace(RAW_HANDLE,'').trim())
      return {kind:'chat',text:rest||raw,stripped:true}
    }
    const trimmed=raw.trim()
    if(trimmed.startsWith('{')) {
      let obj=null
      try { obj=JSON.parse(trimmed) } catch {}
      if(obj && typeof obj==='object' && typeof obj.quote==='string') {
        return {kind:'decision',text:decodeEntities(obj.quote),state:obj.state||'',ref:obj.reference||'',stripped:true}
      }
      if(!obj && /"quote"\s*:\s*"/.test(trimmed)) {
        const q=extractJsonString(trimmed,'quote')
        if(q) return {kind:'decision',text:decodeEntities(q),state:extractJsonString(trimmed,'state'),ref:extractJsonString(trimmed,'reference'),stripped:true}
      }
      if(obj && typeof obj==='object' && obj.anchor && typeof obj.anchor==='object' && obj.anchor.filename) {
        const anc=obj.anchor
        const parts=[anc.filename]
        if(anc.size_bytes) parts.push(humanBytes(anc.size_bytes))
        const note=obj.coverage_state==='full_native'?'':t('navOnlyDoc')
        return {kind:'docnav',title:anc.filename,text:parts.join(' · '),note,mediaUs:anc.mtime_us||null,stripped:true}
      }
      if(!obj && /"filename"\s*:\s*"/.test(trimmed)) {
        const fn=extractJsonString(trimmed,'filename')
        if(fn) {
          const sz=extractJsonNum(trimmed,'size_bytes')
          const parts=[fn]
          if(sz) parts.push(humanBytes(sz))
          return {kind:'docnav',title:fn,text:parts.join(' · '),note:t('navOnlyDoc'),mediaUs:extractJsonNum(trimmed,'mtime_us')||null,stripped:true}
        }
      }
      if((obj && (obj.media_mime || obj.opaque_asset_id || obj.asset_sha256)) ||
         (!obj && /"(?:media_mime|opaque_asset_id|asset_sha256)"\s*:/.test(trimmed))) {
        const mime=obj?.media_mime || extractJsonString(trimmed,'media_mime')
        const kindLabel=mime.startsWith('image/')?t('mediaImage'):mime.startsWith('audio/')?t('mediaAudio'):
          mime==='application/pdf'?t('mediaPdf'):t('mediaFile')
        const sub=mime.includes('/')?mime.split('/')[1].toUpperCase():''
        const w=obj?.width_px ?? extractJsonNum(trimmed,'width_px')
        const h=obj?.height_px ?? extractJsonNum(trimmed,'height_px')
        const dur=obj?.duration_ms ?? extractJsonNum(trimmed,'duration_ms')
        const pg=obj?.page_count ?? extractJsonNum(trimmed,'page_count')
        const sz=obj?.byte_len ?? extractJsonNum(trimmed,'byte_len')
        const mediaUs=obj?.file_mtime_utc_us || obj?.observed_utc_us || extractJsonNum(trimmed,'file_mtime_utc_us') || extractJsonNum(trimmed,'observed_utc_us') || null
        const parts=[kindLabel]
        if(sub && sub!=='PDF') parts.push(sub)
        if(w && h) parts.push(`${w}×${h}`)
        if(dur) parts.push(humanDuration(dur,lang))
        if(pg) parts.push(`${num(pg)} ${t('pages')}`)
        if(sz) parts.push(humanBytes(sz))
        const rawNote=obj?.custody_note || extractJsonString(trimmed,'custody_note')
        const note=/store_managed_copy/i.test(rawNote)?t('managedMedia'):rawNote
        return {kind:'media',text:parts.join(' · '),note,mediaUs,stripped:true}
      }
    }
    const decoded=decodeEntities(raw)
    return {kind:'plain',text:decoded,stripped:decoded!==raw}
  }
  const stamp=(x,parsed)=>{
    const base=x.occurred_from??(x.observed_us||null)
    if(base) return base
    return (parsed??present(x.text)).mediaUs || null
  }
  const when=(x,parsed)=>{
    const p=parsed??present(x.text)
    const us=stamp(x,p)
    if(!us) return '—'
    const prefix=(x.occurred_from==null && !p.mediaUs)?t('captured')+' ':''
    return prefix+date(us)
  }
  function clean(text='',query='') {
    const cleaned=decodeEntities(text)
      .replace(/\[([^\]]+)\]\((?:file|t3-thread|https?):\/\/[^)]+\)/g,'$1')
      .replace(/https?:\/\/\S{45,}/g,u=>u.slice(0,32)+'…')
      .replace(/^\s{0,3}#{1,6}\s+/gm,'')
      .replace(/\*\*([^*]+)\*\*/g,'$1')
      .replace(/`([^`]+)`/g,'$1')
      .replace(/\s+/g,' ')
      .trim()
    if(!query) return cleaned || text
    const terms=[query,...query.split(/\s+/)].filter(Boolean).map(q=>q.toLowerCase())
    const lowRaw=text.toLowerCase(), lowClean=cleaned.toLowerCase()
    const rawHit=terms.some(q=>lowRaw.includes(q)), cleanHit=terms.some(q=>lowClean.includes(q))
    return (rawHit && !cleanHit)?text:(cleaned || text)
  }
  function day(x) {
    const us=stamp(x)
    if(!us) return ''
    const now=new Date(), value=new Date(us/1000)
    if(value.toDateString()===now.toDateString()) return t('today')
    now.setDate(now.getDate()-1)
    return value.toDateString()===now.toDateString()?t('yesterday'):value.toLocaleDateString(lang)
  }
  function role(x,parsed) {
    const speaker=x.speaker?.toLowerCase(), actor=x.actor?.trim()
    const actorLow=actor?.toLowerCase()
    if([speaker,actorLow].some(v=>['agent','assistant','bot','model','ai'].includes(v))) return 'AI'
    if([speaker,actorLow].some(v=>['user','owner','me','owner本人'].includes(v))) return t('me')
    if(actor && actorLow!=='import' && !RAW_SENDER.test(actor+':')) return actor
    if(x.speaker && speaker!=='import' && !RAW_SENDER.test(x.speaker+':')) return x.speaker
    if(parsed?.kind==='chat') return t('unknownSender')
    if(parsed?.kind==='media') return t('mediaFile')
    return t('document')
  }
  function highlight(node,text,query='') {
    const terms=[query,...query.split(/\s+/)].filter(Boolean)
    const lower=text.toLowerCase()
    const term=terms.find(q=>lower.includes(q.toLowerCase()))
    if(!term) { node.append(text); return }
    const needle=term.toLowerCase()
    let start=0, i
    while((i=lower.indexOf(needle,start))>=0) {
      node.append(text.slice(start,i))
      add(node,'mark',text.slice(i,i+needle.length))
      start=i+needle.length
    }
    node.append(text.slice(start))
  }
  function renderInline(parent,line,query='') {
    const token=/\[([^\]]+)\]\(((?:file|t3-thread|https?):\/\/[^)]+)\)|\*\*([^*]+)\*\*|`([^`]+)`|(https?:\/\/\S{45,})/g
    let last=0, m
    while((m=token.exec(line))!==null) {
      if(m.index>last) highlight(parent,line.slice(last,m.index),query)
      if(m[1]) {
        const chip=add(parent,'span',m[1],'link-label')
        chip.title=m[2]
      } else if(m[3]) {
        renderInline(add(parent,'strong'),m[3],query)
      } else if(m[4]) {
        highlight(add(parent,'code'),m[4],query)
      } else if(m[5]) {
        const chip=add(parent,'span',short(m[5].replace(/^https?:\/\//,''),38),'link-label')
        chip.title=m[5]
      }
      last=token.lastIndex
    }
    if(last<line.length) highlight(parent,line.slice(last),query)
  }
  function renderTable(parent,tableLines,query='') {
    const wrap=add(parent,'div',null,'tbl-wrap'), tbl=add(wrap,'table')
    const rows=tableLines.map(l=>l.trim().replace(/^\||\|$/g,'').split('|').map(c=>c.trim()))
    const isSep=r=>r.every(c=>/^:?-{2,}:?$/.test(c))
    rows.forEach((cells,idx)=>{
      if(idx===1 && isSep(cells)) return
      const tr=add(tbl,'tr')
      const tag=idx===0 && rows[1] && isSep(rows[1])?'th':'td'
      for(const c of cells) renderInline(add(tr,tag),c,query)
    })
  }
  function renderProse(bq,text,query='') {
    const lines=text.split('\n')
    const hasRich=/^\s{0,3}#{1,6}\s+|\*\*[^*]+\*\*|\[[^\]]+\]\((?:file|t3-thread|https?):\/\/|https?:\/\/\S{45,}|^\s*\|.+\|\s*$/m.test(text)
    const quoteIdx=lines.findIndex((l,i)=>i>0 && MAIL_QUOTE.test(l.trim()))
    if(!hasRich && quoteIdx<0) { highlight(bq,text,query); return false }
    const renderLines=(target,subset)=>{
      for(let i=0;i<subset.length;i++) {
        if(i>0 && !/^\s*\|.+\|\s*$/.test(subset[i]) && !/^\s*\|.+\|\s*$/.test(subset[i-1])) target.append('\n')
        if(/^\s*\|.+\|\s*$/.test(subset[i]) && subset[i+1] && /^\s*\|.+\|\s*$/.test(subset[i+1])) {
          const tbl=[]
          while(i<subset.length && /^\s*\|.+\|\s*$/.test(subset[i])) tbl.push(subset[i++])
          i--
          renderTable(target,tbl,query)
          continue
        }
        const h=subset[i].match(/^\s{0,3}#{1,6}\s+(.*)$/)
        if(h) renderInline(add(target,'strong',null,'md-h'),h[1],query)
        else renderInline(target,subset[i],query)
      }
    }
    if(quoteIdx>0) {
      renderLines(bq,lines.slice(0,quoteIdx))
      const qBox=add(bq,'details',null,'mail-quote')
      add(qBox,'summary',t('quotedMail')+' · '+short(lines[quoteIdx].trim(),46))
      const inner=add(qBox,'div',null,'mail-quote-body')
      renderLines(inner,lines.slice(quoteIdx+1))
    } else {
      renderLines(bq,lines)
    }
    return true
  }
  function row(parent,x,current,query) {
    const parsed=present(x.text)
    const body=clean(parsed.text,query)
    const docTitle=x.doc_meta?.filename || parsed.title || ''
    const node=add(parent,'div',null,'row'+(current?' selected':''))
    const box=add(node,'div'), line=add(box,'small',null,'meta-row')
    add(line,'strong',name(x.namespace)+' · '+(docTitle?short(docTitle,36):role(x,parsed)))
    const ts=when(x,parsed)
    add(line,'time',ts)
    const heading=docTitle && parsed.kind==='docnav' ? body : (docTitle && !query ? short(body,96) : (query?body:short(body,96)))
    highlight(add(box,'h3'),heading,query)
    if(x.topic) highlight(add(box,'small',null,'row-topic'),x.topic,query)
    const isQuick=document.body.classList.contains('quick')
    if(isQuick || (x.state && x.state!=='history')) {
      const foot=add(box,'small',null,'row-foot')
      add(foot,'span',t(x.state),x.state)
    }
    return node
  }
  function renderBody(box,item,query) {
    const parsed=present(item.text)
    const display=parsed.text+(item.length<item.total_bytes?'…':'')
    const matchedQuery=query && !display.toLowerCase().includes(query.toLowerCase()) && item.text.toLowerCase().includes(query.toLowerCase())
    const bq=add(box,'blockquote')
    const formatted=matchedQuery?(highlight(bq,item.text+(item.length<item.total_bytes?'…':''),query),false):renderProse(bq,display,query)
    const shortState=parsed.state && parsed.state.length<=24 && !parsed.text.includes(parsed.state)
    if(shortState || parsed.ref) {
      const extra=add(box,'small',null,'meta-note')
      if(shortState) add(extra,'span',parsed.state,'status-tag active')
      if(parsed.ref) bdi(extra,t('reference')+' · '+parsed.ref)
    }
    if(parsed.note) add(box,'small',parsed.note,'meta-note')
    return {...parsed,stripped:parsed.stripped||formatted}
  }
  function isDocFlow(rows,x) {
    if(rows.length<=1) return false
    const sameStamp=rows.every(v=>v.observed_us===x.observed_us && (v.occurred_from??null)===(x.occurred_from??null))
    const sameActor=rows.every(v=>(v.actor??null)===(x.actor??null) && (v.speaker??null)===(x.speaker??null))
    return sameStamp && sameActor && rows.some(v=>(v.total_bytes||0)>=256)
  }
  function context(node,x,query,expand,before,after) {
    const rows=x.context?.length?x.context:[x]
    const multi=rows.length>1
    const docFlow=isDocFlow(rows,x)
    node.classList.toggle('has-neighbors',multi && !docFlow)
    node.classList.toggle('doc-flow',docFlow)
    const index=rows.findIndex(v=>v.w===x.w)
    if(x.hasMoreBefore || (index===before && before>0))
      Object.assign(add(node,'button',t(docFlow?'earlierDoc':'earlier'),'turn-more'),{onclick:()=>expand('before')})
    let hitParsed=present(x.text)
    for(const v of rows) {
      const current=v.w===x.w, item=current?x:v
      const parsed=present(item.text)
      const box=add(node,'div',null,current?'hit':'neighbor')
      if(!docFlow && (multi || !node.classList.contains('conversation'))) {
        add(box,'small',role(item,parsed)+(current&&node.classList.contains('conversation')?'':' · '+when(item,parsed)))
      }
      const res=renderBody(box,item,current?query:'')
      if(current) hitParsed=res
    }
    if(x.hasMoreAfter || (rows.length-index-1===after && after>0))
      Object.assign(add(node,'button',t(docFlow?'laterDoc':'later'),'turn-more'),{onclick:()=>expand('after')})
    return hitParsed
  }
  function detail(parent,x,...args) {
    parent.replaceChildren()
    const parsed0=present(x.text)
    const head=add(parent,'div',null,'detail-head')
    add(head,'h2',x.doc_meta?.filename || parsed0.title || name(x.namespace))
    const meta=add(head,'div',null,'detail-meta')
    add(meta,'time',when(x,parsed0))
    if(x.state && x.state!=='history') add(meta,'span',t(x.state),'status-tag '+x.state)
    const actions=add(parent,'div',null,'flex detail-actions')
    const parsed=context(add(parent,'div',null,'conversation'),x,...args)
    const card=add(parent,'section',null,'summary-card')
    const r1=add(card,'p',t('recordTime'))
    bdi(r1,when(x,parsed))
    if(x.state && x.state!=='history') add(r1,'span',t(x.state),'status-tag '+x.state)
    const r2=add(card,'p',t('recordSource'))
    bdi(r2,name(x.namespace)+' · '+role(x,parsed))
    const proof=add(parent,'details',null,'proof')
    const sum=add(proof,'summary',t('proofTitle'))
    bdi(sum,'w='+x.w)
    const sec=add(proof,'section')
    if(parsed.stripped) {
      const rawBox=add(sec,'details')
      add(rawBox,'summary',t('rawText'))
      add(rawBox,'pre',x.text)
    }
    detailSlot?.(parent,x,sec,actions)
  }
  return {date,num,cite,row,detail,context,brief:briefSlot,when,day,highlight,present,clean,prose:renderProse}
}
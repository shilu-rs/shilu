import {add} from './kernel.js'

export function components(t,button,announce=()=>{}) {
  function copy(parent,label,value,id) {
    button(parent,t(label),async e=>{
      const b=e.currentTarget
      await navigator.clipboard.writeText(value)
      b.textContent=t('copied')
    },'',id)
  }
  function details(parent,label) {
    const d=add(parent,'details')
    add(d,'summary',label)
    return d
  }
  function modal(title,headClose=true,alert=false) {
    const opener=document.activeElement
    document.querySelector('dialog')?.remove()
    const d=add(document.body,'dialog')
    d.setAttribute('role',alert?'alertdialog':'dialog')
    const live=add(d,'div','','dialog-status sr-only')
    live.setAttribute('role','status')
    live.setAttribute('aria-live','polite')
    live.setAttribute('aria-atomic','true')
    const h=add(d,'h2',title)
    h.id='modal-title'
    d.setAttribute('aria-labelledby','modal-title')
    const close=headClose?button(h,t('cancel'),()=>d.close()):null
    d.addEventListener('click',e=>{ if(e.target===d) d.close() })
    d.onkeydown=e=>{
      if(e.key!=='Tab') return
      const items=[...d.querySelectorAll('button:not([disabled]),[href],input:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])')]
      if(!items.length) return
      const first=items[0], last=items[items.length-1]
      if(e.shiftKey && document.activeElement===first) { e.preventDefault(); last.focus() }
      else if(!e.shiftKey && document.activeElement===last) { e.preventDefault(); first.focus() }
    }
    d.onclose=()=>{
      d.remove()
      if(opener && opener!==document.body && opener.isConnected && typeof opener.focus==='function') opener.focus()
      else (document.querySelector('.row.selected') || document.querySelector('#q'))?.focus()
    }
    d.showModal()
    if(close) close.focus()
    announce(title)
    return d
  }
  return {copy,details,modal}
}
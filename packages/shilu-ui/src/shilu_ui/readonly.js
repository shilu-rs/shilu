// Reference assembly for protocol tests only.
import {kernel} from './kernel.js'
export const readonly = (lang,t) => kernel(lang,t,{detailSlot: null, briefSlot: null})

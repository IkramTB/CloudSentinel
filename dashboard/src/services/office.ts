import {z} from 'zod'
import {member,request,ApiError,params} from './api'
import {report} from './cases'
import {obj} from './ops'

export const account=member.extend({
 active:z.union([z.literal(0),z.literal(1),z.boolean()]).transform(Boolean),
 created_at:z.number(),updated_at:z.number(),last_login_at:z.number().nullable()
})
export const audit=z.object({id:z.number(),at:z.number(),actor_id:z.number().nullable(),target_id:z.number().nullable(),event:z.string(),status:z.number()})
export const retention=z.object({dry_run:z.boolean(),limit_per_category:z.number(),counts:z.object({
 audit:z.number(),consumed_payloads:z.number(),expired_sessions:z.number()
})})
export const identity=/^[a-z0-9][a-z0-9_.-]{2,31}$/
export function passwordError(password:string,confirmation:string){
 const n=Array.from(password).length
 return n<12||n>128?'Utilisez entre 12 et 128 caractères.':password!==confirmation?'Les deux mots de passe diffèrent.':''
}
export const moment=(at:number|null)=>at===null?'Non renseigné':new Date(at*1000).toLocaleString('fr-FR')
export const identifier=(id:number|null)=>id===null?'—':'#'+id
export const validCase=/^[0-9a-f]{32}$/
export function csvSafe(text:string){
 if(!text.startsWith('format_version,generated_at')||text.includes('\0'))return false
 // Décoder les cellules citées, y compris les sauts de ligne et guillemets doublés.
 let value='',quoted=false,end=false
 for(let i=0;i<=text.length;i++){
  const c=text[i]
  if(quoted){
   if(c==='"'){
    if(text[i+1]==='"'){value+='"';i++}else{quoted=false;end=true}
   }else value+=c
  }else if(c===undefined||c===','||c==='\n'||c==='\r'){
   if(/^\s*[=+@-]|^[\t\r\n]/.test(value))return false
   value='';end=false
  }else if(end)return false
  else if(c==='"'){if(value)return false;quoted=true}
  else value+=c
 }
 return !quoted
}
const records=z.object({version:z.literal(1),generated_at:z.string(),filters:obj,items:z.array(obj).max(100)})
export async function download(kind:string,format:string,filters:Record<string,string>){
 const incident=kind==='incident',csv=format==='csv'
 if(!['detections','assets','findings','incident'].includes(kind)||!['csv','json'].includes(format)||
  (incident&&(csv||!validCase.test(filters.id))))throw new ApiError(422)
 const route=incident?'incidents/'+filters.id:(kind==='detections'?kind:'cloud/'+kind)+'?'+params({...filters,format})
 const url='/api/reports/'+route
 let data:string
 if(csv){
  data=await request(url,z.string().refine(csvSafe),{},true)
 }else if(incident){
  const result=await request(url,obj.refine(v=>report.safeParse(v).success))
  if(report.parse(result).incident.id!==filters.id)throw new ApiError(-1)
  data=JSON.stringify(result,null,2)
 }else data=JSON.stringify(await request(url,records),null,2)
 const anchor=document.createElement('a')
 anchor.href=URL.createObjectURL(new Blob([data],{type:csv?'text/csv;charset=utf-8':'application/json'}))
 anchor.download='cloudsentinel-'+kind+(incident?'-'+filters.id:'')+'.'+format
 anchor.click()
 setTimeout(()=>URL.revokeObjectURL(anchor.href),15000)
 return anchor.download
}

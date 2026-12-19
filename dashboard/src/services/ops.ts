import {useRef,useState} from 'react'
import {useQuery} from '@tanstack/react-query'
import {z} from 'zod'
import {request,cache,ApiError} from './api'

export const str=z.string(), num=z.number(), opt=str.nullish(), obj=z.record(str,z.unknown())
export const items=<T,>(schema:z.ZodType<T>)=>z.object({items:z.array(schema)})
export const list=<T,>(path:string,schema:z.ZodType<T>,enabled=true)=>useRead(path,items(schema),enabled)
export function useRead<T>(path:string,schema:z.ZodType<T>,enabled=true){
 return useQuery({staleTime:0,queryKey:['ops',path],enabled,queryFn:({signal})=>request('/api/'+path,schema,{signal})})
}
export const message=(e:unknown)=>e instanceof ApiError?({
 409:'Conflit de version, de données ou demande déjà traitée. Vérifiez les données actualisées avant de poursuivre.',
 422:'Données ou preuves incompatibles. Vérifiez les champs et les préconditions.',
 413:'La requête dépasse la limite de 16 384 octets.'
} as Record<number,string>)[e.status]??e.message:'Opération interrompue.'
export function useAction(){
 const lock=useRef(false)
 const [busy,setBusy]=useState(false),[error,fail]=useState(''),[result,done]=useState('')
 async function run<T>(path:string,body:unknown,schema:z.ZodType<T>,onDone:(r:T)=>void,method='POST'){
  if(lock.current)return
  lock.current=true;setBusy(true);fail('');done('')
  try{
   const data=body===undefined?undefined:JSON.stringify(body)
   if(data&&new TextEncoder().encode(data).length>16384)throw new ApiError(413)
   const r=await request('/api/'+path,schema,{method,body:data})
   done('Opération confirmée par le serveur.')
   onDone(r)
   await cache.invalidateQueries()
  }catch(e){
   fail(e instanceof ApiError&&e.status===0&&method!=='GET'?'Réponse interrompue. Vérifiez l’historique avant de soumettre à nouveau.':e instanceof ApiError&&e.status===409&&path.startsWith('users')?'Identifiant déjà utilisé ou compte protégé.':message(e))
   if(e instanceof ApiError&&[409,502,0].includes(e.status))await cache.invalidateQueries()
  }finally{lock.current=false;setBusy(false)}
 }
 return {run,busy,error,result,fail,done}
}
export function clean(data:unknown):string{
 return JSON.stringify(data,(key,value)=>/password|private.?key|credential|access.?key|token|secret|authorization/i.test(key)?'•••':
 typeof value==='string'?value.replace(/Bearer\s+\S+|(?:AKIA|ASIA)[A-Z0-9]{16}|-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*/gi,'•••'):value,2)??'—'
}
export function formData(form:HTMLFormElement){
 return Object.fromEntries(Array.from(new FormData(form),([k,v])=>[k,String(v).trim()]))
}
export const short=(s:string)=>s.length>20?s.slice(0,9)+'…'+s.slice(-6):s
export function tally(values:string[]){
 return Array.from(new Set(values),name=>({name,value:values.filter(v=>v===name).length}))
}
export function usePages<T>(path:string,schema:z.ZodType<T>,enabled=true){
 return useQuery({staleTime:0,queryKey:['ops','pages',path],enabled,queryFn:async({signal})=>{
  const rows:T[]=[]
  for(let offset=0;offset<1000;offset+=100){
   const r=await request('/api/'+path+(path.includes('?')?'&':'?')+'limit=100&offset='+offset,items(schema),{signal})
   rows.push(...r.items)
   if(r.items.length<100)return {rows,capped:false}
  }
  return {rows,capped:true}
 }})
}

import {z} from 'zod'
import {str,num,opt,obj,clean} from './ops'
const identity={source:str,scope:str,account_id:str,region:str,service:str,resource_id:str}
export const asset=z.object({...identity,id:str,kind:str,status:str,name:opt,discovered_at:str,observed_at:str,payload:obj})
export const details=z.object({asset,history:z.array(z.object({run_id:num,observed_at:str,payload:obj}))})
export const finding=z.object({...identity,id:str,run_id:num,control:str,status:str,severity:str,observed_at:str,payload:obj})
const counts={asset_changes:num,findings_added:num,events_added:num,errors:z.array(z.unknown())}
const run={id:num,source:str,scope:str,status:str}
export const runs=z.object({runs:z.array(z.object({...run,observed_at:str,counts:z.object(counts)}))})
export const receipt=z.object({runs:z.array(z.object({...run,...counts}))})
export const event=z.object({id:str,scope:str,event_at:str,principal_id:opt,event_type:str,service:str,outcome:str})
export const baseline=z.object({id:num,scope:str,principal:str,reference_end:str,window_count:num,created_at:str})
export const assessment=z.object({event_id:str,baseline_id:num.nullish(),risk_score:num.nullish(),detected:z.union([num,z.boolean()]),evaluated_at:str,payload:obj})
export const catalog=z.object({signatures:z.array(z.object({id:str,name:str,action:str,service:str})),correlation:str,formula_version:str})
export function rate(pass:number,fail:number){return pass+fail?pass*100/(pass+fail):null}
export function delta(now:Record<string,unknown>,then:Record<string,unknown>){
 return Array.from(new Set([...Object.keys(now),...Object.keys(then)])).flatMap(key=>{
  const before=clean({[key]:then[key]}),after=clean({[key]:now[key]})
  return before===after?[]:[{key,before,after}]
 })
}
export function related(a:z.infer<typeof asset>,f:z.infer<typeof finding>){
 return (['scope','account_id','region','service','resource_id'] as const).every(k=>a[k]===f[k])
}
export const services=['iam','s3','ec2']
export function isWindowSet(values:string[]){
 return values.length>=8&&values.length<=60&&new Set(values.map(Date.parse)).size===values.length&&values.every(v=>Date.parse(v)%300000===0&&Date.parse(v)+300000<=Date.now())
}
/** Ne jamais déduire un état courant d’un historique tronqué. */
export function completeRows<T>(data?:{rows:T[],capped:boolean}){
 return data&&!data.capped?data.rows:null
}

import {z} from 'zod'
const str=z.string(), n=z.number(), count=n.int().nonnegative(), opt=str.nullish()
export const health=z.object({status:z.enum(['ready','healthy'])})
export const overview=z.object({total:count,recent_24h:count,severity:z.array(z.object({severity:str,total:count})),
 rules:z.array(z.object({rule_id:str,total:count})),cloud:z.object({inventoried_assets:count,recorded_findings:count,detections:count}).nullable()})
export const timeline=z.object({source:z.enum(['wazuh','cloud']),buckets:z.array(z.object({start:str,end:str,count}))})
export const risk=z.object({versions:z.record(str,z.object({count,minimum:n.nullable(),maximum:n.nullable(),mean:n.nullable(),low:count,medium:count,high:count,critical:count}))})
export const mitre=z.object({source:z.literal('wazuh'),items:z.array(z.object({technique:str,rule_id:str,total:count}))})
const mitreCoverageSource=z.object({source:z.enum(['wazuh','aws','kubernetes']),total_rules:count,mapped_rules:count,techniques:z.array(str),rules:z.array(z.object({rule_id:str,technique:str.nullable()}))})
export const mitreCoverage=z.object({kind:z.literal('configured_detection_rules'),mapping_version:str,total_rules:count,mapped_rules:count,unmapped_rules:count,techniques:z.array(str),coverage_rate:n.min(0).max(1).nullable(),sources:z.array(mitreCoverageSource)})
export const techniques=z.object({source:z.literal('wazuh'),techniques:z.array(str),buckets:z.array(z.object({start:str,end:str,counts:z.record(str,count)}))})
export const posture=z.object({counts:z.record(str,count),evaluated:count,compliance_rate:n.min(0).max(1).nullable()})
export const sources=z.object({sources:z.array(z.object({id:str,kind:str})),runs:z.array(z.object({source:str,status:str,scope:str})),wazuh_readiness:z.boolean()})
export const incidents=z.object({status:z.array(z.object({status:str,count}))})
export const metrics=z.object({buckets:z.array(z.object({start:str,counts:z.object({created_at:count,resolved_at:count})})),durations:z.object({mtta_seconds:n.nullable(),mttr_seconds:n.nullable(),mtta_eligible:count,mttr_eligible:count})})
const row=z.object({id:count,rule_id:str,rule_name:opt,severity:str,category:opt,risk_score:n.nullish(),agent_id:opt,first_seen:opt,last_seen:opt,status:opt,occurrence_count:count.optional()})
export const detections=z.object({items:z.array(row),total:count.optional()})
export const detail=row.extend({username:opt,source:str,score_version:opt,mitre_json:opt,factors:z.unknown(),description:opt,
 reconstructed_risk:z.object({formula_version:str,risk_score:n,factors:z.object({
  rule_score:n,severity_score:n,occurrence_bonus:n,anomaly_bonus:n,asset_criticality_bonus:n
 })}).nullish(),
 evidence:z.array(z.object({source_event_id:str,event_timestamp:opt})),evidence_truncated:z.boolean()})
export function techniqueIds(raw?:string|null):string[]{
 try{const item=JSON.parse(raw??'null');return (Array.isArray(item)?item:[item?.technique_id]).filter(v=>typeof v==='string'&&/^T\d{4}(\.\d{3})?$/.test(v))}catch{return []}
}
export const date=(s?:string|null)=>s&&!isNaN(Date.parse(s))?new Date(s).toLocaleString('fr-FR'):'Indéterminé'
export const duration=(s:number|null)=>s===null?'Indéterminé':s<60?s+' s':s<3600?(s/60).toFixed(1)+' min':(s/3600).toFixed(1)+' h'

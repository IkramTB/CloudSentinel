import {z} from 'zod'
import {num,str,opt,obj} from './ops'
export const transitions:Record<string,string[]>={
 OPEN:['TRIAGED','FALSE_POSITIVE'],TRIAGED:['IN_PROGRESS','FALSE_POSITIVE'],IN_PROGRESS:['CONTAINED','RESOLVED','FALSE_POSITIVE'],
 CONTAINED:['IN_PROGRESS','RESOLVED'],RESOLVED:['CLOSED','IN_PROGRESS'],CLOSED:['OPEN'],FALSE_POSITIVE:['OPEN']
}
export const terminal=(s:string)=>s==='CLOSED'||s==='FALSE_POSITIVE'
export const next=(s:string,admin:boolean)=>(transitions[s]??[]).filter(t=>admin||(!terminal(s)&&!terminal(t)))
const id=str.regex(/^[a-f0-9]{32}$/)
export const incident=z.object({id,title:str,severity:str,status:str,created_by:num,assigned_to:num.nullable(),updated_at:str,version:num})
export const detail=incident.extend({cspm:z.object({book:str}).nullish(),triage:z.object({books:z.array(str)}).nullish(),category:str,description:str,created_at:str,resolved_at:opt,closed_at:opt,conclusion:opt,
 evidence:z.object({wazuh:z.array(z.object({id:num,rule_id:str,severity:str,risk_score:num.nullish()})),source_events:z.array(z.object({detection_id:num,source_event_id:str,event_timestamp:opt})),cloud:z.array(z.object({event_id:str,assessment:obj,risk_score:num.nullish()})),truncated:z.boolean()})})
export type Case=z.infer<typeof detail>
export const creation=z.object({id,replayed:z.boolean()}),revision=z.object({id,version:num})
export const note=z.object({id:num,actor_id:num,at:str,kind:str,content:str})
export const trace=note.omit({content:true}).extend({payload:str})
export const indicators=z.object({status:z.array(z.object({status:str,count:num})),severity:z.array(z.object({severity:str,count:num})),approvals:z.array(z.object({status:str,count:num}))})
export const book=z.object({id:str,name:str,source:str,version:num,selectors:z.array(str),steps:z.array(str),risk:str,evidence:str,expected:str,limit:str,approval_required:z.literal(true)})
export type Book=z.infer<typeof book>
const scope=z.object({incident_id:id,proofs:z.array(z.union([num,str])),evidence_digest:str})
const json=<T,>(schema:z.ZodType<T>)=>str.transform((v,ctx)=>{try{return JSON.parse(v)}catch{ctx.addIssue({code:'custom',message:'JSON invalide'});return z.NEVER}}).pipe(schema)
export const approval=z.object({id,incident_id:id,playbook:str,playbook_version:num,requested_by:num,requested_at:str,expires_at:str,incident_version:num,decided_by:num.nullish(),decision_at:opt,decision_reason:opt,status:str,proposal:json(z.object({scope,reason:str,playbook:book}))})
export type Approval=z.infer<typeof approval>
const simulation=z.object({external_actions:z.literal(0),recommendations:z.array(str),scope})
export const run=z.object({id,approval_id:id,actor_id:num,at:str,result:json(simulation)})
export const decision=z.object({id,status:str,simulation:simulation.optional()})
export const report=z.object({version:z.literal(1),generated_at:str,limit_per_collection:num,incident:detail.extend({notes:z.array(note),timeline:z.array(trace),approvals:z.array(approval),runs:z.array(run)})})
export function eligibility(a:Approval,c:Case,user:{id:number,role:string},now:number){
 const valid=a.incident_id===c.id&&a.incident_version===c.version&&Date.parse(a.expires_at)>now&&a.proposal.scope.incident_id===c.id&&a.proposal.scope.proofs.length>0&&a.playbook===a.proposal.playbook.id&&a.playbook_version===a.proposal.playbook.version
 return {valid,decide:valid&&a.status==='PENDING'&&user.role==='admin'&&user.id!==a.requested_by,simulate:valid&&a.status==='APPROVED'&&a.decided_by!=null&&a.decided_by!==a.requested_by&&['admin','analyst'].includes(user.role)}
}
export const canPropose=(c:Case)=>['TRIAGED','IN_PROGRESS','CONTAINED'].includes(c.status)
export function compatible(c:Case,b:Book){
 if(b.evidence==='posture'&&c.cspm?.book===b.id)return true
 if(b.evidence==='context')return c.triage?.books.includes(b.id)??false
 if(b.source==='wazuh')return c.evidence.wazuh.some(x=>b.selectors.includes(x.rule_id))
 return c.evidence.cloud.some(({assessment:a})=>{
 if(b.evidence==='rule')return Array.isArray(a.signature)&&b.selectors.includes(a.signature[0])
 const findings=(a.context as {posture_findings?:unknown})?.posture_findings
 return Array.isArray(findings)&&findings.some(x=>x&&(!x.control||b.selectors.includes(x.control)))
 })
}

import {z} from 'zod'
const id=z.string().min(1).max(512).regex(/^[^\x00-\x1f\x7f]+$/)
const account=z.string().regex(/^\d{12}$/)
const region=z.string().max(32).regex(/^(global|[a-z]{2}(-[a-z0-9]+)+-[0-9]+)$/)
const time=z.iso.datetime({offset:true})
const provenance=z.enum(['synthetic','authorized_export'])
const trail=z.object({eventID:id,eventTime:time,eventSource:id,eventName:id,recipientAccountId:account,awsRegion:region,
 userIdentity:z.object({arn:id.nullish(),principalId:id.nullish()}),errorCode:id.nullish(),resources:z.array(z.object({ARN:id.nullish()})).max(25).optional()})
const asff=z.object({Id:id,GeneratorId:id,ProductArn:id.regex(/^arn:aws:securityhub:[^:]*:[^:]*:product\/prowler\/prowler$/i),AwsAccountId:account,Region:region.nullish(),UpdatedAt:time,
 Compliance:z.object({Status:z.enum(['PASSED','FAILED','WARNING','NOT_AVAILABLE']),RelatedRequirements:z.array(id).max(16).optional()}),
 Severity:z.object({Label:z.enum(['INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL'])}),
 Resources:z.array(z.object({Id:id,Type:id,Region:region.nullish()})).min(1).max(10),
 Title:z.string().max(256),Description:z.string().max(1024).optional(),RecordState:z.enum(['ACTIVE','ARCHIVED']).optional(),
 Remediation:z.object({Recommendation:z.object({Text:z.string().max(1024).optional()}).nullish()}).nullish()
}).refine(x=>x.Resources.every(r=>r.Region||x.Region))
export function validateImport(raw:string,kind:string){
 if(new TextEncoder().encode(raw).length>16384)return {error:'Taille maximale de 16 384 octets dépassée.'} as const
 try{
  const schema=kind==='cloudtrail'?z.strictObject({provenance,records:z.array(trail).min(1).max(25)}):z.strictObject({provenance,findings:z.array(asff).min(1).max(25)})
  const r=schema.safeParse(JSON.parse(raw))
  if(!r.success)return {error:'Format invalide · '+(r.error.issues[0].path.join('.')||'enveloppe ou provenance')} as const
  const d=r.data
  return {body:d,count:'records' in d?d.records.length:d.findings.length} as const
 }catch{return {error:'Document JSON illisible.'} as const}
}

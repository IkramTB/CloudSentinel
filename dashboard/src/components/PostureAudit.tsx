import {useState} from 'react'
import {Link} from 'react-router'
import {useQuery} from '@tanstack/react-query'
import {z} from 'zod'
import {Badge,Panel,Result,demo} from './ui'
import {Feedback} from './Operations'
import {num,str,useAction} from '../services/ops'
import {request} from '../services/api'
import './posture.css'

const issue=z.object({resource:str,control:str,remedy:str,incident:str.nullable()})
const audit=z.object({at:num,mode:str,status:str,errors:z.record(str,z.array(str)),passed:num,failed:num,
 unknown:num,score:num.nullable(),critical:z.array(issue),new:num,changes:num,assets:num,request:str})
const plan=z.object({minutes:num,due:num.nullable()})
const schema=plan.extend({failure:str.nullable(),history:z.array(audit)})
const stamp=(n:number)=>new Date(n*1000).toLocaleString('fr-FR')
const pct=(n:number|null)=>n===null?'Indéterminé':n.toLocaleString('fr-FR')+' %'

export function PostureAudit({admin}:{admin:boolean}){
 const q=useQuery({queryKey:['cspm-audits'],refetchInterval:30000,queryFn:({signal})=>request('/api/cloud/audits',schema,{signal})})
 return <Result q={q}>{d=><AuditView data={d} admin={admin&&!demo}/>}</Result>
}

export function AuditView({data:d,admin}:{data:z.infer<typeof schema>,admin:boolean}){
 const a=useAction(),last=d.history[0]
 const [pick,set]=useState(''),r=d.history.find(x=>x.request===pick)??last
 return <section className="auditMoto">
 <Panel title="Surveillance CSPM · Moto" aside={<small>AWS simulé · us-east-1 · lecture seule</small>}>
 <div className="auditActions">
 <span>Dernier audit <b>{last?stamp(last.at):'—'}</b></span>
 <span>Prochain audit <b>{d.due?stamp(d.due):'Désactivé'}</b></span>
 {admin&&<><form key={d.minutes} onSubmit={e=>{
 e.preventDefault()
 const minutes=Number(new FormData(e.currentTarget).get('minutes'))
 if(window.confirm('Enregistrer la fréquence des audits Moto ?'))void a.run('cloud/audits/schedule',{minutes},plan,()=>{})
 }}>
 <input type="number" aria-label="Intervalle en minutes" name="minutes" defaultValue={d.minutes} min={0} max={1440} required/>
 <button className="outline" disabled={a.busy}>Planifier</button>
 </form>
 <button className="primary" disabled={a.busy} onClick={()=>{
 if(window.confirm('Auditer Moto et ouvrir les incidents critiques éventuels ?'))void a.run('cloud/audits/run',undefined,audit,()=>set(''))
 }}>Auditer Moto</button></>}
 </div>
 {admin&&<small>5 à 1 440 minutes · 0 pour désactiver · les nouveaux échecs critiques ouvrent un incident.</small>}
 {d.failure&&<p role="alert" className="yellow">Dernière erreur de planification · {d.failure}</p>}
 <Feedback action={a}/>
 {r&&<div className="auditBody">
 <div><h3>Conformité par audit · {pct(r.score)}</h3>
 <div className="auditBars">{d.history.slice().reverse().map((h,i)=><button key={h.request} title={stamp(h.at)+' · '+pct(h.score)}
 aria-label={'Audit '+(i+1)+' · '+pct(h.score)} aria-pressed={r===h} onClick={()=>set(h.request)}>
 <i style={{height:(h.score??0)+'%'}}/></button>)}</div>
 <select aria-label="Historique des audits" value={r.request} onChange={e=>set(e.target.value)}>
 {d.history.map((h,i)=><option key={h.request} value={h.request}>#{d.history.length-i} · {stamp(h.at)} · {h.mode==='manual'?'Manuel':'Périodique'} · {pct(h.score)}</option>)}</select>
 <p>{r.passed} PASS · {r.failed} FAIL · {r.unknown} UNKNOWN</p>
 <small>{r.new} nouveaux échecs · {r.changes} transitions · {r.assets} actifs nouveaux ou modifiés</small></div>
 <div><h3>Échecs critiques · {r.critical.length}</h3>
 <div className="auditServices"><Badge text={r.status}/>{['iam','s3','ec2'].map(s=><span key={s} className={r.errors[s]?'yellow':'cyan'}>{s.toUpperCase()} · {r.errors[s]?'À vérifier':'OK'}</span>)}</div>
 {Object.entries(r.errors).map(([s,errors])=><small key={s}>{s} · {errors.join(', ')} </small>)}
 {r.status!=='ok'&&<p className="yellow">Périmètre incomplet. Le score ne couvre que les contrôles évalués.</p>}
 {r.critical.map(x=><article key={x.resource+x.control}><b>{x.control}</b> · {x.resource}<p>{x.remedy}</p>
 {x.incident&&<Link to={'/incidents/'+x.incident}>Incident créé →</Link>}</article>)}
 </div></div>}
 </Panel></section>
}

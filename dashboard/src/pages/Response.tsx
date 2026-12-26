import {useState} from 'react'
import {Link,useSearchParams} from 'react-router'
import {Badge,Panel,Result,Empty} from '../components/ui'
import {Page,Grid,Facts,Confirm,Feedback,Evidence,useClock,Pager} from '../components/Operations'
import {useRead,list,useAction,short,formData,usePages} from '../services/ops'
import {type User} from '../services/api'
import {date} from '../services/contracts'
import {approval,book,canPropose,compatible,creation,decision,detail,eligibility,incident,run,execution,type Approval,type Case} from '../services/cases'

const scopeWarning='Simulations et remédiation approuvée sur Moto local uniquement.'
const warning='Simulation uniquement — aucune action externe exécutée.'
export function Playbooks(){
 const q=list('playbooks',book)
 return <Page title="Playbooks" subtitle="Catalogue défensif · recommandations locales">
 <p className="notice">{scopeWarning}</p>
 <Result q={q}>{r=><div className="tiles">{r.items.map(x=><Panel key={x.id} title={x.name} aside={<Badge text={x.risk}/>}>
 <small>{x.id} · v{x.version}</small><p>{x.expected}</p>
 <Facts data={{Source:x.source,Condition:x.evidence,Sélecteurs:x.selectors.join(' · '),Approbation:'Obligatoire'}}/>
 {x.steps.map((s,i)=><p key={i}>{i+1}. {s}</p>)}
 <small>{x.limit} · paramètres limités au dossier, à sa version, au playbook et au motif.</small>
 </Panel>)}</div>}</Result></Page>
}
export function Proposal({c}:{c:Case}){
 const q=list('playbooks',book),a=useAction()
 return <Panel title="Demande d’approbation" aside={<Link to={'/approvals?incident='+c.id}>Décisions →</Link>}>
 <small>{scopeWarning}</small>
 {!canPropose(c)?<p>État requis · TRIAGED, IN_PROGRESS ou CONTAINED.</p>:<Result q={q}>{d=>{
 const options=d.items.filter(b=>compatible(c,b))
 return options.length?<form onSubmit={ev=>{ev.preventDefault();const f=formData(ev.currentTarget)
 if(window.confirm('Soumettre cette demande sur les preuves de la version '+c.version+' ?'))void a.run('incidents/'+c.id+'/playbooks',{...f,version:c.version},creation,r=>a.done((r.replayed?'Demande existante':'Demande enregistrée')+' · '+short(r.id)))
 }}>
 <label>Playbook<select name="playbook">{options.map(x=><option key={x.id} value={x.id}>{x.name}</option>)}</select></label>
 <label>Justification<input name="reason" required maxLength={2000}/></label>
 <Confirm label="Demander l’approbation" busy={a.busy}/></form>:<p>Aucune preuve compatible dans les données visibles.</p>}}</Result>}
 <Feedback action={a}/></Panel>
}
function Review({x,c,user,simulate}:{x:Approval,c:Case,user:User,simulate:boolean}){
 const a=useAction(),now=useClock(),[result,set]=useState<string[]>([])
 const [choice,choose]=useState('approve')
 const [attempted,markAttempt]=useState(false)
 const [executed,setExecution]=useState<unknown>(null)
 const allowed=eligibility(x,c,user,now)
 const expired=Date.parse(x.expires_at)<=now
 return <Panel title={x.proposal.playbook.name} aside={<Badge text={expired&&!x.has_run&&['APPROVED','PENDING'].includes(x.status)?'EXPIRED':x.status}/>}>
 <p>{x.proposal.reason}</p>
 <Facts data={{Demande:short(x.id),Demandeur:'#'+x.requested_by,Date:date(x.requested_at),Échéance:date(x.expires_at),Version:x.incident_version+' / '+c.version,Preuves:x.proposal.scope.proofs.map(String).join(', '),Décision:x.decided_by?'#'+x.decided_by+' · '+date(x.decision_at):'—',Motif:x.decision_reason??'—'}}/>
 <Evidence title="Périmètre et empreinte des preuves" value={x.proposal.scope}/>
 {!allowed.valid&&<p>Version, validité ou périmètre incompatible.</p>}
 {!simulate&&x.status==='PENDING'&&<>{x.requested_by===user.id&&<p className="yellow">Décision réservée à un administrateur distinct.</p>}
 {allowed.decide&&<form onSubmit={ev=>{ev.preventDefault()
 if(!eligibility(x,c,user,Date.now()).decide)return
 if(window.confirm(choice==='approve'?'Approuver cette demande ?':'Refuser cette demande ?'))void a.run('response/approvals/'+x.id+'/'+choice,formData(ev.currentTarget),decision,()=>{})
 }}><select aria-label="Décision" value={choice} onChange={e=>choose(e.target.value)}><option value="approve">Approuver</option><option value="reject">Refuser</option></select>
 <label>Motif de décision<input name="reason" required maxLength={2000}/></label><Confirm label="Enregistrer la décision" busy={a.busy}/></form>}</>}
 {x.proposal.remediation&&<Evidence
 title="Configuration approuvée"
 value={x.proposal.remediation}/>}
 {simulate&&allowed.execute&&!attempted&&<button
 className="primary" disabled={a.busy} onClick={()=>{
 if(!eligibility(x,c,user,Date.now()).execute)return
 if(window.confirm('Confirmer la correction du bucket dédié sur Moto ?')){
 markAttempt(true)
 void a.run('response/approvals/'+x.id+'/execute',
 undefined,execution,r=>setExecution(r))
 }
 }}>Exécuter la remédiation Moto</button>}
 {x.playbook==='s3-lab-remediation'&&(x.has_run||attempted)?
 <p>Une tentative est enregistrée ou a été demandée.
 Consulter le journal avant toute autre action.</p>:null}
 {executed!==null&&<Evidence title="Résultat de la remédiation" value={executed}/>}
 {simulate&&allowed.simulate&&<button className="primary" disabled={a.busy} onClick={()=>{
 if(eligibility(x,c,user,Date.now()).simulate&&window.confirm(warning+' Confirmer la simulation ?'))void a.run('response/approvals/'+x.id+'/simulate',undefined,decision,r=>set(r.simulation?.recommendations??[]))
 }}>Simuler la réponse</button>}
 {simulate&&x.status==='SIMULATED'&&<p className="green">Simulation consignée · rejeu interdit</p>}
 {result.map(s=><p key={s}>{s}</p>)}<Feedback action={a}/></Panel>
}
export function History({c,user,mode}:{c:Case,user:User,mode:'summary'|'simulate'|'decide'}){
 const [offset,page]=useState(0),[filter,set]=useState(''),[runOffset,move]=useState(0)
 const q=list('response/approvals?incident_id='+c.id+'&limit=11&offset='+offset,approval)
 const log=list('response/runs?incident_id='+c.id+'&limit=11&offset='+runOffset,run)
 return <><Result q={q}>{d=>{
 const rows=d.items.slice(0,10).filter(x=>!filter||x.status===filter)
 return <>{mode==='summary'?<Panel title="Demandes de réponse" aside={<Link to={'/approvals?incident='+c.id}>Consulter →</Link>}>
 <Grid rows={rows} headers={['Playbook','Demandeur','État','Expiration']} render={x=>[x.playbook,'#'+x.requested_by,x.status,date(x.expires_at)]}/></Panel>:<>
 <div className="actions"><select aria-label="État sur la page" value={filter} onChange={e=>set(e.target.value)}><option value="">Tous les états sur cette page</option>{['PENDING','APPROVED','REJECTED','EXPIRED','SIMULATED','CANCELLED'].map(s=><option key={s}>{s}</option>)}</select>
 <Link to={'/incidents/'+c.id}>Consulter les preuves · {c.title}</Link>
 <Link to={(mode==='decide'?'/simulations':'/approvals')+'?incident='+c.id}>{mode==='decide'?'Simulations →':'Approbations →'}</Link></div>
 {rows.length?<div className="tiles">{rows.map(x=><Review key={x.id} x={x} c={c} user={user} simulate={mode==='simulate'}/>)}</div>:<Empty/>}</>}
 {(offset>0||d.items.length>10)&&<Pager offset={offset} set={page} more={d.items.length>10&&offset<10000}/>}</>}}</Result>
 {mode!=='decide'&&<Panel title="Journal des exécutions SOAR" aside={<Link to={'/simulations?incident='+c.id}>Simulations →</Link>}>
 <Result q={log}>{r=><><Grid rows={r.items.slice(0,10)} headers={['Date','Approbation','Acteur','Résultat']} render={x=>[date(x.at),short(x.approval_id),'#'+x.actor_id,'recommendations' in x.result?
 <><b>0 action externe</b>{x.result.recommendations.map(s=><small key={s}>{s}</small>)}</>:
 <><Badge text={x.result.status}/>
 <p>{x.result.external_actions??'Nombre non confirmé'} actions · Moto</p>
 <Evidence title="Preuves avant et après" value={x.result}/></>]}/>
 {(runOffset>0||r.items.length>10)&&<Pager offset={runOffset} set={move} more={r.items.length>10&&runOffset<10000}/>}</>}</Result></Panel>}</>
}
export function Responses({user,simulate=false}:{user:User,simulate?:boolean}){
 const [search,set]=useSearchParams()
 const q=usePages('incidents',incident)
 const id=search.get('incident')??q.data?.rows[0]?.id
 const c=useRead('incidents/'+id,detail,!!id&&/^[a-f0-9]{32}$/.test(id))
 return <Page title={simulate?'Exécutions SOAR':'Approbations'} subtitle="Réponse aux incidents · contrôle par dossier">
 <p className="notice">{scopeWarning}</p>
 <Result q={q}>{d=>d.rows.length?<div className="actions"><select aria-label="Dossier" value={id} onChange={e=>set({incident:e.target.value})}>
 {d.rows.map(x=><option value={x.id} key={x.id}>{x.title} · {short(x.id)}</option>)}</select>{d.capped&&<small>1 000 premiers dossiers · accès direct depuis le dossier</small>}</div>:<Empty>Aucun dossier visible</Empty>}</Result>
 {id&&(/^[a-f0-9]{32}$/.test(id)?<Result q={c}>{r=><History key={r.id} c={r} user={user} mode={simulate?'simulate':'decide'}/>}</Result>:<Empty>Identifiant invalide</Empty>)}
 </Page>
}

import {useState} from 'react'
import {Link,useParams} from 'react-router'
import {z} from 'zod'
import {Badge,Empty,Panel,Result} from '../components/ui'
import {Page,Grid,Feedback,Confirm,Facts,Pager,Evidence} from '../components/Operations'
import {useAction,useRead,list,formData,num,str,clean,short} from '../services/ops'
import {type Case,detail,next,terminal,revision,note,trace,report} from '../services/cases'
import {date} from '../services/contracts'
import {type User} from '../services/api'
import {CaseFields,Links,links} from './Incidents'
import {Proposal,History} from './Response'

function Trail({id,notes=false}:{id:string,notes?:boolean}){
 const [offset,page]=useState(0)
 const path='incidents/'+id+'/'+(notes?'notes':'timeline')+'?limit=11&offset='+offset
 const q=list(path,z.union([note,trace]))
 return <Panel title={notes?'Notes d’investigation':'Chronologie'}><Result q={q}>{d=><>
 {d.items.length?d.items.slice(0,10).map(x=><article className="timeline" key={x.id}><b>{x.kind}</b><small>{date(x.at)} · compte #{x.actor_id}</small>
 {'content' in x?<p>{x.content}</p>:<pre>{cleanPayload(x.payload)}</pre>}</article>):<Empty/>}
 {(offset>0||d.items.length>10)&&<Pager offset={offset} set={page} more={d.items.length>10&&offset<10000}/>}</>}</Result></Panel>
}
function cleanPayload(s:string){try{return clean(JSON.parse(s))}catch{return 'Contenu non structuré'}}
const person=z.object({id:num,username:str,role:str,active:z.union([num,z.boolean()])})
function Assignee(){
 const [after,set]=useState(0)
 const q=list('users?limit=100&after='+after,person)
 return <Result q={q}>{r=><><label>Analyste actif<select name="assignee" required defaultValue=""><option value="">Sélectionner</option>{r.items.filter(x=>x.active&&x.role==='analyst').map(x=><option value={x.id} key={x.id}>{x.username} · #{x.id}</option>)}</select></label>
 {after>0&&<button type="button" onClick={()=>set(0)}>Début</button>}{r.items.length===100&&<button type="button" onClick={()=>set(r.items[99].id)}>Autres comptes</button>}</>}</Result>
}
function Investigation({c,admin}:{c:Case,admin:boolean}){
 const [op,choose]=useState(terminal(c.status)?'transition':'notes')
 const [version,set]=useState(c.version)
 const a=useAction(),stale=version!==c.version
 const choices=next(c.status,admin)
 if(!choices.length&&terminal(c.status))return <Panel title="Dossier clos"><p>Réouverture réservée à l’administration.</p></Panel>
 return <Panel title="Investigation" aside={<small>Version {c.version}</small>}>
 {stale&&<p className="notice">La version a changé. Modifications suspendues. <button onClick={()=>{set(c.version);choose(terminal(c.status)?'transition':'notes');a.fail('')}}>Reprendre la version actuelle</button></p>}
 <div className="actions"><select aria-label="Action d’investigation" value={op} disabled={a.busy||stale} onChange={e=>{choose(e.target.value);a.done('');a.fail('')}}>
 {!terminal(c.status)&&<><option value="notes">Ajouter une note</option><option value="edit">Modifier le dossier</option><option value="detections">Associer des preuves</option>{admin&&<option value="assign">Attribuer</option>}</>}
 {choices.length>0&&<option value="transition">Changer d’état</option>}</select></div>
 <form key={op+version} onSubmit={e=>{
 e.preventDefault();if(stale)return
 const f=formData(e.currentTarget)
 let body:Record<string,unknown>={...f,version}
 if(op==='assign'){if(!f.assignee){a.fail('Sélectionnez un analyste actif.');return}body.assignee=Number(f.assignee)}
 if(op==='detections'){const ids=links(f);if(!ids||!ids.detection_ids.length&&!ids.cloud_ids.length){a.fail('Vérifiez les identifiants des preuves.');return}body={...ids,version,reason:f.reason}}
 if(!window.confirm('Confirmer la modification du dossier v'+version+' ? Les demandes liées à cette version peuvent devenir invalides.'))return
 void a.run('incidents/'+c.id+(op==='edit'?'':'/'+op),body,revision,r=>{set(r.version);choose(op==='transition'&&terminal(f.status)?'transition':'notes')},op==='edit'?'PATCH':'POST')
 }}>
 {op==='notes'&&<><label>Nature<select name="kind">{['observation','hypothesis','conclusion','recommendation','correction'].map(k=><option key={k}>{k}</option>)}</select></label><textarea aria-label="Note" name="content" maxLength={2000} required placeholder="Observation et éléments vérifiés"/></>}
 {op==='transition'&&<label>Nouvel état<select name="status" required>{choices.map(k=><option key={k}>{k}</option>)}</select></label>}
 {op==='edit'&&<CaseFields initial={c}/>}
 {op==='assign'&&admin&&<Assignee/>}
 {op==='detections'&&<Links/>}
 {!['edit','notes'].includes(op)&&<label>Motif<input required name="reason" maxLength={2000}/></label>}
 <Confirm label="Enregistrer" busy={a.busy} disabled={stale}/></form><Feedback action={a}/></Panel>
}
function Export({id}:{id:string}){
 const a=useAction()
 return <><button className="outline" disabled={a.busy} onClick={()=>{if(window.confirm('Exporter le dossier confidentiel au format JSON, limité à 100 entrées par collection ?'))
 void a.run('reports/incidents/'+id,undefined,z.unknown().refine(v=>report.safeParse(v).success),r=>{
 const url=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:'application/json'}))
 const el=document.createElement('a');el.href=url;el.download='incident-'+id+'.json';el.click();setTimeout(()=>URL.revokeObjectURL(url),2000)
 a.done('Export JSON préparé · 100 entrées maximum par collection.')
 },'GET')}}>Exporter JSON</button><Feedback action={a}/></>
}
export function IncidentDetail({user}:{user:User}){
 const {id=''}=useParams(),valid=/^[0-9a-f]{32}$/.test(id)
 const q=useRead('incidents/'+id,detail,valid)
 return <Page title={q.data?.title??'Incident Details'} subtitle={'Dossier · '+short(id)}>
 <Link to="/incidents">← Incidents</Link>
 {valid?<Result q={q}>{c=><div key={c.id} className="stack"><div className="board"><div className="stack">
 <Panel title="Dossier d’incident" variant="chartCard" aside={<Export id={id}/>}>
 <p>{c.description}</p><Facts data={{Identifiant:c.id,Catégorie:c.category,Priorité:<Badge text={c.severity}/>,État:<Badge text={c.status}/>,'Créé par':'#'+c.created_by,Responsable:c.assigned_to?'#'+c.assigned_to:'Non attribué',Création:date(c.created_at),Modification:date(c.updated_at),Version:c.version,Conclusion:c.conclusion??'—'}}/></Panel>
 <Panel title="Détections et preuves" aside={<small>{c.evidence.truncated?'Preuves tronquées':'Jusqu’à 100 par source'}</small>}>
 <Grid rows={c.evidence.wazuh} headers={['Détection','Règle','Sévérité','Score']} render={x=>[<Link to={'/detections/'+x.id}>#{x.id} →</Link>,x.rule_id,<Badge text={x.severity}/>,x.risk_score]}/>
 {c.evidence.source_events.map((x,i)=><div key={i} className="line">#{x.detection_id} · {x.source_event_id}<b>{date(x.event_timestamp)}</b></div>)}
 {c.evidence.cloud.map(x=><Evidence key={x.event_id} title={'Cloud · '+short(x.event_id)} value={x}/>)}</Panel>
 <Investigation c={c} admin={user.role==='admin'}/>
 <Proposal c={c}/></div><div className="stack"><Trail id={id}/><Trail id={id} notes/></div></div>
 <History c={c} user={user} mode="summary"/></div>}</Result>:<Empty>Identifiant invalide</Empty>}</Page>
}

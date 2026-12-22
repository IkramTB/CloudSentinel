import {useRef,useState} from 'react'
import {Link,useNavigate,useSearchParams} from 'react-router'
import {Badge,Panel,Result} from '../components/ui'
import {Page,Grid,Stats,Confirm,Feedback,Facts,Pager} from '../components/Operations'
import {list,useAction,useRead,formData,short} from '../services/ops'
import {date,duration,metrics} from '../services/contracts'
import {params} from '../services/api'
import {incident,detail,creation,indicators,transitions,type Case} from '../services/cases'
import {Chart,tick,useWindow,Toolbar} from './Dashboard'

import {SoarInbox} from '../components/SoarInbox'
export function IncidentOverview({admin=false}:{admin?:boolean}){
 const {controls,range}=useWindow(30)
 const q=useRead('dashboard/incidents',indicators)
 const m=useRead('dashboard/incidents/metrics?'+params(range()),metrics)
 return <Page title="Incidents Overview" subtitle="Dossiers visibles · indicateurs de réponse">
 {admin&&<SoarInbox/>}
 <Toolbar>{controls}</Toolbar>
 <Result q={q}>{d=>{
 const count=(status:string)=>d.status.find(x=>x.status===status)?.count??0
 return <><Stats rows={[[ 'Ouverts',count('OPEN'),'OPEN'],['En cours',count('IN_PROGRESS'),'IN_PROGRESS'],['Résolus',count('RESOLVED'),'RESOLVED'],['Critiques',d.severity.find(x=>x.severity==='critical')?.count??0,'Toutes phases']]}/>
 <div className="board"><Panel title="Créations et résolutions" variant="chartCard" aside={<Link to="/incidents/new">+ Créer un incident</Link>}>
 <small>UTC · <b className="cyan">Créations</b> · <b className="yellow">Résolutions</b></small>
 <Result q={m}>{r=><Chart compare unit="Créations" previousLabel="Résolutions" data={r.buckets.map(x=>({name:tick(x.start,range().bucket==='hour'),value:x.counts.created_at,previous:x.counts.resolved_at}))}/>}</Result></Panel>
 <Panel title="Délais de traitement"><Result q={m}>{({durations:v})=><Facts data={{MTTA:duration(v.mtta_seconds),'Éligibles MTTA':v.mtta_eligible,MTTR:duration(v.mttr_seconds),'Éligibles MTTR':v.mttr_eligible}}/>}</Result><Link to="/incidents">Tous les dossiers →</Link></Panel></div>
 <div className="tiles"><Panel title="États des incidents"><Grid rows={d.status} headers={['État','Dossiers']} render={x=>[x.status,x.count]}/></Panel>
 <Panel title="Priorités"><Grid rows={d.severity} headers={['Sévérité','Dossiers']} render={x=>[<Badge text={x.severity}/>,x.count]}/></Panel>
 <Panel title="Approbations et simulations"><small>États enregistrés · vérifier la validité dans le dossier</small><Grid rows={d.approvals} headers={['État','Demandes']} render={x=>[x.status,x.count]}/></Panel></div></>}}</Result></Page>
}
function Sources({id}:{id:string}){
 const q=useRead('incidents/'+id,detail)
 return <Result q={q}>{c=><>{date(c.created_at)}<small>{c.evidence.wazuh.length} Wazuh · {c.evidence.cloud.length} Cloud {c.evidence.truncated?'· partiel':''}</small></>}</Result>
}
export function IncidentList(){
 const [status,set]=useState(''),[offset,page]=useState(0),[filter,search]=useState('')
 const q=list('incidents?'+params({status,limit:11,offset}),incident)
 return <Page title="Incidents" subtitle="Dossiers créés ou attribués · visibilité étendue pour l’administration">
 <Panel title="Dossiers visibles" variant="filterBar" aside={<Link to="/incidents/new">+ Créer un incident</Link>}>
 <div className="actions"><input aria-label="Recherche sur la page" placeholder="Recherche sur la page" onChange={e=>search(e.target.value)}/>
 <select aria-label="État" value={status} onChange={e=>{set(e.target.value);page(0)}}><option value="">Tous les états</option>{Object.keys(transitions).map(x=><option key={x}>{x}</option>)}</select></div>
 <Result q={q}>{d=><><Grid rows={d.items.slice(0,10).filter(x=>[x.id,x.title,x.severity,String(x.assigned_to??'')].join(' ').toLowerCase().includes(filter.toLowerCase()))}
 headers={['Dossier','Priorité','État','Responsable','Création et preuves','Modification']} render={x=>[<Link to={'/incidents/'+x.id}>{x.title}<small>{short(x.id)}</small></Link>,<Badge text={x.severity}/>,<Badge text={x.status}/>,x.assigned_to?'#'+x.assigned_to:'Non attribué',<Sources id={x.id}/>,date(x.updated_at)]}/>
 <Pager offset={offset} set={page} more={d.items.length>10&&offset<10000}/></>}</Result></Panel></Page>
}
export function CaseFields({initial}:{initial?:Case}){
 return <><label>Titre<input name="title" required maxLength={140} defaultValue={initial?.title}/></label>
 {!initial&&<label>Catégorie<input name="category" required maxLength={140}/></label>}
 <label>Priorité<select name="severity" defaultValue={initial?.severity??'medium'}>{['low','medium','high','critical'].map(s=><option key={s}>{s}</option>)}</select></label>
 <textarea aria-label="Description" placeholder="Description de l’incident" name="description" required maxLength={2000} defaultValue={initial?.description}/></>
}
export function Links({detection}:{detection?:string}){
 return <><label>Détections Wazuh<input name="detections" defaultValue={detection} placeholder="Identifiants numériques séparés par des virgules" pattern="[0-9, ]*"/></label>
 <label>Évaluations Cloud<input name="cloud" placeholder="Identifiants d’événements évalués" pattern="[0-9a-f, ]*"/></label></>
}
export function links(f:Record<string,string>){
 const split=(v:string)=>Array.from(new Set(v.split(/[, ]+/).filter(Boolean)))
 const detection_ids=split(f.detections).map(Number),cloud_ids=split(f.cloud)
 if(detection_ids.length>30||cloud_ids.length>30||detection_ids.some(x=>!Number.isSafeInteger(x)||x<1)||cloud_ids.some(x=>!/^[0-9a-f]{64}$/.test(x)))return null
 return {detection_ids,cloud_ids}
}
export function CreateIncident(){
 const [search]=useSearchParams(),go=useNavigate(),a=useAction()
 const previous=useRef({body:'',key:''})
 return <Page title="Créer un incident" subtitle="Investigation SOC · un dossier peut regrouper plusieurs preuves">
 <Panel title="Informations du dossier" variant="chartCard">
 <form onSubmit={ev=>{ev.preventDefault();const f=formData(ev.currentTarget),ids=links(f)
 if(!ids||!f.title||!f.description||!f.category){a.fail('Vérifiez les champs et les identifiants. Maximum 30 liens par source.');return}
 if(!window.confirm('Créer ce dossier et associer les preuves indiquées ?'))return
 const body=JSON.stringify(f)
 if(previous.current.body!==body)previous.current={body,key:crypto.randomUUID()}
 void a.run('incidents',{title:f.title,description:f.description,severity:f.severity,category:f.category,...ids,request_key:previous.current.key},creation,r=>go('/incidents/'+r.id,{replace:true}))
 }}><CaseFields/><Links detection={search.get('detection')??''}/><Confirm label="Créer le dossier" busy={a.busy}/></form>
 <Feedback action={a}/><small>Maximum 30 liens par source. Les identifiants sont contrôlés par FastAPI.</small></Panel></Page>
}

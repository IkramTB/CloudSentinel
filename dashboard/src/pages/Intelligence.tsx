import {useState} from 'react'
import {Link,useSearchParams} from 'react-router'
import {z} from 'zod'
import {Page,Stats,Feedback} from '../components/Operations'
import {Panel,Result,demo} from '../components/ui'
import {useRead,useAction,num,str} from '../services/ops'
import './ti.css'

const statuses={malicious:'Malveillant',suspicious:'Suspect',unknown:'Inconnu',unevaluated:'Non évalué'}
const types={ip:'IP',domain:'Domaine',hash:'Empreinte'}
const states:Record<string,string>={idle:'Jamais consultée',ok:'Consultée',pending:'En cours',expired:'Cache expiré',disabled:'Non configurée',limited:'Quota atteint',unavailable:'Indisponible'}
const schema=z.object({sources:z.array(z.object({name:str,state:str,at:num.nullable()})),items:z.array(z.object({
 value:str,kind:z.enum(['ip','domain','hash']),status:z.enum(['malicious','suspicious','unknown','unevaluated']),
 score:num.nullable(),checked:num.nullable().optional(),sources:z.array(str),techniques:z.array(str),detections:z.array(num),count:num,
 alerts:z.array(z.object({time:str,rule:str,origin:str,ref:str}))
}))})
type Data=z.infer<typeof schema>
const clip=(s:string)=>s.length>23?s.slice(0,11)+'…'+s.slice(-8):s

export default function Intelligence({admin}:{admin:boolean}){
 const q=useRead('intelligence',schema)
 return <Page title="Threat Intelligence" subtitle={demo?'Rejeu Wazuh · laboratoire isolé · consultation locale':'Indicateurs Wazuh · réputation et contexte MITRE ATT&CK'} links={[['/intelligence','Indicateurs'],['/mitre','MITRE ATT&CK'],['/detections','Détections']]}>
 <Result q={q}>{data=><Explorer data={data} admin={admin&&!demo}/>}</Result>
 </Page>
}

export function Explorer({data,admin}:{data:Data,admin:boolean}){
 const [params]=useSearchParams(),id=params.get('detection')
 const [kind,K]=useState(''),[state,S]=useState(''),[search,Q]=useState('')
 const [page,P]=useState(0),[selection,V]=useState(''),action=useAction()
 const filtered=data.items.filter(i=>(!id||i.detections.includes(Number(id)))&&(!kind||i.kind===kind)&&(!state||i.status===state)&&
    [i.value,...i.techniques,...i.sources].join(' ').toLowerCase().includes(search.trim().toLowerCase()))
 const pages=Math.max(1,Math.ceil(filtered.length/8)),p=Math.min(page,pages-1)
 const rows=filtered.slice(p*8,p*8+8),selected=rows.find(i=>i.value===selection)??rows[0]
 const count=(v:string)=>data.items.filter(i=>i.status===v).length
 const display=(i:Data['items'][number])=>demo&&i.kind!=='hash'?'Masqué en démo':i.value
 return <>
 <Stats rows={[[ 'IOC distincts',data.items.length,'IP · domaines · empreintes'],['Suspects',count('suspicious'),'À examiner'],['Malveillants',count('malicious'),'Selon les sources'],['Non évalués',count('unevaluated'),count('unknown')+' inconnus']]}/>
 <div className="tiSources">{data.sources.map(s=><div key={s.name}><strong>{s.name==='DROP'?'Spamhaus DROP':s.name}</strong>
 <span>{states[s.state]??s.state} · {s.at?new Date(s.at*1000).toLocaleString('fr-FR'):'—'}</span>
 {admin&&s.name!=='Local'&&<button className="outline" disabled={action.busy||s.state==='disabled'} onClick={()=>{
 if(window.confirm(s.name==='DROP'?'Télécharger la liste publique IPv4 Spamhaus ?':'Interroger AbuseIPDB pour une IP publique autorisée ?'))
 void action.run('intelligence/'+s.name,undefined,z.object({state:str}),()=>{})
 }}>{s.name==='DROP'?'Charger DROP':'Évaluer une IP'}</button>}</div>)}</div>
 <Feedback action={action}/>
 {id&&<Link to="/intelligence">Filtre actif · détection #{Number(id)} · afficher tous les indicateurs</Link>}
 <div className="tiGrid">
 <Panel title="Registre des indicateurs" aside={<small>{filtered.length} résultats</small>}>
 <div className="tiFilters" onChange={()=>P(0)}>
 <input type="search" aria-label="Recherche IOC" placeholder="IOC, source ou technique…" value={search} onChange={e=>Q(e.target.value)}/>
 <select aria-label="Type" value={kind} onChange={e=>K(e.target.value)}><option value="">Tous types</option>{Object.entries(types).map(([v,t])=><option key={v} value={v}>{t}</option>)}</select>
 <select aria-label="Verdict" value={state} onChange={e=>S(e.target.value)}><option value="">Tous verdicts</option>{Object.entries(statuses).map(([v,t])=><option key={v} value={v}>{t}</option>)}</select>
 </div>
 {rows.map(i=><button key={i.value} className="tiRow" aria-pressed={i===selected} onClick={()=>V(i.value)}>
 <span>{types[i.kind]}</span><code>{clip(display(i))}</code><span className={i.status}>{statuses[i.status]}</span><span>× {i.count}</span></button>)}
 {!rows.length&&<p>Aucun indicateur correspondant.</p>}
 <div className="tiNav"><button className="outline" disabled={!p} onClick={()=>P(p-1)}>Précédent</button>{p+1} / {pages}<button className="outline" disabled={p+1>=pages} onClick={()=>P(p+1)}>Suivant</button></div>
 </Panel>
 <Panel title="Contexte de l’indicateur">
 {selected&&<div className="tiDetails">
 <code>{display(selected)}</code>
 <p className={selected.status}>{statuses[selected.status]} · {selected.sources.join(', ')||'Aucune évaluation'}</p>
 <p>Confiance AbuseIPDB · {selected.score===null?'Non disponible':selected.score+' / 100'}</p>
 {selected.checked&&<p>Évaluation IP · {new Date(selected.checked*1000).toLocaleString('fr-FR')}</p>}
 <p>MITRE ATT&CK · {selected.techniques.join(' · ')||'Aucune association'}</p>
 <p>Détections · {selected.detections.length?selected.detections.map(id=><Link key={id} to={'/detections/'+id}> #{id} </Link>):'Aucun lien établi'}</p>
 <h3>Alertes associées · {selected.count}</h3>
 {selected.alerts.map(a=><div key={a.ref}>{a.time.slice(0,19).replace('T',' ')} · règle {a.rule}<br/>{a.origin} · {a.ref}</div>)}
 {selected.count>20&&<small>20 dernières alertes affichées</small>}
 </div>}
 </Panel></div>
 <small>Un indicateur inconnu ou non évalué ne garantit pas l’innocuité. Les techniques décrivent les événements associés.</small>
 </>
}

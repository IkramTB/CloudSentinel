import {useState} from 'react'
import {Link,useParams} from 'react-router'
import {Activity,Layers,ShieldAlert,Crosshair,ArrowLeft,ChevronLeft,ChevronRight,Search,RefreshCw} from 'lucide-react'
import {Gauge} from '../components/Gauge'
import {params,useApi} from '../services/api'
import {date,detail,detections,techniqueIds} from '../services/contracts'
import {SeverityBadge as Badge,StatusBadge,SectionHeader,FilterBar,KpiCard,TableCard,ActivityCard,EmptyState as Empty,PanelCard as Panel,Result} from '../components/ui'

function Enrichment({id}:{id:number}){
 const q=useApi('/api/detections/'+id,detail)
 return <td><Result q={q}>{d=><>{d.source}<small>{techniqueIds(d.mitre_json).join(', ')||'MITRE indéterminé'}</small></>}</Result></td>
}
function Score({value}:{value?:number|null}){
 if(value==null)return <small>Indéterminé</small>
 return <span className="riskCell">{value}<span><i style={{width:Math.max(0,Math.min(100,value))+'%',background:value>=85?'var(--critical)':value>=70?'var(--high)':value>=40?'var(--warning)':'var(--primary)'}}/></span></span>
}
const size=10
export function Detections({op}:{op:boolean}){
 const [offset,page]=useState(0),[filters,apply]=useState<Record<string,string>>({})
 const q=useApi((op?'/api/detections/search?':'/api/detections/?')+params({...filters,offset,limit:op?size+1:size}),detections)
 return <div className="workspace detections"><SectionHeader title="Detections" subtitle="Historique Wazuh · les règles de test sont incluses"><button className="outline" onClick={()=>void q.refetch()}><RefreshCw size={15}/>Actualiser</button></SectionHeader>
 <Result q={q}>{d=>{
  const rows=d.items.slice(0,size)
  const scores=rows.flatMap(x=>x.risk_score==null?[]:[x.risk_score])
  return <div className="strip">
   <KpiCard title="Détections" icon={Layers} value={rows.length} hint="Sur cette page"/>
   <KpiCard title="Règles distinctes" icon={Crosshair} value={new Set(rows.map(x=>x.rule_id)).size} hint="Sur cette page"/>
   <KpiCard title="Risque moyen" icon={Activity} value={scores.length?(scores.reduce((a,b)=>a+b,0)/scores.length).toLocaleString('fr-FR',{maximumFractionDigits:1}):'—'} hint={scores.length+(scores.length===1?' score':' scores')+' sur cette page'}/>
   <KpiCard title="Critiques" icon={ShieldAlert} color="red" value={rows.filter(x=>x.severity==='critical').length} hint="Sur cette page"/>
  </div>
 }}</Result>
 <FilterBar title="Recherche et filtres" aside={<small>{op?'Correspondance exacte':'Lecture restreinte'}</small>}>
 <form className="filters" onReset={()=>{apply({});page(0)}} onSubmit={e=>{
 e.preventDefault()
 const fields=Object.fromEntries(Array.from(new FormData(e.currentTarget),([k,v])=>[k,String(v).trim()]))
 if(fields.days){fields.end=new Date().toISOString();fields.start=new Date(Date.now()-Number(fields.days)*86400000).toISOString()}
 delete fields.days
 apply(fields);page(0)
 }}>
 {op?<><input name="rule_id" maxLength={80} placeholder="Identifiant de règle" aria-label="Règle"/><input name="agent" placeholder="Agent" aria-label="Agent" maxLength={128}/>
 <input name="technique" placeholder="Technique MITRE" aria-label="Technique" pattern="T[0-9]{4}([.][0-9]{3})?"/>
 <select aria-label="Sévérité" name="severity"><option value="">Toutes sévérités</option>{['critical','high','medium','low'].map(s=><option key={s}>{s}</option>)}</select>
 <select name="sort" aria-label="Tri"><option value="recent">Plus récentes</option><option value="risk">Risque décroissant</option></select>
 <select name="days" aria-label="Période"><option value="">Historique</option><option value="1">24 heures</option><option value="7">7 jours</option><option value="30">30 jours</option></select>
 <input type="number" min="0" max="100" name="min_risk" placeholder="Score min." aria-label="Score minimal"/>
 <input type="number" min="0" max="100" name="max_risk" placeholder="Score max." aria-label="Score maximal"/></>:<input name="status" placeholder="Statut" pattern="[a-z_]+" aria-label="Statut"/>}
 <button className="primary"><Search size={15}/>Rechercher</button><button type="reset">Réinitialiser</button></form></FilterBar>
 <TableCard title="Journal des détections" aside={<small>Page {offset/size+1}</small>}><Result q={q}>{d=><>{d.items.length?<div className="scroll"><table><thead><tr><th>ID</th><th>Règle</th><th>Sévérité</th><th>Score</th>{op&&<th>Source / MITRE</th>}<th>Dernière observation</th>{op&&<th>Détail</th>}</tr></thead>
 <tbody>{d.items.slice(0,size).map(x=><tr key={x.id}><td>#{x.id}</td><td><b>{x.rule_id}</b><small>{x.rule_name}</small></td><td><Badge text={x.severity}/></td><td><Score value={x.risk_score}/></td>{op&&<Enrichment id={x.id}/>}<td>{date(x.last_seen)}</td>{op&&<td><Link className="cyan" to={'/detections/'+x.id}>Consulter</Link></td>}</tr>)}</tbody></table></div>:<Empty>Aucune détection pour ces critères</Empty>}
 <div className="pagination"><small>Page {offset/size+1}{d.total!==undefined?' · '+d.total+' résultats':''}</small><button aria-label="Précédente" disabled={!offset} onClick={()=>page(offset-size)}><ChevronLeft size={18}/></button><button aria-label="Suivante" disabled={op?d.items.length<=size||offset>=10000:offset+size>=(d.total??0)} onClick={()=>page(offset+size)}><ChevronRight size={18}/></button></div></>}</Result></TableCard></div>
}
export function Details(){
 const {id}=useParams()
 const valid=/^\d+$/.test(id??'')
 const q=useApi('/api/detections/'+id,detail,valid)
 if(!valid)return <Empty>Identifiant invalide</Empty>
 return <div className="workspace details"><Link className="back" to="/detections"><ArrowLeft size={16}/>Détections</Link>
 <Result q={q}>{d=><><SectionHeader title={'Détection #'+d.id} subtitle={d.rule_name??d.rule_id}><div className="actions"><Badge text={d.severity}/> <Link to={'/incidents/new?detection='+d.id}>Créer un incident</Link></div></SectionHeader>
 <div className="board"><Panel title="Contexte et provenance"><dl>{Object.entries({'Règle':d.rule_id,'Description':d.description,'Catégorie':d.category,'Statut':d.status,'Source':d.source,'Actif · ID agent':d.agent_id,'Première observation':date(d.first_seen),'Dernière observation':date(d.last_seen),'Occurrences':d.occurrence_count}).map(([k,v])=><div className="line" key={k}><dt>{k}</dt><dd>{k==='Statut'&&v?<StatusBadge text={String(v)}/>:v??'Non renseigné'}</dd></div>)}</dl></Panel>
 <ActivityCard title="Analyse du risque"><Gauge value={d.risk_score??null} label="Risque de la détection sur 100"/><p>Score historique enregistré · {d.score_version??'version non conservée'}</p><div className="line">MITRE ATT&CK <b>{techniqueIds(d.mitre_json).join(', ')||'Indéterminé'}</b></div><h3>Facteurs de risque</h3>
 {d.factors!=null?<p>Facteurs historiques · {JSON.stringify(d.factors)}</p>:d.reconstructed_risk?
 <section><strong>Facteurs reconstruits · formule {d.reconstructed_risk.formula_version}</strong>
 <p>Calcul compatible avec le score enregistré. Les facteurs d’origine ne sont pas archivés.</p>
 <dl>{Object.entries({
  'Règle (70 %)':d.reconstructed_risk.factors.rule_score*0.70,
  'Sévérité (30 %)':d.reconstructed_risk.factors.severity_score*0.30,
  'Bonus occurrences':d.reconstructed_risk.factors.occurrence_bonus,
  'Bonus anomalie':d.reconstructed_risk.factors.anomaly_bonus,
  'Bonus actif':d.reconstructed_risk.factors.asset_criticality_bonus
 }).map(([k,v])=><div className="line" key={k}><dt>{k}</dt><dd>{v.toLocaleString('fr-FR')} pts</dd></div>)}</dl>
 </section>:<p>Aucun facteur historique ni reconstruction vérifiable.</p>}</ActivityCard>
 <Panel title="Événements sources" wide aside={<small>{d.evidence_truncated?'100 premières preuves affichées':d.evidence.length+(d.evidence.length===1?' preuve':' preuves')}</small>}>
 <Link className="more" to={'/intelligence?detection='+id}>Indicateurs associés · Threat Intelligence</Link>
 {d.evidence.length?d.evidence.map((e,i)=><div className="line" key={i}><span>{e.source_event_id}</span><b>{date(e.event_timestamp)}</b></div>):<Empty/>}</Panel></div></>}</Result></div>
}

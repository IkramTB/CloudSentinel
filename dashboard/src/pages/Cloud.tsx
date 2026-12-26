import {postureLabel} from '../services/postureLabels'
import {useState} from 'react'
import {Link,useParams,useSearchParams} from 'react-router'
import {Database,Server,UserRound,Cloud} from 'lucide-react'
import {z} from 'zod'
import {Panel,Result,Empty,Badge} from '../components/ui'
import {Page,Grid,Facts,Stats,Pager,Evidence} from '../components/Operations'
import {usePages,useRead,tally,clean} from '../services/ops'
import {completeRows,asset,details,finding,rate,services,delta,related,runs} from '../services/cloud'
import {date,posture,overview} from '../services/contracts'
import {params} from '../services/api'
import {Chart} from './Dashboard'
import {PostureAudit} from '../components/PostureAudit'

type Finding=z.infer<typeof finding>
function percent(value:number|null){return value===null?'Indéterminé':value.toLocaleString('fr-FR',{maximumFractionDigits:1})+' %'}
function current(rows:Finding[]){
 const byKey=new Map<string,Finding>()
 for(const row of rows){
  const key=JSON.stringify([row.source,row.scope,row.control,row.resource_id])
  const old=byKey.get(key)
  if(!old||row.observed_at>old.observed_at||row.observed_at===old.observed_at&&(row.run_id>old.run_id||row.run_id===old.run_id&&row.id>old.id))byKey.set(key,row)
 }
 return [...byKey.values()].filter(x=>x.payload.tracking_status!=='archived')
}
function Gauge({pass,fail,unknown}:{pass:number,fail:number,unknown:number}){
 const value=rate(pass,fail),total=pass+fail+unknown
 return <><div className="compliance"><div style={{background:total?'conic-gradient(var(--primary) '+100*pass/total+'%,var(--critical) 0 '+100*(pass+fail)/total+'%,#657373 0)':'#253232'}}>
 <b>{percent(value)}</b></div><Facts data={{PASS:pass,FAIL:fail,UNKNOWN:unknown}}/></div>
 <small>Conformité sur {pass+fail} contrôles évalués · UNKNOWN exclus du calcul.</small></>
}
export function Findings({rows}:{rows:Finding[]}){
 const [status,filter]=useState(''),[service,choose]=useState(''),[offset,page]=useState(0)
 const shown=rows.filter(x=>(!status||x.status===status)&&(!service||x.service===service))
 return <Panel title="Observations CSPM" aside={<small>{shown.length} observations après filtrage des données chargées</small>}>
 <div className="actions"><select aria-label="Résultat" value={status} onChange={e=>{page(0);filter(e.target.value)}}><option value="">Tous les résultats</option>{['FAIL','PASS','UNKNOWN'].map(x=><option key={x}>{x}</option>)}</select>
 <select aria-label="Service CSPM" value={service} onChange={e=>{page(0);choose(e.target.value)}}><option value="">Tous les services</option>{Array.from(new Set(rows.map(x=>x.service))).map(x=><option key={x}>{x}</option>)}</select></div>
 <Grid rows={shown.slice(offset,offset+10)} headers={['Contrôle','Ressource','Résultat','Sévérité','Observation','Justification']} render={x=>[<><b>{x.control}</b><small>{postureLabel(x.control,x.status).title}</small><small>{x.service.toUpperCase()} · {x.source}</small></>,x.resource_id,<span className={'chip '+x.status}>{x.status}</span>,<Badge text={x.severity}/>,date(x.observed_at),<details><summary>{postureLabel(x.control,x.status).reason}</summary>{x.status!=='PASS'&&<p>{String(x.payload.remediation??'Aucune recommandation fournie')}</p>}<small>Observation brute · titre historique du contrôle</small><pre>{clean(x.payload)}</pre></details>]}/>
 <Pager offset={offset} set={page} more={shown.length>offset+10}/></Panel>
}
export function RunHistory(){
 const [offset,page]=useState(0)
 const q=useRead('cloud/collectors/status?limit=11&offset='+offset,runs)
 return <Panel title="Historique des collectes et imports"><Result q={q}>{r=><>
 <Grid rows={r.runs.slice(0,10)} headers={['Exécution','Source','Périmètre','État','Actifs modifiés','Constats ajoutés','Événements ajoutés']} render={x=>[date(x.observed_at),x.source,x.scope,<Badge text={x.status}/>,x.counts.asset_changes,x.counts.findings_added,x.counts.events_added]}/>
 <Pager offset={offset} set={page} more={r.runs.length>10&&offset<1000000}/></>}</Result></Panel>
}
export function CloudHome({postureOnly=false,admin=false}:{postureOnly?:boolean,admin?:boolean}){
 const [scope,choose]=useState('')
 const a=usePages('cloud/assets',asset),f=usePages('cloud/findings?'+params({scope}),finding)
 const p=useRead('dashboard/posture?'+params({scope}),posture),o=useRead('dashboard/overview',overview)
 const history=useRead('cloud/collectors/status?limit=100',runs)
 const all=completeRows(f.data)
 const latest=all?current(all):null
 const failed=latest?.filter(x=>x.status==='FAIL')
 const choices=Array.from(new Set([...(a.data?.rows??[]),...(history.data?.runs??[])].map(x=>x.scope)))
 return <Page title={postureOnly?'Cloud Posture':'Cloud Overview'} subtitle="Cloud Security · inventaire et posture des sources enregistrées">
 {postureOnly&&<PostureAudit admin={admin}/>}
 {postureOnly&&<div className="actions"><select aria-label="Périmètre" value={scope} onChange={e=>choose(e.target.value)}><option value="">Tous les périmètres</option>{choices.map(x=><option key={x}>{x}</option>)}</select><small>Choix issus des actifs chargés et des collectes récentes</small></div>}
 <Result q={p}>{r=>{
 const pass=r.counts.PASS??0,fail=r.counts.FAIL??0,unknown=r.counts.UNKNOWN??0
 return <><Stats rows={[[postureOnly?'Constats courants':'Ressources',postureOnly?pass+fail+unknown:o.data?.cloud?.inventoried_assets,postureOnly?'Dernier état par contrôle et actif':'Inventaire global'],['Contrôles évalués',pass+fail,'PASS + FAIL'],['Conformité',percent(rate(pass,fail)),'Hors indéterminés'],['Ressources en échec',failed?new Set(failed.map(x=>JSON.stringify([x.scope,x.resource_id]))).size:null,f.data?.capped?'Indisponible · historique limité':'Identités distinctes par périmètre']]}/>
 <div className="board">
 {postureOnly?<Panel title="Contrôles par service" variant="chartCard">{latest?<Chart bars unit="Constats courants" data={tally(latest.map(x=>x.service.toUpperCase()))}/>:<small>Ventilation indisponible</small>}</Panel>:
 <Panel title="Services Cloud" variant="chartCard" aside={<Link to="/cloud/assets">Inventaire →</Link>}><small>Vue logique · simulations et imports selon la source</small>
 <Result q={a}>{d=><><div className="flowCloud">{services.map((s,i)=>{const Icon=[UserRound,Database,Server][i];return <Link key={s} to={'/cloud/assets?service='+s}><Icon size={57}/>{s.toUpperCase()}<b>{d.rows.filter(x=>x.service===s).length}</b></Link>})}</div>
 <small>{d.capped?'Premiers 1 000 actifs · ':''}{Array.from(new Set(d.rows.map(x=>x.source))).join(' · ')||'Aucun actif'}</small></>}</Result></Panel>}
 <Panel title="Posture CSPM" aside={<Link to="/cloud/posture">Détail →</Link>}><Gauge pass={pass} fail={fail} unknown={unknown}/></Panel></div></>}}</Result>
 {f.data?.capped&&<p className="notice">Historique limité à 1 000 observations. Ventilation courante masquée.</p>}
 {postureOnly?<><div className="board"><Panel title="Évolution des observations" aside={<small>{f.data?.capped?'1 000 observations chargées · UTC':'Historique chargé · UTC'}</small>}><Result q={f}>{d=><Chart unit="Observations" data={tally(d.rows.map(x=>x.observed_at.slice(0,10))).reverse()}/>}</Result></Panel>
 <Panel title="Non-conformités courantes">{f.data?.capped?<small>Calcul indisponible sur un historique partiel</small>:failed?<Grid rows={failed} headers={['Contrôle','Ressource']} render={x=>[x.control,x.resource_id]}/>:<Empty/>}</Panel></div>
 <Result q={f}>{d=><Findings key={scope} rows={d.rows}/>}</Result></>:<><RunHistory/><Result q={o}>{r=><small>Historique global · {r.cloud?.recorded_findings??'—'} observations CSPM. Les collectes ne prouvent pas la disponibilité actuelle.</small>}</Result></>}
 </Page>
}
export function Assets(){
 const [search]=useSearchParams()
 const [filters,set]=useState<Record<string,string>>({service:search.get('service')??''}),[offset,page]=useState(0)
 const q=usePages('cloud/assets',asset)
 return <Page title="Cloud Assets" subtitle="Inventaire · ressources et provenance"><Result q={q}>{d=>{
 const rows=d.rows.filter(x=>Object.entries(filters).every(([k,v])=>!v||(k==='name'?(x.name+' '+x.resource_id).toLowerCase().includes(v.toLowerCase()):x[k as keyof typeof x]===v)))
 const update=(k:string,v:string)=>{page(0);set({...filters,[k]:v})}
 return <Panel title="Ressources Cloud" variant="filterBar" aside={<small>{rows.length} actifs {d.capped?'sur les 1 000 chargés':''}</small>}>
 <div className="actions"><input aria-label="Recherche" placeholder="Nom ou identifiant" onChange={e=>update('name',e.target.value)}/>
 {(['service','kind','region','account_id','source'] as const).map((key,i)=><select key={key} aria-label={key} value={filters[key]??''} onChange={e=>update(key,e.target.value)}><option value="">{['Service','Type','Région','Compte','Source'][i]}</option>{Array.from(new Set(d.rows.map(x=>x[key]))).map(v=><option key={v}>{v}</option>)}</select>)}</div>
 <Grid rows={rows.slice(offset,offset+10)} headers={['Ressource','Service','Type','Compte','Région','Source','Dernière observation']} render={x=>[<Link to={'/cloud/assets/'+x.id}>{x.name||x.resource_id}<small>{x.resource_id}</small></Link>,<span className="chip">{x.service.toUpperCase()}</span>,x.kind,x.account_id,x.region,x.source,date(x.observed_at)]}/>
 <Pager offset={offset} set={page} more={offset+10<rows.length}/></Panel>}}</Result></Page>
}
export function AssetDetail(){
 const {id}=useParams(),[offset,page]=useState(0)
 const q=useRead('cloud/assets/'+encodeURIComponent(id??'')+'?limit=11&offset='+offset,details)
 const f=usePages('cloud/findings?'+params({scope:q.data?.asset.scope??'',service:q.data?.asset.service??''}),finding,!!q.data)
 return <Page title="Asset Details" subtitle="Identité, configuration et historique"><Link to="/cloud/assets">← Inventaire</Link>
 <Result q={q}>{({asset:a,history:h})=><><div className="board"><Panel title={a.name||a.resource_id} variant="chartCard" aside={<Cloud/>}>
 <Facts data={{Identifiant:a.resource_id,Type:a.kind,Service:a.service,Compte:a.account_id,Région:a.region,Source:a.source,Périmètre:a.scope,État:a.status,Découverte:date(a.discovered_at),'Dernière observation':date(a.observed_at)}}/>
 <Evidence title="Configuration" value={a.payload}/></Panel><Panel title="Historique de configuration">
 {h.slice(0,10).map((x,i)=><article key={x.run_id} className="timeline">{date(x.observed_at)}<small>Collecte #{x.run_id}</small>
 {h[i+1]?delta(x.payload,h[i+1].payload).map(v=><div key={v.key} className="delta"><span className="red">− {v.before}</span><span className="green">+ {v.after}</span></div>):<small>Première configuration enregistrée</small>}
 <Evidence value={x.payload} title="Voir cette version"/></article>)}
 <Pager offset={offset} set={page} more={h.length>10}/></Panel></div>
 <small>Correspondances sur périmètre, compte, région, service et identifiant. {f.data?.capped?'Limité aux 1 000 dernières observations.':''}</small>
 <Result q={f}>{r=><Findings rows={r.rows.filter(x=>related(a,x))}/>}</Result></>}</Result></Page>
}

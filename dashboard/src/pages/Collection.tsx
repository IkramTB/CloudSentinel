import {useState} from 'react'
import {z} from 'zod'
import {Link} from 'react-router'
import {Panel,Result,Badge} from '../components/ui'
import {Page,Feedback,Confirm,Grid} from '../components/Operations'
import {useAction,useRead,str,formData} from '../services/ops'
import {receipt,services} from '../services/cloud'
import {validateImport} from '../services/imports'
import {sources} from '../services/contracts'
import {RunHistory} from './Cloud'

export function Sources(){
 const q=useRead('cloud/sources',z.object({sources:z.array(z.object({id:str,kind:str,capabilities:z.array(str),provenance:str}))}))
 const s=useRead('dashboard/sources',sources)
 return <Page title="Data Sources" subtitle="Catalogue et dernières exécutions · un enregistrement ne garantit pas la disponibilité">
 <Result q={q}>{d=><div className="tiles">{d.sources.map(x=>{
 const last=s.data?.runs.find(r=>r.source===x.id)
 return <Panel title={x.id} key={x.id} aside={<Badge text={x.kind}/>}>
 <p>{x.provenance}</p><small>{x.capabilities.join(' · ')}</small>
 <div className="line">{x.id==='wazuh'?'Préparation':'Dernier état connu'}<b>{x.id==='wazuh'?s.data?s.data.wazuh_readiness?'Prêt':'Non prêt':'Indéterminé':last?.status??'Indéterminé'}</b></div>
 <small>{last?.scope}</small></Panel>})}</div>}</Result>
 {s.isError&&<Result q={s}>{()=>null}</Result>}
 <p className="notice">LocalStack non vérifié en direct. CloudTrail et Prowler ASFF sont des imports. La collecte directe CloudTrail et l’audit Prowler restent à qualifier.</p>
 <div className="actions"><Link to="/cloud/collections">Collecter avec Moto →</Link><Link to="/cloud/imports">Importer un fichier →</Link></div>
 <RunHistory/></Page>
}
function Receipt({data}:{data?:z.infer<typeof receipt>}){
 return data?<Panel title="Résultat du serveur"><Grid rows={data.runs} headers={['Source','Périmètre','État','Actifs modifiés','Constats ajoutés','Événements ajoutés']} render={x=>[x.source,x.scope,x.status,x.asset_changes,x.findings_added,x.events_added]}/>
 <small>Les compteurs indiquent les ajouts et modifications. Le total lu et le nombre exact de doublons ne sont pas retournés. Un nouvel import identique peut enregistrer une exécution sans nouvel élément.</small></Panel>:null
}
export function Collection(){
 const a=useAction(),[data,show]=useState<z.infer<typeof receipt>>()
 return <Page title="Collectes Cloud" subtitle="Moto Server · simulateur AWS local">
 <Panel title="Nouvelle collecte Moto" variant="chartCard">
 <p>Lecture du simulateur local et enregistrement des observations dans la base connectée. Aucun appel AWS réel.</p>
 <form onSubmit={e=>{e.preventDefault();const f=formData(e.currentTarget)
 if(window.confirm('Confirmer la collecte Moto '+f.service.toUpperCase()+' en '+f.region+' et l’enregistrement des observations ?')){
 show(undefined);void a.run('cloud/collect/moto',{...f,account_id:'000000000000',limit:Number(f.limit)},receipt,show)
 }}}>
 <label>Service<select name="service">{services.map(x=><option key={x} value={x}>{x.toUpperCase()}</option>)}</select></label>
 <label>Région<input name="region" defaultValue="us-east-1" required maxLength={32}/></label>
 <label>Limite<input name="limit" type="number" min="1" max="10" defaultValue="5" required/></label>
 <Confirm label="Collecter" busy={a.busy}/></form><Feedback action={a}/></Panel>
 <Receipt data={data}/><RunHistory/></Page>
}
export function Imports(){
 const [kind,choose]=useState('cloudtrail'),[raw,set]=useState(''),[data,show]=useState<z.infer<typeof receipt>>()
 const a=useAction(),r=validateImport(raw,kind)
 function update(v:string){set(v);show(undefined);a.done('');a.fail('')}
 return <Page title="Imports Cloud" subtitle="Documents autorisés ou synthétiques · aucune exécution d’audit">
 <div className="board"><Panel title="Document JSON" variant="chartCard">
 <div className="actions"><select disabled={a.busy} aria-label="Format" value={kind} onChange={e=>{choose(e.target.value);update('')}}><option value="cloudtrail">CloudTrail</option><option value="prowler">Prowler ASFF</option></select>
 <input key={kind} aria-label="Fichier JSON" type="file" disabled={a.busy} accept=".json,application/json" onChange={async e=>{
 const file=e.target.files?.[0];if(!file)return
 update('');if(file.size>16384){a.fail('Taille maximale de 16 384 octets dépassée.');return}
 try{update(await file.text())}catch{a.fail('Lecture impossible.')}
 }}/></div>
 <textarea aria-label="Document JSON" rows={7} value={raw} disabled={a.busy} onChange={e=>update(e.target.value)} placeholder={'{"provenance":"synthetic","'+(kind==='cloudtrail'?'records':'findings')+'":[…]}'}/>
 <small>16 384 octets au maximum · 1 à 25 éléments · dates ISO avec fuseau. Ne pas saisir de secrets.</small></Panel>
 <Panel title="Validation et provenance">
 <p>{kind==='cloudtrail'?'CloudTrail · records, événement, identité et région':'Prowler ASFF · findings, conformité, sévérité et ressources'}</p>
 <p>Provenance requise · synthetic ou authorized_export. Seuls les champs admis par le modèle sont transmis.</p>
 {raw&&r.error&&<p role="alert" className="error">{r.error}</p>}
 {r.body&&<p className="green">{r.count} éléments · {r.body.provenance}</p>}
 <button className="primary" disabled={!r.body||a.busy} onClick={()=>{if(r.body&&window.confirm('Enregistrer cet import '+kind+' · '+r.body.provenance+' ?')){
 show(undefined);void a.run('cloud/imports/'+kind,r.body,receipt,x=>{show(x);set('')})}}}>Confirmer l’import</button><Feedback action={a}/></Panel></div>
 <Receipt data={data}/><RunHistory/></Page>
}

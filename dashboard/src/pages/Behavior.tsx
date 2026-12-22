import {useState} from 'react'
import {MachineLearning} from './MachineLearning'
import {z} from 'zod'
import {Page,Grid,Feedback,Evidence,Confirm} from '../components/Operations'
import {Panel,Result} from '../components/ui'
import {useRead,list,useAction,formData,str,num,short} from '../services/ops'
import {event,baseline,assessment,catalog,isWindowSet} from '../services/cloud'
import {date} from '../services/contracts'

const base='detections/advanced/'
export function Behavior({admin}:{admin:boolean}){
 const e=list('cloud/events?limit=100',event),b=list(base+'baselines?limit=100',baseline),q=list(base+'assessments?limit=100',assessment)
 const c=useRead(base+'catalog',catalog),a=useAction(),[selected,set]=useState('')
 const sample=e.data?.items.find(x=>x.id===selected)
 return <Page title="Behavioral Analytics" subtitle="Isolation Forest · alertes Wazuh  |  Analyse MAD · 100 derniers événements Cloud">
 <MachineLearning admin={admin}/>
 <div className="board"><Panel title="Évaluation d’un événement" variant="chartCard">
 <Result q={e}>{r=><form onSubmit={ev=>{ev.preventDefault()
 if(selected&&window.confirm('Évaluer cet événement et enregistrer le résultat ?'))void a.run(base+'evaluate',{event_id:selected},assessment,()=>{})}}>
 <select required aria-label="Événement" value={selected} onChange={ev=>set(ev.target.value)}><option value="">Choisir un événement</option>{r.items.map(x=><option key={x.id} value={x.id}>{x.event_type} · {date(x.event_at)} · {short(x.id)}</option>)}</select>
 <Confirm label="Évaluer" busy={a.busy}/></form>}</Result>
 {sample&&<><p>{sample.scope} · {sample.principal_id??'Principal absent'}</p><small>{sample.id}</small></>}
 <p>La référence doit précéder la fenêtre évaluée. Un score absent ne signifie pas un risque nul.</p></Panel>
 <Panel title="Signatures et corrélation"><Result q={c}>{r=><><small>{r.formula_version} · {r.correlation} · rapprochement Wazuh réservé aux exports autorisés avec identité vérifiée</small>{r.signatures.map(s=><div className="line" key={s.id}>{s.name}<b>{s.id}</b></div>)}</>}</Result></Panel></div>
 <Feedback action={a}/>
 <Panel title="Évaluations MAD et preuves" aside={<small>100 premières évaluations classées par détection et risque</small>}>
 <Result q={q}>{r=><Grid rows={r.items} headers={['Événement','Référence','Détecté','Risque','Évaluation','Explicabilité']} render={x=>[<span title={x.event_id}>{short(x.event_id)}</span>,x.baseline_id,x.detected?'Oui':'Non',x.risk_score??'Indéterminé',date(x.evaluated_at),<Evidence title="Anomalie, facteurs et corrélation" value={x}/>]}/>}</Result></Panel>
 <Panel title="Références comportementales" aside={<small>100 plus récentes</small>}><Result q={b}>{r=><Grid rows={r.items} headers={['ID','Périmètre','Principal','Fenêtres','Fin de référence','Création']} render={x=>[x.id,x.scope,x.principal,x.window_count,date(x.reference_end),date(x.created_at)]}/>}</Result></Panel>
 {admin&&<Panel title="Administration des références">
 <p>Choisissez 8 à 60 fenêtres closes et distinctes de cinq minutes, alignées en UTC. Une à 1 000 observations par fenêtre, sans signature sensible connue. Vérifiez leur caractère bénin avant validation.</p>
 <form key={selected} onSubmit={ev=>{ev.preventDefault();const {scope,principal,dates}=formData(ev.currentTarget)
 const starts=dates.split(/[\s,]+/)
 if(!isWindowSet(starts)||!starts.every(v=>v.endsWith('Z'))){a.fail('Fenêtres UTC invalides ou non alignées.');return}
 if(window.confirm('Approuver ces fenêtres bénignes comme référence ?'))void a.run(base+'baselines',{scope,principal,starts,reviewed_benign:true},z.object({id:num,sample_count:num,reference_end:str}),()=>{})
 }}>
 <label>Périmètre<input name="scope" defaultValue={sample?.scope} required maxLength={100}/></label><label>Principal<input name="principal" defaultValue={sample?.principal_id??''} required maxLength={512}/></label>
 <textarea aria-label="Fenêtres UTC" required name="dates" placeholder="Débuts ISO UTC avec suffixe Z, un par ligne"/>
 <span><input type="checkbox" id="benign" required/> <label htmlFor="benign">Fenêtres examinées et bénignes</label></span>
 <Confirm label="Approuver la référence" busy={a.busy}/></form>
 <details><summary>Associer une identité vérifiée</summary>
 <form onSubmit={ev=>{ev.preventDefault();if(window.confirm('Enregistrer ou remplacer cette association vérifiée ?'))void a.run(base+'bindings',{...formData(ev.currentTarget),operator_verified:true},z.object({status:z.literal('bound')}),()=>{})}}>
 {['scope','principal','agent','username'].map(k=><label key={k}>{k}<input name={k} required maxLength={512}/></label>)}<Confirm label="Confirmer l’identité vérifiée" busy={a.busy}/></form></details>
 <Feedback action={a}/></Panel>}
 </Page>
}

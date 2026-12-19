import {availability} from '../services/availability'
import {useRef,useState} from 'react'
import {Link} from 'react-router'
import {Download,Server,Database,Activity,ShieldCheck} from 'lucide-react'
import {Badge,Panel,Result} from '../components/ui'
import {Confirm,Grid} from '../components/Operations'
import {useApi,ApiError} from '../services/api'
import {useRead,formData} from '../services/ops'
import {sources,health} from '../services/contracts'
import {download} from '../services/office'

export function Reports(){
 const [type,set]=useState('detections'),[busy,wait]=useState(false),[notice,done]=useState(''),[error,fail]=useState('')
 const lock=useRef(false)
 return <div className="board"><Panel title="Préparer un export" variant="chartCard" aside={<Download size={18} className="green"/>}>
 <form onSubmit={async e=>{
  e.preventDefault()
  if(lock.current)return
  const {format,...filters}=formData(e.currentTarget)
  if(!confirm('Télécharger les données autorisées au format '+format.toUpperCase()+' ? Conservez le fichier dans un espace protégé.'))return
  lock.current=true;wait(true);fail('');done('')
  try{done('Téléchargement préparé · '+await download(type,format,filters))}
  catch(err){fail(err instanceof ApiError?err.message:'Téléchargement impossible.')}
  finally{lock.current=false;wait(false)}
 }}>
 <label>Jeu de données<select value={type} disabled={busy} onChange={e=>{set(e.target.value);done('');fail('')}}>
 <option value="detections">Détections Wazuh</option><option value="assets">Actifs Cloud</option><option value="findings">Observations CSPM</option><option value="incident">Dossier incident</option></select></label>
 <label>Format<select name="format" key={type}><option value="json">JSON</option>{type!=='incident'&&<option value="csv">CSV</option>}</select></label>
 {type==='incident'?<label className="full">Identifiant du dossier<input name="id" required pattern="[a-f0-9]{32}" maxLength={32}/></label>:<>
 {type==='detections'?<>
 <label>Règle<input name="rule_id" maxLength={80}/></label><label>Agent<input name="agent" maxLength={128}/></label>
 <label>Utilisateur<input name="username" maxLength={128}/></label><label>Technique MITRE<input name="technique" pattern="T[0-9]{4}([.][0-9]{3})?"/></label>
 <label>Sévérité<select name="severity"><option value="">Toutes</option>{['low','medium','high','critical'].map(s=><option key={s}>{s}</option>)}</select></label>
 <label>Tri<select name="sort"><option value="recent">Plus récentes</option><option value="risk">Risque</option></select></label>
 <label>Risque min.<input type="number" name="min_risk" min="0" max="100" step="any"/></label>
 <label>Risque max.<input type="number" name="max_risk" min="0" max="100" step="any"/></label>
 </>:<><label>Périmètre<input name="scope" maxLength={120}/></label><label>Service<input name="service" maxLength={80} placeholder="iam, s3, ec2"/></label></>}
 <label>Lignes<input type="number" name="limit" min="1" max="100" defaultValue="50" required/></label>
 <label>Décalage<input type="number" name="offset" min="0" max="10000" defaultValue="0" required/></label></>}
 <Confirm label="Télécharger" busy={busy}/></form>
 {notice&&<p role="status" className="green">{notice}</p>}{error&&<p role="alert" className="error">{error}</p>}</Panel>
 <Panel title="Périmètre de restitution"><p>Les listes sont limitées à 100 lignes par requête. Ajustez le décalage pour la page suivante.</p>
 <p>Les dossiers autorisés incluent les preuves, les notes et le journal des réponses en JSON, avec 100 entrées maximum par collection.</p>
 <Link to="/incidents">Consulter les dossiers →</Link><p className="yellow">Ces fichiers peuvent contenir des informations sensibles. Vérifiez leur contenu avant toute diffusion.</p></Panel></div>
}
export function Health(){
 const live=useApi('/health/live',health),ready=useApi('/health/ready',health),q=useRead('dashboard/sources',sources)
 const api=availability(live,'healthy'),upstream=availability(ready,'ready')
 const ok=upstream==='green'
 return <><div className="strip">{[
  {label:'FastAPI',state:api==='green'?'Disponible':api==='red'?'Non confirmée':'En attente',Icon:Activity,tone:api},
  {label:'Readiness',state:ok?'Prêt':upstream==='red'?'Non confirmée':'En attente',Icon:ShieldCheck,tone:upstream},
  {label:'SQLite',state:ok?'Lecture vérifiée':'Indéterminé',Icon:Database,tone:ok?'green':'muted'},
  {label:'Wazuh',state:ok?'Disponible':'Indéterminé',Icon:Server,tone:ok?'green':'muted'}
 ].map(({label,state,Icon,tone})=><Panel key={label} title={label} aside={<Icon size={17} className={tone}/>}><p>{state}</p></Panel>)}</div>
 <div className="board"><Panel title="Catalogue des sources" variant="chartCard"><Result q={q}>{d=><Grid rows={d.sources} headers={['Source','Catégorie','État']} render={x=>[x.id,x.kind,'Enregistrée']}/>}</Result></Panel>
 <Panel title="Contrôles de disponibilité"><p>La sonde de préparation vérifie la base, le compte administrateur actif, le Manager et l’Indexer Wazuh. Les sondes amont sont mutualisées pendant 15 secondes.</p>
 <p>Manager et Indexer · {ok?'contrôle conjoint réussi':'états individuels inconnus'}</p>
 <small>Une source enregistrée ou une collecte historique ne garantit pas une disponibilité actuelle.</small></Panel></div>
 <Panel title="Dernières exécutions · historique"><Result q={q}>{d=><Grid rows={d.runs} headers={['Source','Périmètre','Résultat']} render={x=>[x.source,x.scope,<Badge text={x.status}/>]}/>}</Result></Panel></>
}

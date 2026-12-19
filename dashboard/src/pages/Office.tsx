import {useState,type ReactNode} from 'react'
import {Link,useLocation} from 'react-router'
import {z} from 'zod'
import {KeyRound,ShieldCheck,Eye,EyeOff} from 'lucide-react'
import {Panel,Result,Badge,Status} from '../components/ui'
import {Page,Stats,Grid,Facts,Feedback,Confirm} from '../components/Operations'
import {roles,clearSession,type User} from '../services/api'
import {list,useRead,useAction} from '../services/ops'
import {account,audit,retention,identity,moment,passwordError,identifier} from '../services/office'
import {Reports,Health} from './Reports'
import './office.css'

const adminLinks=[['/admin','Overview'],['/admin/users','Users & Roles'],['/admin/new','Créer un compte'],['/admin/permissions','Matrice RBAC'],['/admin/audit','Audit Logs'],['/admin/retention','Data Retention']]
const profileLinks=[['/account','My Profile'],['/account/security','Account Security']]
const reportLinks=[['/reports','Reports & Exports'],['/system-health','System Health']]
type Account=z.infer<typeof account>
const roleList=Object.entries(roles).map(([k,v])=><option key={k} value={k}>{v}</option>)
function info(u:Account){
 return {Compte:identifier(u.id),Identifiant:u.username,Rôle:roles[u.role],État:u.active?'Actif':'Désactivé',Création:moment(u.created_at),Modification:moment(u.updated_at),'Dernière connexion':moment(u.last_login_at)}
}
function Password({name,label}:{name:string,label:string}){
 const [visible,set]=useState(false)
 return <div className="passwordBox"><label htmlFor={name}>{label}</label><div><input id={name} type={visible?'text':'password'} name={name} autoComplete={name==='current_password'?'current-password':'new-password'} required/>
 <button type="button" aria-label={(visible?'Masquer ':'Afficher ')+label} aria-pressed={visible} onClick={()=>set(!visible)}>{visible?<EyeOff size={16}/>:<Eye size={16}/>}</button></div></div>
}
function Credentials({create=false}:{create?:boolean}){
 const a=useAction()
 return <div className="board"><Panel title={create?'Nouveau compte':'Changer le mot de passe'} variant="chartCard">
 <form autoComplete="off" onSubmit={e=>{
  e.preventDefault()
  const form=e.currentTarget,f=new FormData(form),name=String(f.get('username')).trim().toLowerCase()
  const password=String(f.get('password')),current=String(f.get('current_password'))
  a.done('')
  if(create&&!identity.test(name))return a.fail('Identifiant invalide. Commencez par une lettre ou un chiffre.')
  const error=passwordError(password,String(f.get('confirm')))
  if(error)return a.fail(error)
  if(!create&&Array.from(current).length>128)return a.fail('Mot de passe actuel trop long.')
  if(!window.confirm(create?'Créer le compte '+name+' avec ce rôle ?':'Changer le mot de passe et révoquer toutes vos sessions ?'))return
  form.reset()
  if(create)void a.run('users',{username:name,password,role:f.get('role')},account,r=>a.done('Compte créé · '+r.username+' · '+roles[r.role]))
  else void a.run('auth/change-password',{current_password:current,new_password:password},z.null(),()=>clearSession('Mot de passe modifié. Reconnectez-vous.'))
 }}>
 {create?<><label>Identifiant<input required name="username" maxLength={32} autoComplete="off"/></label><label>Rôle<select name="role" defaultValue="observer">{roleList}</select></label></>:<Password label="Mot de passe actuel" name="current_password"/>}
 <Password label="Nouveau mot de passe" name="password"/><Password label="Confirmation" name="confirm"/>
 <Confirm label={create?'Créer le compte':'Modifier le mot de passe'} busy={a.busy}/></form><Feedback action={a}/></Panel>
 <Panel title="Politique de sécurité"><KeyRound className="green"/><p>12 à 128 caractères. Choisissez une valeur unique.</p>
 {create?<><p>Identifiant de 3 à 32 caractères minuscules, chiffres, point, tiret ou soulignement. Commencer par une lettre ou un chiffre.</p><Link to="/admin/users">Retour aux comptes →</Link></>:<p>Toutes vos sessions seront révoquées. Un refus 401 ferme aussi la session locale. Une nouvelle connexion sera nécessaire.</p>}</Panel></div>
}
function Edit({u,self}:{u:Account,self:boolean}){
 const a=useAction(),[role,set]=useState(u.role)
 function change(data:{role:string}|{active:boolean}){
  if(!confirm('Modifier '+u.username+' ? Les sessions de ce compte seront révoquées.'))return
  void a.run('users/'+u.id,data,account,r=>a.done('Compte mis à jour · '+roles[r.role]),'PATCH')
 }
 return <Panel title="Détail du compte" variant="chartCard"><Facts data={info(u)}/>
 {self?<p>Votre propre rôle et votre accès sont protégés.</p>:<>
 <p className="yellow">Toute modification révoque les sessions du compte. Le dernier administrateur actif est protégé.</p>
 <div className="actions"><select aria-label="Nouveau rôle" value={role} onChange={e=>set(e.target.value as User['role'])}>{roleList}</select>
 <button className="primary" disabled={a.busy||role===u.role} onClick={()=>change({role})}>Modifier le rôle</button>
 <button className="outline" disabled={a.busy} onClick={()=>change({active:!u.active})}>{u.active?'Désactiver':'Activer'}</button></div></>}
 <Feedback action={a}/></Panel>
}
function Users({user}:{user:User}){
 const [pages,set]=useState([0]),[id,pick]=useState(0),[term,search]=useState(''),[role,filter]=useState(''),[active,status]=useState('')
 const q=list('users?limit=11&after='+pages[pages.length-1],account)
 return <Result q={q}>{d=>{
 const page=d.items.slice(0,10),u=page.find(x=>x.id===id)
 const rows=page.filter(x=>x.username.includes(term.toLowerCase())&&(!role||x.role===role)&&(!active||String(x.active)===active))
 return <><Panel title="Répertoire" aside={<Link to="/admin/new">Créer un compte →</Link>}>
 <div className="actions"><input placeholder="Recherche sur la page" aria-label="Rechercher un compte" onChange={e=>search(e.target.value)} value={term}/>
 <select aria-label="Filtrer le rôle" value={role} onChange={e=>filter(e.target.value)}><option value="">Tous les rôles</option>{roleList}</select>
 <select aria-label="État" value={active} onChange={e=>status(e.target.value)}><option value="">Tous les états</option><option value="true">Actifs</option><option value="false">Désactivés</option></select></div>
 <Grid rows={rows} headers={['Compte','Identifiant','Rôle','État','Création','Dernière connexion']} render={x=>[identifier(x.id),<button className="outline" onClick={()=>pick(x.id)}>{x.username}</button>,roles[x.role],<Badge text={x.active?'Actif':'Désactivé'}/>,moment(x.created_at),moment(x.last_login_at)]}/>
 <Cursor pages={pages} set={set} next={d.items.length>10?page[9].id:0}/></Panel>
 {u&&<Edit key={u.id} u={u} self={u.id===user.id}/>}</>
 }}</Result>
}
function Cursor({pages,set,next}:{pages:number[],set:(v:number[])=>void,next:number}){
 return <div className="pagination"><small>Filtres sur la page {pages.length}</small>
 <button disabled={pages.length===1} onClick={()=>set(pages.slice(0,-1))}>Précédente</button>
 <button disabled={!next} onClick={()=>set([...pages,next])}>Suivante</button></div>
}
function Audit({recent=false}:{recent?:boolean}){
 const [pages,set]=useState([0]),[filter,find]=useState(''),[status,choose]=useState(''),[id,pick]=useState(0)
 const before=pages[pages.length-1]
 const q=list('audit?limit='+(recent?6:11)+(before?'&before='+before:''),audit)
 return <Panel title={recent?'Activité récente':'Journal de sécurité'} aside={recent?<Link to="/admin/audit">Journal →</Link>:<small>Ordre décroissant · heure locale</small>}>
 <Result q={q}>{d=>{
 const page=d.items.slice(0,recent?6:10),selected=page.find(x=>x.id===id)
 return <>{!recent&&<div className="actions"><input aria-label="Recherche audit" placeholder="Événement ou compte" value={filter} onChange={e=>find(e.target.value)}/>
 <select aria-label="Résultat HTTP" value={status} onChange={e=>choose(e.target.value)}><option value="">Tous les résultats</option><option value="2">Succès</option><option value="4">Refus et erreurs client</option><option value="5">Erreurs serveur</option></select></div>}
 <Grid rows={page.filter(x=>[x.event,identifier(x.actor_id),identifier(x.target_id)].join(' ').includes(filter.toLowerCase())&&String(x.status).startsWith(status))}
 headers={['Horodatage','Opération','Acteur','Cible','HTTP']} render={x=>[moment(x.at),<button className="outline" onClick={()=>pick(x.id)}>{x.event}</button>,identifier(x.actor_id),identifier(x.target_id),<b className={x.status>=400?'yellow':'green'}>{x.status}</b>]}/>
 {!recent&&<Cursor pages={pages} set={set} next={d.items.length>10?page[9].id:0}/>}
 {selected&&<Facts data={{Entrée:identifier(selected.id),Date:moment(selected.at),Action:selected.event,Acteur:identifier(selected.actor_id),Cible:identifier(selected.target_id),HTTP:selected.status}}/>}
 </>}}</Result></Panel>
}
function Retention(){
 const a=useAction(),[limit,set]=useState(100),[r,save]=useState<z.infer<typeof retention>>()
 function run(dry_run:boolean){
  if(!dry_run&&(!r?.dry_run||limit!==r.limit_per_category||!confirm('Purge définitive selon la politique serveur. Les volumes peuvent évoluer depuis la prévisualisation. Confirmer cette opération irréversible ?')))return
  save(undefined)
  void a.run('retention',{limit,dry_run},retention,save)
 }
 return <div className="board"><Panel title="Politique de rétention" variant="chartCard">
 <p>Les durées sont définies côté serveur. Valeurs par défaut configurables de 90 jours pour l’audit et 30 jours pour les charges consommées. Les durées actives ne sont pas publiées.</p>
 <p>La prévisualisation est journalisée. La purge supprime les sessions expirées et entrées anciennes éligibles et vide les charges consommées concernées.</p>
 <form onSubmit={e=>{e.preventDefault();run(true)}}><label>Limite par catégorie<input type="number" required min="1" max="1000" value={limit||''} disabled={a.busy} onChange={e=>{set(Number(e.target.value));save(undefined);a.done('')}}/></label>
 <Confirm busy={a.busy} label="Prévisualiser"/></form><Feedback action={a}/></Panel>
 <Panel title={r?r.dry_run?'Prévisualisation · sans purge':'Purge exécutée':'Impact estimé'}>
 {r&&<Facts data={{Audit:r.counts.audit,'Sessions expirées':r.counts.expired_sessions,'Charges consommées':r.counts.consumed_payloads}}/>}
 {r?.dry_run&&<button className="outline" disabled={a.busy} onClick={()=>run(false)}>Exécuter la purge</button>}
 <p className="yellow">Purge irréversible et réservée aux serveurs explicitement configurés pour l’autoriser.</p></Panel></div>
}
function Overview(){
 const q=list('users?limit=100',account)
 return <><Result q={q}>{d=>{
 const active=d.items.filter(x=>x.active).length
 return <><small>{d.items.length===100?'Périmètre limité aux 100 premiers comptes':'Ensemble des comptes'}</small>
 <Stats rows={[[ 'Comptes',d.items.length,'Périmètre affiché'],['Actifs',active,'Accès ouvert'],['Désactivés',d.items.length-active,'Accès suspendu'],['Administrateurs',d.items.filter(x=>x.role==='admin').length,'Tous états']]}/>
 <div className="board"><Panel title="Répartition des rôles" variant="chartCard">{Object.entries(roles).map(([k,v])=>{
 const n=d.items.filter(x=>x.role===k).length
 return <div key={k} className="roleMeter"><div className="line">{v}<b>{n}</b></div><meter value={n} max={d.items.length||1}/></div>})}</Panel>
 <Panel title="Disponibilité et protection"><Status ready={false}/><Status/><p>Sessions en mémoire · décisions SOAR distinctes</p><Link to="/system-health">État technique →</Link><p><Link to="/admin/retention">Prévisualiser la rétention →</Link></p></Panel></div></>}}</Result><Audit recent/></>
}
function Matrix(){
 return <Panel title="Permissions serveur · lecture seule"><Grid headers={['Fonction','Administrateur','Analyste SOC','Observateur']} rows={[
 ['Profil, mot de passe et indicateurs généraux','Oui','Oui','Oui'],['Alertes, opérations et ingestion API','Oui','Oui','Non'],['Cloud, collecte et évaluation','Oui','Oui','Non'],['Étalonnage et associations vérifiées','Oui','Non','Non'],['Incidents, demande et simulation approuvée','Tous','Créés ou attribués','Non'],['Attribution, clôture et réouverture','Oui','Non','Non'],['Décision SOAR','Compte distinct','Non','Non'],['Exports SOC et Cloud','Oui','Oui','Non'],['Comptes, audit et rétention','Oui','Non','Non']
 ]} render={x=>x}/><p>Le serveur vérifie les autorisations, la version du dossier et les preuves à chaque décision applicable.</p></Panel>
}
function Profile(){
 const q=useRead('auth/me',account)
 return <Result q={q}>{u=><div className="board"><Panel title="Mon compte" variant="chartCard"><Facts data={info(u)}/></Panel>
 <Panel title="Session"><ShieldCheck className="green"/><p>Identité vérifiée par le serveur. Un rechargement complet impose une reconnexion.</p><Link to="/account/security">Modifier mon mot de passe →</Link></Panel></div>}</Result>
}
export default function Office({user}:{user:User}){
 const path=useLocation().pathname
 const links=path.startsWith('/admin')?adminLinks:path.startsWith('/account')?profileLinks:reportLinks
 const views:Record<string,ReactNode>={'/admin':<Overview/>,'/admin/users':<Users user={user}/>,'/admin/new':<Credentials create/>,'/admin/permissions':<Matrix/>,'/admin/audit':<Audit/>,'/admin/retention':<Retention/>,'/account':<Profile/>,'/account/security':<Credentials/>,'/reports':<Reports/>,'/system-health':<Health/>}
 return <Page title={path==='/admin'?'Administration':links.find(([k])=>k===path)?.[1]??'Compte'} links={links} subtitle={links===adminLinks?'Administration · accès restreint':links===profileLinks?'Compte personnel · sécurité':'Supervision · services et restitution'}>
 <div className="office stack">{views[path]}</div></Page>
}

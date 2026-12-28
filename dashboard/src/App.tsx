import {type ReactNode,lazy,Suspense,useEffect,useRef,useState} from 'react'
import {Link,NavLink,Navigate,Route,Routes,useLocation} from 'react-router'
import {LayoutDashboard,ChartNoAxesCombined,ScanSearch,Crosshair,PanelLeft,Menu,LogOut,Bell,ChevronDown,X,Cloud,BriefcaseBusiness,Settings,ShieldCheck,Workflow,FileChartColumn,UsersRound,Search} from 'lucide-react'
import {cache,clearSession,logout,me,roles,type User} from './services/api'
import {Brand,Status,isolated,demo} from './components/ui'
import {Login} from './pages/Login'
import {Unread,SoarInbox} from './components/SoarInbox'
const Dashboard=lazy(()=>import('./pages/Dashboard').then(m=>({default:m.Dashboard})))
const Mitre=lazy(()=>import('./pages/Dashboard').then(m=>({default:m.Mitre})))
import {Detections,Details} from './pages/Detections'

const Office=lazy(()=>import('./pages/Office'))
const CloudHome=lazy(()=>import('./pages/Cloud').then(m=>({default:m.CloudHome})))
const Assets=lazy(()=>import('./pages/Cloud').then(m=>({default:m.Assets})))
const AssetDetail=lazy(()=>import('./pages/Cloud').then(m=>({default:m.AssetDetail})))
const Collection=lazy(()=>import('./pages/Collection').then(m=>({default:m.Collection})))
const Imports=lazy(()=>import('./pages/Collection').then(m=>({default:m.Imports})))
const Sources=lazy(()=>import('./pages/Collection').then(m=>({default:m.Sources})))
const Behavior=lazy(()=>import('./pages/Behavior').then(m=>({default:m.Behavior})))
const Intelligence=lazy(()=>import('./pages/Intelligence'))
const IncidentOverview=lazy(()=>import('./pages/Incidents').then(m=>({default:m.IncidentOverview})))
const IncidentList=lazy(()=>import('./pages/Incidents').then(m=>({default:m.IncidentList})))
const CreateIncident=lazy(()=>import('./pages/Incidents').then(m=>({default:m.CreateIncident})))
const IncidentDetail=lazy(()=>import('./pages/Investigation').then(m=>({default:m.IncidentDetail})))
const Playbooks=lazy(()=>import('./pages/Response').then(m=>({default:m.Playbooks})))
const Responses=lazy(()=>import('./pages/Response').then(m=>({default:m.Responses})))

const menu=[['/','SOC Overview',LayoutDashboard],['/analytics','Threat Analytics',ChartNoAxesCombined],['/detections','Detections',ScanSearch],['/mitre','MITRE ATT&CK',Crosshair]] as const
export function App(){
 const [user,set]=useState<User|null>(null),[notice,msg]=useState('')
 useEffect(()=>{
  function end(e:Event){set(null);msg((e as CustomEvent).detail)}
  window.addEventListener('session-ended',end)
  return ()=>window.removeEventListener('session-ended',end)
 },[])
 useEffect(()=>{
  if(!user)return
  let active=true
  async function check(){
   if(document.hidden)return
   try{const u=await me();if(active&&(u.id!==user!.id||u.role!==user!.role)){cache.clear();set(u)}}
   catch{if(active)clearSession('Session non vérifiable. Reconnectez-vous.')}
  }
  const t=setInterval(check,60000)
  window.addEventListener('focus',check)
  return ()=>{active=false;clearInterval(t);window.removeEventListener('focus',check)}
 },[user])
 if(!user)return <Routes><Route path="/login" element={<Login notice={notice} onLogin={u=>{msg('');set(u)}}/>}/><Route path="*" element={<Navigate to="/login" replace/>}/></Routes>
 return <PageShell key={user.id+user.role} user={user}/>
}
function TopBar({children}:{children:ReactNode}){
 return <header>{children}</header>
}
function PageShell({user}:{user:User}){
 const op=user.role!=='observer',admin=user.role==='admin'
 const [compact,fold]=useState(true),[open,show]=useState(false),[leaving,leave]=useState(false)
 const dialog=useRef<HTMLDialogElement>(null)
 const [profile,mode]=useState(false)
 const location=useLocation()
 useEffect(()=>{show(false);window.scrollTo(0,0)},[location])
 const tools=[...(op?[['/reports','Reports',FileChartColumn],['/system-health','System Health',ShieldCheck]]:[]),...(admin?[['/admin','Users & Roles',UsersRound]]:[]),['/account','My Profile',Settings]] as [string,string,typeof Cloud][]
 return <div className={'shell '+(compact?'compact ':'')+(open?'open':'')} onKeyDown={e=>{if(e.key==='Escape')show(false)}}>
 <a href="#content" className="skip">Aller au contenu</a>
 {open&&<button className="shade" aria-label="Fermer le menu" onClick={()=>show(false)}/>}
 <aside><Link to="/" aria-label="CloudSentinel"><Brand/></Link><button className="mobile close" aria-label="Fermer" onClick={()=>show(false)}><X/></button>
 <nav aria-label="Navigation principale"><h3>Supervision</h3>{menu.map(([path,name,Icon])=><NavLink key={path} data-tip={name} title={name} aria-label={name} to={path}><Icon size={18}/><span>{name}</span></NavLink>)}
 {op&&<>{([['/intelligence','Threat Intelligence',Workflow],['/cloud','Cloud Security',Cloud],['/response','Incident Management',BriefcaseBusiness],['/playbooks','SOAR',Workflow]] as const).map(([path,name,Icon])=><NavLink key={path} to={path} title={name} aria-label={name} data-tip={name}
 className={({isActive})=>'opsLink '+(isActive||path==='/response'&&location.pathname.startsWith('/incidents')||path==='/playbooks'&&['/approvals','/simulations'].includes(location.pathname)?'active':'')}><Icon size={18}/><span>{name}</span></NavLink>)}</>}
 {tools.map(([path,name,Icon])=><NavLink key={path} to={path} data-tip={name} title={name} aria-label={name}><Icon size={18}/><span>{name}</span></NavLink>)}</nav>
 <div className="sidefoot"><ShieldCheck size={18}/><span>{isolated?'Validation · Base isolée':'Environnement local'}</span></div></aside>
 <div className="body"><TopBar><button className="desktop" aria-label={compact?'Développer la navigation':'Replier la navigation'} aria-expanded={!compact} onClick={()=>fold(!compact)}><PanelLeft size={20}/></button>
 <button className="mobile" aria-label="Ouvrir la navigation" onClick={()=>show(true)}><Menu/></button>
 <span className="crumb">{menu.find(([p])=>location.pathname===p)?.[1]??'Détail'}</span>
 <div id="toolbar"/>
 <div className="grow"/><Link className="searchJump" to="/detections" aria-label="Rechercher une détection" title="Rechercher une détection"><span>Rechercher…</span><Search size={18}/></Link>{isolated&&<small className="yellow">{demo?'DÉMO · laboratoire':'Base isolée'}</small>}<div className="headstatus"><Status/></div>
 <button aria-label="Notifications" onClick={()=>{mode(false);dialog.current?.showModal()}}><Bell size={19}/>{admin&&<Unread/>}</button>
 <button className="profile" aria-label="Profil" onClick={()=>{mode(true);dialog.current?.showModal()}}><span className="avatar">{user.username.slice(0,2).toUpperCase()}</span><span>{user.username}<small>{roles[user.role]}</small></span><ChevronDown size={15}/></button>
 <button aria-label="Déconnexion" title="Déconnexion" disabled={leaving} onClick={()=>{leave(true);void logout()}}><LogOut size={18}/></button></TopBar>
 <dialog ref={dialog}><button className="close" onClick={()=>dialog.current?.close()} aria-label="Fermer"><X/></button>
 {admin&&!profile&&<SoarInbox close={()=>dialog.current?.close()}/>}
 {profile?<><h2>Profil</h2><Link className="primary" to="/account" onClick={()=>dialog.current?.close()}>My Profile</Link><p>{user.username} · {roles[user.role]}</p><p>Une nouvelle connexion est nécessaire après rechargement.</p></>:<><h2>Notifications de service</h2><Status ready={false}/><Status/><p>État des dernières sondes. Les erreurs de données sont affichées sur chaque panneau.</p></>}</dialog>
 <main id="content"><Suspense fallback={<div className="skeleton" aria-label="Chargement"/>}><Routes>
 <Route path="/" element={<Dashboard op={op}/>}/><Route path="/analytics" element={<Dashboard analytics op={op}/>}/>
 <Route path="/mitre" element={<Mitre op={op}/>}/><Route path="/detections" element={<Detections op={op}/>}/>
 {['/account','/account/security',...(admin?['/admin','/admin/users','/admin/new','/admin/audit','/admin/retention','/admin/permissions']:[]),...(op?['/reports','/system-health']:[])].map(path=><Route key={path} path={path} element={<Office key={path} user={user}/>}/>)}
 {op&&<>
 <Route path="/detections/:id" element={<Details/>}/>
 <Route path="/intelligence" element={<Intelligence admin={admin}/>}/>
 <Route path="/cloud" element={<CloudHome/>}/><Route path="/cloud/assets" element={<Assets/>}/><Route path="/cloud/assets/:id" element={<AssetDetail/>}/>
 <Route path="/cloud/posture" element={<CloudHome postureOnly admin={admin}/>}/><Route path="/cloud/collections" element={<Collection/>}/>
 <Route path="/cloud/sources" element={<Sources/>}/><Route path="/cloud/imports" element={<Imports/>}/><Route path="/cloud/behavior" element={<Behavior admin={admin}/>}/>
 <Route path="/response" element={<IncidentOverview admin={admin}/>}/><Route path="/incidents" element={<IncidentList/>}/>
 <Route path="/incidents/new" element={<CreateIncident/>}/><Route path="/incidents/:id" element={<IncidentDetail user={user}/>}/>
 <Route path="/playbooks" element={<Playbooks/>}/><Route path="/approvals" element={<Responses user={user}/>}/><Route path="/simulations" element={<Responses simulate user={user}/>}/>
 </>}
 <Route path="*" element={<Navigate to="/" replace/>}/></Routes></Suspense></main></div></div>
}

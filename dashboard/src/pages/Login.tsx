import {useRef,useState,type FormEvent} from 'react'
import {ArrowRight,Eye,EyeOff,LockKeyhole,UserRound,ShieldCheck,LoaderCircle,CircleAlert,RefreshCw} from 'lucide-react'
import {useQuery} from '@tanstack/react-query'
import {Brand,isolated,demo} from '../components/ui'
import {ApiError,login,request,type User} from '../services/api'
import {health} from '../services/contracts'
import './login.css'

export function loginMessage(error:unknown){
 const code=error instanceof ApiError?error.status:-1
 if(code===401||code===403)return 'Identifiants incorrects ou accès non autorisé.'
 if(code===429)return 'Trop de tentatives. Patientez avant de réessayer.'
 if(code===0)return 'Connexion interrompue. Vérifiez votre réseau et réessayez.'
 if(code>=500)return 'Service de connexion indisponible. Réessayez dans quelques instants.'
 if(code===422)return 'Vérifiez les champs du formulaire.'
 return 'Impossible de vous connecter. Veuillez réessayer.'
}
function useProbe(path:string){
 return useQuery({queryKey:['login-health',path],queryFn:({signal})=>request(path,health,{signal}),
  networkMode:'always',refetchInterval:30000,refetchOnWindowFocus:true,staleTime:0})
}
function Availability(){
 const api=useProbe('/health/live'),services=useProbe('/health/ready')
 const degraded=api.data?.status==='healthy'&&!api.isError&&services.error instanceof ApiError&&services.error.status===503
 const checking=api.isFetching||services.isFetching
 return <footer>
  <div aria-live="polite" aria-atomic="true">
   {([api,services] as const).map((probe,i)=>{
    const pending=probe.isFetching||probe.isPending
    const ok=!probe.isError&&probe.data?.status===(i?'ready':'healthy')
    const partial=i===1&&degraded
    return <span key={i} className={'status '+(pending?'muted':ok?'green':partial?'yellow':'red')}>
     <i/>{i?'Services':'API'} {pending?'en vérification':ok?(i?'prêts':'active'):partial?'dégradés':i?'indisponibles':'indisponible'}
    </span>
   })}
  </div>
  <button type="button" aria-label="Vérifier les services" title="Vérifier les services" disabled={checking}
   onClick={()=>{void api.refetch();void services.refetch()}}><RefreshCw size={14}/></button>
 </footer>
}
function Radar(){
 return <div className="radar" aria-hidden="true">
  <svg viewBox="0 0 500 500" fill="none">
   <g stroke="currentColor">
    {[53,96,139,183,224,244].map((r,i)=><circle key={r} cx="250" cy="250" r={r} opacity={i===4?.54:.24} strokeDasharray={i===2?'3 5':undefined}/>)}
    {Array.from({length:120},(_,i)=><path key={i} transform={'rotate('+i*3+' 250 250)'} opacity={i%5===0?.72:.35} d={i%5===0?'M250 6v13':'M250 6v5'}/>)}
    {Array.from({length:8},(_,i)=><path key={i} transform={'rotate('+i*45+' 250 250)'} opacity=".22" d="M250 26v167"/>)}
   </g>
  </svg>
  <div className="sweep"/><img alt="" src="/sentinel.svg"/>
  {[[22,28],[75,34],[38,72],[82,62],[12,54],[58,15],[61,85],[39,38]].map(([left,top])=><i key={left} style={{left:left+'%',top:top+'%'}}/>)}
 </div>
}
export function Login({onLogin,notice}:{onLogin:(u:User)=>void,notice:string}){
 const [busy,setBusy]=useState(false),[visible,toggle]=useState(false),[error,setError]=useState('')
 const [missing,mark]=useState({username:false,password:false})
 const lock=useRef(false)
 async function submit(e:FormEvent<HTMLFormElement>){
  e.preventDefault()
  if(lock.current)return
  const f=e.currentTarget
  const account=f.elements.namedItem('username') as HTMLInputElement
  const password=f.elements.namedItem('password') as HTMLInputElement
  const empty={username:!account.value.trim(),password:!password.value}
  mark(empty)
  if(empty.username||empty.password){
   setError('')
   ;(empty.username?account:password).focus()
   return
  }
  lock.current=true
  setBusy(true);setError('')
  const pending=login(account.value.trim(),password.value)
  password.value='';toggle(false)
  try{
   const user=await pending
   const page=f.closest('main')
   if(page?.animate&&!window.matchMedia('(prefers-reduced-motion: reduce)').matches){
    await page.animate([{opacity:1},{opacity:0}],{duration:145,fill:'forwards'}).finished.catch(()=>{})
   }
   onLogin(user)
  }catch(e){setError(loginMessage(e))}
  finally{lock.current=false;setBusy(false)}
 }
 return <main className="login"><section className="hero"><Brand/><Radar/>
 <div className="heroText"><h1>Supervision des menaces<br/><em>et sécurité Cloud.</em></h1>
 <p>Détecter. Analyser. Investiguer. Protéger.</p></div></section>
 <section className="access"><form noValidate onSubmit={submit} aria-labelledby="login-title" aria-busy={busy}>
 <div className="loginLabel">CENTRE DE SUPERVISION</div><h1 id="login-title">Connexion</h1>
 <p>Accédez à votre espace de supervision.</p>
 {isolated&&<p className="yellow">{demo?'Démonstration · base éphémère':'Validation · Base isolée'}</p>}
 <label htmlFor="login-user">Identifiant</label>
 <div className="input"><UserRound size={18}/><input id="login-user" name="username" placeholder="Votre identifiant" required autoComplete="username" readOnly={busy}
 aria-invalid={missing.username} aria-describedby={missing.username?'user-error':undefined} onInput={()=>mark(m=>({...m,username:false}))}/></div>
 {missing.username&&<small id="user-error" role="alert">Saisissez votre identifiant.</small>}
 <label htmlFor="login-password">Mot de passe</label>
 <div className="input"><LockKeyhole size={18}/><input id="login-password" name="password" type={visible?'text':'password'} placeholder="Votre mot de passe" autoComplete="current-password" required readOnly={busy}
 aria-invalid={missing.password} aria-describedby={missing.password?'password-error':undefined} onInput={()=>mark(m=>({...m,password:false}))}/>
 <button type="button" disabled={busy} aria-label={visible?'Masquer le mot de passe':'Afficher le mot de passe'} onClick={()=>toggle(!visible)}>{visible?<EyeOff size={18}/>:<Eye size={18}/>}</button></div>
 {missing.password&&<small id="password-error" role="alert">Saisissez votre mot de passe.</small>}
 {!busy&&(error||notice)&&<p className="error" role="alert"><CircleAlert size={17}/>{error||notice}</p>}
 <button type="submit" className="primary" disabled={busy} aria-live="polite">{busy?<><LoaderCircle size={18}/>Connexion en cours…</>:<>Se connecter <ArrowRight size={18}/></>}</button>
 <div className="flex items-center gap-2 muted text-xs"><ShieldCheck size={16}/>Accès réservé aux utilisateurs autorisés</div>
 </form><Availability/></section></main>
}

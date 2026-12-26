import {z} from 'zod'
import {QueryClient,useQuery} from '@tanstack/react-query'

export const cache=new QueryClient({defaultOptions:{queries:{retry:false, staleTime:30000,refetchOnWindowFocus:false,gcTime:120000}}})
const messages:Record<number,string>={
  401:'Identifiants incorrects ou session expirée.',403:'Droits insuffisants.',404:'Ressource introuvable.',
  422:'Paramètres invalides. Vérifiez les champs.',429:'Trop de requêtes. Patientez avant de réessayer.',
  503:'Service indisponible.',502:'Service amont inaccessible.'}
export class ApiError extends Error {
  constructor(public status:number){super(messages[status]??(status===0?'Connexion interrompue.':status===-1?'Réponse incompatible.':'Erreur du serveur.'))}
}
export const member=z.object({id:z.number(),username:z.string(),role:z.enum(['admin','analyst','observer'])})
export type User=z.infer<typeof member>
export const roles={admin:'Administrateur',analyst:'Analyste SOC',observer:'Observateur'}
const credentials=z.object({access_token:z.string().regex(/^[\w-]{43}$/),token_type:z.literal('bearer'),expires_in:z.number().positive()})
let token='',timer:number|undefined
export function clearSession(reason=''){
 token=''
 window.clearTimeout(timer)
 cache.clear()
 window.dispatchEvent(new CustomEvent('session-ended',{detail:reason}))
}
export async function request<T>(url:string,schema:z.ZodType<T>,options:RequestInit={},csv=false):Promise<T>{
 if(!/^\/(api|health)\//.test(url)) throw new ApiError(-1)
 const timeout=url==='/api/cloud/audits/run'?240000:url==='/api/cloud/collect/moto'||url==='/api/detections/advanced/ml'?75000:18000
 const current=token
 let res:Response
 try{
  res=await fetch(url,{...options,cache:'no-store',credentials:'omit',redirect:'error',
   signal:options.signal?AbortSignal.any([options.signal,AbortSignal.timeout(timeout)]):AbortSignal.timeout(timeout),
   headers:{...(options.body?{'Content-Type':'application/json'}:{}),...(current?{Authorization:'Bearer '+current}:{})}})
 }catch{throw new ApiError(0)}
 if(current!==token) throw new ApiError(401)
 if(res.status===401 && current)clearSession(url==='/api/auth/change-password'?'Mot de passe actuel refusé ou session expirée. Reconnectez-vous.':'Session expirée ou révoquée. Reconnectez-vous.')
 if(!res.ok)throw new ApiError(res.status)
 if(csv&&!res.headers.get('content-type')?.startsWith('text/csv'))throw new ApiError(-1)
 const result=schema.safeParse(res.status===204?null:csv?await res.text():await res.json().catch(()=>undefined))
 if(current!==token)throw new ApiError(401)
 if(!result.success)throw new ApiError(-1)
 return result.data
}
export const me=()=>request('/api/auth/me',member)
export async function login(username:string,password:string){
 cache.clear()
 const response=await request('/api/auth/login',credentials,{method:'POST',body:JSON.stringify({username:username.trim().toLowerCase(),password})})
 token=response.access_token
 timer=window.setTimeout(()=>clearSession('Session expirée. Reconnectez-vous.'),response.expires_in*1000)
 try{return await me()}catch(err){await logout();throw err}
}
export async function logout(){
 const previous=token
 let notice=''
 try{if(previous)await request('/api/auth/logout',z.null(),{method:'POST'})}
 catch{notice='Session locale fermée. Révocation distante non confirmée.'}
 finally{if(previous===token)clearSession(notice)}
}
export function useApi<T>(path:string,schema:z.ZodType<T>,enabled=true){
 return useQuery({queryKey:[path],enabled,queryFn:({signal})=>request(path,schema,{signal})})
}
export function params(values:Record<string,string|number>){
 return new URLSearchParams(Object.entries(values).filter(([,v])=>v!=='').map(([k,v])=>[k,String(v)])).toString()
}

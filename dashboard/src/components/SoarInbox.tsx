import {useState} from 'react'
import {Link} from 'react-router'
import {useQuery} from '@tanstack/react-query'
import {z} from 'zod'
import {request} from '../services/api'
import {num,str,useAction} from '../services/ops'
import {date} from '../services/contracts'
import {Badge,Panel,Result,demo} from './ui'
import {Feedback} from './Operations'
import './soar.css'

const inbox=z.object({unread:num,total:num,items:z.array(z.object({
 id:str,title:str,severity:str,status:str,created_at:str,seen:z.boolean(),
 triage:z.object({score:num,base:num,ti_bonus:num,ml_bonus:num,events:num,books:z.array(str)}).nullable()
}))})
const review=z.object({examined:num,created:num,duplicates:num})
function useInbox(offset=0){
 return useQuery({queryKey:['soar-inbox',offset],refetchInterval:60000,
 queryFn:({signal})=>request('/api/soar/inbox?offset='+offset,inbox,{signal})})
}
export function Unread(){
 const q=useInbox()
 return q.data?.unread?<b className="soarCount">{q.data.unread}</b>:null
}
export function SoarInbox({close}:{close?:()=>void}){
 const [offset,set]=useState(0),q=useInbox(offset),a=useAction()
 const [summary,show]=useState('')
 return <Panel title="Notifications administrateur" aside={!close&&!demo&&
 <button className="outline" disabled={a.busy} onClick={()=>{
 if(window.confirm('Évaluer les détections ouvertes et créer les dossiers éligibles ? Aucune réponse ne sera exécutée.'))
 void a.run('soar/review',undefined,review,r=>{set(0);show(r.examined+' examinées · '+r.created+' créations · '+r.duplicates+' déjà liées')})
 }}>Réévaluer les détections</button>}>
 <Feedback action={a}/>{summary&&<p>{summary}</p>}
 <Result q={q}>{r=><>
 <p className="soarCaption">{r.unread} non lues · {r.total} incidents · Simulation uniquement</p>
 <div className="soarFeed">{r.items.map(i=><article key={i.id} className={i.seen?'seen':''}>
 <div><Link to={'/incidents/'+i.id} onClick={close}>{i.title}</Link>
 <div className="soarMeta"><Badge text={i.severity}/><span>{i.status}</span><span>{date(i.created_at)}</span></div>
 {i.triage&&<><p>Automatique · priorité {i.triage.score}/100 · base {i.triage.base} + ML {i.triage.ml_bonus} + TI {i.triage.ti_bonus}</p>
 <small>{i.triage.events} événement(s) · {i.triage.books.join(' · ')}</small></>}
 </div>
 <button className="outline" disabled={a.busy} onClick={()=>void a.run('soar/inbox/'+i.id,{seen:!i.seen},z.object({seen:z.boolean()}),()=>{})}>{i.seen?'Marquer non lue':'Marquer lue'}</button>
 </article>)}</div>
 {r.total>10&&<div className="soarMeta"><button disabled={!offset} onClick={()=>set(offset-10)}>Précédent</button>
 {offset/10+1} / {Math.ceil(r.total/10)}
 <button disabled={offset+10>=r.total} onClick={()=>set(offset+10)}>Suivant</button></div>}
 </>}</Result>
 </Panel>
}

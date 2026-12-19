import {availability} from '../services/availability'
import {type ReactNode} from 'react'
import type {UseQueryResult} from '@tanstack/react-query'
import {Activity,AlertTriangle,Database,RefreshCw} from 'lucide-react'
import {health} from '../services/contracts'
import {useApi} from '../services/api'
declare const __DEMO__:boolean
// Un serveur Vite déjà ouvert peut encore servir les anciennes définitions.
export const demo=typeof __DEMO__!=='undefined' && __DEMO__===true
declare const __ISOLATED__:boolean
export const isolated=demo || (typeof __ISOLATED__!=='undefined' && __ISOLATED__===true)
export function Brand(){return <div className="brand"><img src="/sentinel.svg" alt=""/><span>Cloud<b>Sentinel</b></span></div>}
export function Status({ready=true}:{ready?:boolean}){
 const q=useApi(ready?'/health/ready':'/health/live',health)
 const tone=availability(q,ready?'ready':'healthy')
 const label=tone==='muted'?'…':tone==='green'?(ready?'prêts':'active'):(ready?'indisponibles':'indisponible')
 return <span className={'status '+tone}><i/>{ready?'Services':'API'} {label}</span>
}
export function Empty({children='Aucune donnée disponible'}:{children?:ReactNode}){return <p className="empty"><Database size={17}/>{children}</p>}
export function Result<T>({q,children}:{q:UseQueryResult<T>,children:(value:T)=>ReactNode}){
 if(q.isPending)return <LoadingState/>
 if(q.isError)return <div role="alert" className="error"><AlertTriangle size={16}/>{q.error.message}<button aria-label="Réessayer" onClick={()=>void q.refetch()}><RefreshCw size={15}/></button></div>
 return children(q.data)
}
export function Panel({title,aside,children,wide=false,variant=''}:{title:string,aside?:ReactNode,children:ReactNode,wide?:boolean,variant?:string}){
 return <section className={'panel '+variant+(wide?' wide':'')}><div className="flex items-center justify-between gap-2 flex-wrap"><h2>{title}</h2>{aside}</div>{children}</section>
}
export function Kpi({title,value,hint,icon:Icon=Activity,color='cyan'}:{title:string,value:ReactNode,hint:ReactNode,icon?:typeof Activity,color?:string}){
 return <section className="panel kpi"><div className="flex justify-between items-center gap-2"><span>{title}</span><div className={'symbol '+color}><Icon size={19}/></div></div><strong>{value}</strong><small>{hint}</small></section>
}
export function Badge({text}:{text:string}){return <span className={'badge '+({critical:'red',high:'orange',medium:'yellow',low:'green',ok:'green',error:'red',partial:'orange'}[text]??'cyan')}>{text}</span>}

export function LoadingState(){return <div aria-label="Chargement" aria-busy="true" className="skeleton"/>}
export function SectionHeader({title,subtitle,children}:{title:string,subtitle:ReactNode,children?:ReactNode}){
 return <div className="socHeading"><div><h1>{title}</h1><p>{subtitle}</p></div>{children}</div>
}
type CardProps=Parameters<typeof Panel>[0]
export function ChartCard(props:CardProps){return <Panel {...props} variant="chartCard"/>}
export function TableCard(props:CardProps){return <Panel {...props} variant="tableCard"/>}
export function ActivityCard(props:CardProps){return <Panel {...props} variant="activityCard"/>}
export function FilterBar(props:CardProps){return <Panel {...props} variant="filterBar"/>}
export {Kpi as KpiCard,Panel as PanelCard,Badge as StatusBadge,Badge as SeverityBadge,Empty as EmptyState}

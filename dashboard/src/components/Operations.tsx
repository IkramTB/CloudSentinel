import {type ReactNode,useState,useEffect} from 'react'
import {NavLink,useLocation} from 'react-router'
import {Activity,RefreshCw,ChevronLeft,ChevronRight,ShieldCheck,Database,Layers} from 'lucide-react'
import {cache} from '../services/api'
import {clean,type useAction} from '../services/ops'
import {Empty,Kpi,SectionHeader,isolated} from './ui'
import './operations.css'

const cloud=[['/cloud','Overview'],['/cloud/assets','Assets'],['/cloud/posture','Posture'],['/cloud/collections','Collectes'],['/cloud/sources','Sources'],['/cloud/imports','Imports'],['/cloud/behavior','Behavioral Analytics']]
const cases=[['/response','Overview'],['/incidents','Incidents'],['/playbooks','Playbooks'],['/approvals','Approvals'],['/simulations','Simulations']]
export function Page({title,subtitle,children,links}:{links?:string[][],title:string,subtitle:string,children:ReactNode}){
 const {pathname}=useLocation()
 const group=links??(pathname.startsWith('/cloud')?cloud:cases)
 return <div className="workspace ops">
  <SectionHeader title={title} subtitle={subtitle}><button className="outline" onClick={()=>void cache.invalidateQueries()}><RefreshCw size={15}/> Actualiser</button></SectionHeader>
  <div role="navigation" className="subnav" aria-label="Sections">{group.map(([path,name])=><NavLink key={path} end={!!links||name==='Overview'} to={path}>{name}</NavLink>)}{isolated&&<small>Recette isolée · données de laboratoire et synthétiques</small>}</div>
  {children}
 </div>
}
export function Stats({rows}:{rows:[string,ReactNode,string][]}){
 return <div className="strip">{rows.map(([title,value,hint],i)=><Kpi key={title} title={title} value={value??'—'} hint={hint} icon={[Layers,Activity,ShieldCheck,Database][i%4]}/>)}</div>
}
export function Facts({data}:{data:Record<string,ReactNode>}){
 return <dl>{Object.entries(data).map(([k,v])=><div className="line" key={k}><dt>{k}</dt><dd>{v??'Indéterminé'}</dd></div>)}</dl>
}
export function Evidence({value,title='Détails des preuves'}:{value:unknown,title?:string}){
 return <details><summary>{title}</summary><pre>{clean(value)}</pre></details>
}
export function Grid<T>({rows,headers,render}:{rows:T[],headers:string[],render:(x:T)=>ReactNode[]}){
 return rows.length?<div className="scroll"><table><thead><tr>{headers.map(h=><th key={h}>{h}</th>)}</tr></thead>
 <tbody>{rows.map((x,i)=><tr key={i}>{render(x).map((cell,j)=><td key={j}>{cell??'—'}</td>)}</tr>)}</tbody></table></div>:<Empty/>
}
export function Pager({offset,set,more,size=10}:{offset:number,set:(v:number)=>void,more:boolean,size?:number}){
 return <div className="pagination"><small>Page {1+offset/size}</small><button aria-label="Précédente" disabled={!offset} onClick={()=>set(offset-size)}><ChevronLeft/></button><button aria-label="Suivante" disabled={!more} onClick={()=>set(offset+size)}><ChevronRight/></button></div>
}
export function Feedback({action:a}:{action:ReturnType<typeof useAction>}){
 return a.busy?<p role="status">Traitement en cours…</p>:a.error?<p role="alert" className="error">{a.error}</p>:a.result?<p role="status" className="green">{a.result}</p>:null
}
export function Confirm({label,busy,disabled=false}:{label:string,busy:boolean,disabled?:boolean}){
 return <button type="submit" className="primary" disabled={disabled||busy}>{busy?'Traitement…':label}</button>
}
export function useClock(){
 const [now,tick]=useState(Date.now)
 useEffect(()=>{const t=setInterval(()=>tick(Date.now()),1000);return ()=>clearInterval(t)},[])
 return now
}

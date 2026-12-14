import {Crosshair} from 'lucide-react'
import {EmptyState} from './ui'

type Bucket={start:string,counts:Record<string,number>}
export function TechniqueMatrix({techniques,buckets,select}:{techniques:string[],buckets:Bucket[],select:(value:string)=>void}){
 if(!techniques.length||!buckets.length)return <EmptyState>Aucune association sur cette période</EmptyState>
 const peak=Math.max(1,...buckets.flatMap(b=>techniques.map(t=>b.counts[t]??0)))
 const label=(start:string)=>new Date(start).toLocaleString('fr-FR',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',timeZone:'UTC'})
 return <div className="heat">
  {techniques.map(t=><div key={t} className="heatRow">
   <button className="cyan" onClick={()=>select(t)}><Crosshair size={14}/>{t}</button>
   <div>{buckets.map(b=>{
    const value=b.counts[t]??0
    const info=t+' · '+label(b.start)+' UTC · '+value+' associations'
    return <span role="img" key={b.start} aria-label={info} title={info} style={{background:value?'rgba(45,212,191,'+(.24+.76*value/peak)+')':undefined}}/>
   })}</div>
   <b>{buckets.reduce((sum,b)=>sum+(b.counts[t]??0),0)}</b>
  </div>)}
  <div className="between"><small>{label(buckets[0].start)}</small><small>UTC · Début des intervalles</small><small>{label(buckets[buckets.length-1].start)}</small></div>
 </div>
}

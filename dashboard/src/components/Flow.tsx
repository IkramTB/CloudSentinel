import {useState} from 'react'
import {Cloud, Database, Monitor, Server, Cpu, Layers, ChartNetwork, Network} from 'lucide-react'
import {Status} from './ui'

const nodes=[
 [36,132,Monitor,'Agent Windows','Collecte des événements Windows par l’agent Wazuh.'],
 [153,132,Server,'Manager','Analyse des événements et production des alertes.'],
 [273,132,Layers,'Indexer','Indexation des alertes Wazuh consultées par le backend.'],
 [540,230,Cloud,'Sources Cloud','Inventaires et observations Cloud, simulations comprises.'],
 [405,179,Network,'CloudSentinel','API FastAPI • orchestration des lectures et des analyses.'],
 [540,128,Cpu,'Détection','Moteur de détection et de corrélation des événements.'],
 [672,75,Database,'SQLite','Stockage local des détections et des observations.'],
 [540,25,ChartNetwork,'SOC','Restitution des indicateurs selon les permissions.']
] as const
const connections=[
 'M36 132 Q92 96 153 132','M153 132 Q216 170 273 132',
 'M273 132 C320 132 340 179 405 179','M273 132 C320 132 339 79 405 79',
 'M405 179 C472 179 472 128 540 128','M540 128 Q646 144 672 75',
 'M405 179 C494 179 506 196 540 230','M405 79 Q505 80 540 25'
]
export function Flow(){
 const [focus,set]=useState<number|null>(null)
 return <section className="panel flow">
  <div className="between"><h2><Network size={17}/>Flux de sécurité</h2><Status ready={false}/></div>
  <div className="map">
   <svg role="img" aria-label="Architecture logique des flux de sécurité" viewBox="0 0 720 280" preserveAspectRatio="none">
    <defs>
     <linearGradient id="wire" gradientUnits="userSpaceOnUse" x1="50" x2="675"><stop stopColor="var(--primary)" stopOpacity=".45"/><stop offset=".52" stopColor="var(--accent)"/><stop offset="1" stopColor="var(--primary)" stopOpacity=".48"/></linearGradient>
     <filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3"/></filter>
     <radialGradient id="hub"><stop stopColor="var(--primary)" stopOpacity=".33"/><stop offset="1" stopColor="var(--primary)" stopOpacity="0"/></radialGradient>
    </defs>
    <g fill="none" stroke="#62d9cf" strokeWidth=".65" opacity=".08">
     {Array.from({length:20},(_,i)=><path key={i} d={`M${i*38} 315 Q360 ${-38+i*4} ${710-i*10} 311`}/>)}
     {Array.from({length:10},(_,i)=><path key={i} d={`M0 ${310+i*12} Q360 ${-20+i*28} 720 ${310+i*12}`}/>)}
    </g>
    <g fill="none">{connections.map((d,i)=><g key={d}>
     <path d={d} stroke="var(--primary)" strokeWidth="4" opacity=".14" filter="url(#glow)"/>
     <path d={d} stroke={i===4||i===6?'#bd5555':'url(#wire)'} strokeWidth="1.45" pathLength="100"/>
     <path d={d} stroke="var(--accent)" strokeLinecap="round" strokeWidth="2" pathLength="100" strokeDasharray="0 101" strokeDashoffset={-34-(i*13)%32}/>
    </g>)}</g>
   </svg>
   <div className="apiJunction" title="Interface de lecture des données Wazuh"><Network size={16}/><span>FastAPI</span></div>
   {nodes.map(([x,y,Icon,label,description],i)=><button key={label} className={'node '+(i===4?'hub':'')} aria-label={i===1||i===2?'Wazuh '+label:label} aria-pressed={focus===i}
    style={{left:x/7.2+'%',top:y/2.8+'%'}} onClick={()=>set(focus===i?null:i)} title={description}>
    {i===4?<img src="/sentinel.svg" alt=""/>:<Icon/>}<span>{label}</span>
   </button>)}
  </div>
  <small className="mapNote" aria-live="polite">{focus===null?'Architecture logique · sélectionnez un nœud pour son rôle':nodes[focus][4]}</small>
 </section>
}

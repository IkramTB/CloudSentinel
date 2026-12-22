import {useState} from 'react'
import {z} from 'zod'
import {AreaChart,Area,ResponsiveContainer,ReferenceLine,Tooltip,XAxis,YAxis} from 'recharts'
import {Panel,Result,demo} from '../components/ui'
import {Feedback} from '../components/Operations'
import {useRead,useAction,num,str} from '../services/ops'
import './ml.css'

const endpoint='detections/advanced/ml'
const run=z.object({
 id:str,created:str,source:str,version:str,train:num,analyzed:num,received:num,anomalies:num,
 threshold:num,features:z.array(str),median:z.array(num),truncated:z.boolean(),split:str,
 windows:z.array(z.object({hour:str,agent:str,score:num,risk:str,values:z.array(num),factors:z.array(num)}))
})
const response=z.object({run:run.nullable()})
const utc=(t:string)=>t.slice(5,16).replace('T',' ')

export function MachineLearning({admin}:{admin:boolean}){
 const q=useRead(endpoint,response),a=useAction()
 return <Panel title="Machine Learning · Isolation Forest" wide aside={admin&&!demo&&
 <button className="outline" disabled={a.busy} onClick={()=>{
 if(window.confirm('Analyser et enregistrer les dernières alertes Wazuh ?'))void a.run(endpoint,undefined,response,()=>{})
 }}>{a.busy?'Calcul en cours…':'Analyser Wazuh'}</button>}>
 <Feedback action={a}/>
 <Result q={q}>{data=>data.run?<Analysis key={data.run.id} data={data.run}/>:<p>Modèle non entraîné · analyse réservée à l’administration.</p>}</Result>
 </Panel>
}

export function Analysis({data:d}:{data:z.infer<typeof run>}){
 const list=[...d.windows].sort((a,b)=>b.score-a.score)
 const [index,set]=useState(0),w=list[index]
 if(!w)return <p>Aucune fenêtre à examiner.</p>
 return <div className="ml">
 <p>{d.source} · scikit-learn {d.version} · calcul terminé le {d.created.slice(0,16).replace('T',' ')} UTC · {d.truncated?'lot limité · ':''}réception de {d.received} alertes</p>
 <div className="mlstats">{[['Événements analysés',d.analyzed],['Entraînement',d.train+' fenêtres'],['Validation',list.length+' fenêtres'],['Anomalies',d.anomalies]].map(([k,v])=><div key={k}>{k}<strong>{v}</strong></div>)}</div>
 <div className="mlgrid"><div>
 <h3>Scores par agent et heure · UTC · seuil {d.threshold.toFixed(4)}</h3>
 <ResponsiveContainer width="100%" height={212}><AreaChart data={d.windows} margin={{top:12,right:18,left:-20,bottom:0}}>
 <defs><linearGradient id="mlfill" x1="0" y1="0" x2="0" y2="1"><stop stopColor="#17e9cb" stopOpacity=".4"/><stop offset="1" stopColor="#17e9cb" stopOpacity=".01"/></linearGradient></defs>
 <XAxis dataKey="hour" tickFormatter={utc} minTickGap={42} stroke="#86a5a5"/>
 <YAxis domain={[0,1]} stroke="#86a5a5"/>
 <Tooltip contentStyle={{background:'#0b1719',border:'1px solid #235854'}} labelFormatter={(_,p)=>p[0]?utc(p[0].payload.hour)+' · Agent '+p[0].payload.agent:''}/>
 <ReferenceLine y={d.threshold} stroke="#ffbd65" strokeDasharray="5 4"/>
 <Area dataKey="score" stroke="#23e4c4" fill="url(#mlfill)" isAnimationActive={false}/>
 </AreaChart></ResponsiveContainer>
 Validation depuis le {d.split.slice(0,16).replace('T',' ')} UTC · fenêtres actives successives
 </div><div>
 <h3>Priorité de revue · risque {w.risk}</h3>
 <select aria-label="Fenêtre à examiner" value={index} onChange={e=>set(Number(e.target.value))}>{list.map((r,i)=><option key={i} value={i}>{r.score.toFixed(4)} · {utc(r.hour)} UTC · Agent {r.agent}</option>)}</select>
 <div className="mlrow"><span>Indicateur</span><span>Observé</span><span>Médiane</span></div>
 {d.features.map((f,i)=><div className="mlrow" key={f}><span className={w.factors.includes(i)?'mlhot':''}>{f}</span><span>{w.values[i]}</span><span>{d.median[i]}</span></div>)}
 </div></div>
 <p>En ambre, principaux écarts normalisés à la référence. Une anomalie statistique nécessite une investigation et ne confirme aucune attaque.</p>
 </div>
}

import {useState,type ReactNode} from 'react'
import {createPortal} from 'react-dom'
import {SectionHeader,ChartCard,ActivityCard,TableCard} from '../components/ui'
import {TechniqueMatrix} from '../components/TechniqueMatrix'
import {Flow} from '../components/Flow'
import {Gauge} from '../components/Gauge'
import {Link} from 'react-router'
import {ArrowUpRight,Activity,ShieldCheck,TriangleAlert,Crosshair} from 'lucide-react'
import {useIsFetching} from '@tanstack/react-query'
import {Cloud,Clock3,RefreshCw,Layers,ShieldAlert,Radio,FolderOpen} from 'lucide-react'
import {ResponsiveContainer,AreaChart,Area,XAxis,YAxis,Tooltip,CartesianGrid,BarChart,Bar,PieChart,Pie} from 'recharts'
import {Badge,Empty,Kpi,Panel,Result,Status} from '../components/ui'
import {cache,params,useApi} from '../services/api'
import * as c from '../services/contracts'

const base='/api/dashboard/'
const colors:Record<string,string>={critical:'var(--critical)',high:'var(--high)',medium:'var(--warning)',low:'var(--success)'}
const palette=['var(--accent)','var(--primary)','var(--mint)','var(--success)','var(--warning)']
const tooltip={background:'var(--rail)',border:'1px solid var(--line)',borderRadius:10,color:'var(--text)'}
const axis={stroke:'var(--muted)',fontSize:11,tickLine:false,axisLine:false}
type Point={name:string,value:number,previous?:number}
export function Chart({data,bars=false,unit='Détections',compare=false,previousLabel='Période précédente'}:{data:Point[],bars?:boolean,unit?:string,compare?:boolean,previousLabel?:string}){
 if(!data.length)return <Empty/>
 const axes=<><CartesianGrid vertical={false} stroke="var(--line)" strokeDasharray="3 4"/><XAxis {...axis} dataKey="name" minTickGap={22}/><YAxis {...axis} width={35} allowDecimals={false}/><Tooltip contentStyle={tooltip} cursor={{fill:'#ffffff08'}}/></>
 return <div className="chart" aria-label={unit}><span className="sr-only">{data.map(d=>d.name+' : '+d.value).join(', ')}</span><ResponsiveContainer width="100%" height="100%" minWidth={0}>
 {bars?<BarChart data={data}>{axes}<Bar name={unit} dataKey="value" fill="var(--accent)" radius={[5,5,0,0]} maxBarSize={60} isAnimationActive={false}/></BarChart>:
 <AreaChart data={data} margin={{top:10,right:15}}><defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop stopColor="var(--primary)" stopOpacity=".48"/><stop offset="1" stopColor="var(--primary)" stopOpacity=".02"/></linearGradient></defs>{axes}
 {compare&&<Area dataKey="previous" name={previousLabel} fill="none" stroke="var(--compare)" strokeDasharray="5 4" isAnimationActive={false}/>}
 <Area name={unit} dataKey="value" type="linear" stroke="var(--accent)" strokeWidth={1.8} fill="url(#area)" isAnimationActive={false}/></AreaChart>}
 </ResponsiveContainer></div>
}
export function Ring({data}:{data:Point[]}){
 const total=data.reduce((s,x)=>s+x.value,0)
 if(!total)return <Empty/>
 const rows=data.map((x,i)=>({...x,fill:colors[x.name]??palette[i%5]}))
 return <div className="ring"><div><PieChart width={134} height={134}><Pie data={rows} dataKey="value" innerRadius={47} outerRadius={60} stroke="var(--panel)" isAnimationActive={false}/><Tooltip contentStyle={tooltip} itemStyle={{color:'white'}}/></PieChart><b>{total}<small>Détections</small></b></div><ul>{rows.map(x=><li key={x.name}><i style={{background:x.fill}}/>{x.name}<b>{x.value}</b></li>)}</ul></div>
}
export function useWindow(defaultDays=7){
 const [days,setDays]=useState(defaultDays),[now,setNow]=useState(Date.now),[updated,stamp]=useState(Date.now)
 const busy=useIsFetching()>0
 const range=(offset=0)=>({start:new Date(now-(1+offset)*days*86400000).toISOString(),end:new Date(now-offset*days*86400000).toISOString(),bucket:days===1?'hour':'day'})
 return {range,controls:<div className="controls"><small>{busy?'Actualisation…':'Actualisé à '+new Date(updated).toLocaleTimeString('fr-FR')}</small>
 <select aria-label="Période" value={days} onChange={e=>{setDays(+e.target.value);setNow(Date.now())}}><option value="1">24 heures</option><option value="7">7 jours</option><option value="30">30 jours</option></select>
 <button disabled={busy} aria-label="Actualiser" title="Actualiser" onClick={async()=>{setNow(Date.now());await cache.invalidateQueries();stamp(Date.now())}}><RefreshCw size={16}/></button></div>}
}
export function tick(start:string,hour:boolean){
 return new Date(start).toLocaleString('fr-FR',hour?{hour:'2-digit',minute:'2-digit',timeZone:'UTC'}:{day:'2-digit',month:'short',timeZone:'UTC'})
}
export function Risk(){
 const q=useApi(base+'risk',c.risk)
 return <Panel title="Scores de risque" aside={<small>Historique · points / 100</small>}><Result q={q}>{r=><>{Object.entries(r.versions).map(([version,v])=><div key={version} className="risk">
 <div className="between"><b>{version==='historical_unversioned'?'Wazuh · non versionné':version}</b><small>{v.count? 'Moy. '+v.mean?.toFixed(1):'Aucun score'}</small></div>
 {v.count>0&&<><div className="meter">{(['low','medium','high','critical'] as const).map(k=><span key={k} title={k+' : '+v[k]} style={{background:colors[k],width:100*v[k]/v.count+'%'}}/>)}</div><small>0–39 : {v.low} · 40–69 : {v.medium} · 70–84 : {v.high} · ≥85 : {v.critical}</small></>}</div>)}</>}</Result></Panel>
}
function OperatorPanels({filter,catalog=false}:{filter:string,catalog?:boolean}){
 const incidents=useApi(base+'incidents',c.incidents),metrics=useApi(base+'incidents/metrics?'+filter,c.metrics)
 const sources=useApi(base+'sources',c.sources)
 const [scope,setScope]=useState('')
 const posture=useApi(base+'posture?'+params({scope}),c.posture,!catalog)
 return catalog?<><Panel title="Sources enregistrées" wide aside={<Status ready={false}/>}>
 <Result q={sources}>{s=><><div className="sources">{s.sources.map(x=><div key={x.id}><Radio size={15}/><span>{x.id}<small>{x.kind}</small></span><Badge text={x.id==='wazuh'?(s.wazuh_readiness?'ok':'error'):s.runs.find(r=>r.source===x.id)?.status??'Inconnu'}/></div>)}</div><small>Dernier état parmi les dix exécutions disponibles · Wazuh {s.wazuh_readiness?'prêt':'indisponible'}</small></>}</Result>
 </Panel></>:<>
 <Panel title="Incidents visibles" aside={<Link className="more" to="/response"><FolderOpen size={17}/> SOAR</Link>}>
 <Result q={incidents}>{r=><p className="line">Statut OPEN <b>{r.status.find(s=>s.status==='OPEN')?.count??0}</b></p>}</Result>
 <Result q={metrics}>{({durations:d})=><><p className="line">MTTA · {d.mtta_eligible} éligibles <b>{c.duration(d.mtta_seconds)}</b></p><p className="line">MTTR · {d.mttr_eligible} éligibles <b>{c.duration(d.mttr_seconds)}</b></p><small>Délais sur la période sélectionnée</small>
 <div className="spark"><span>Créations · {metrics.data?.buckets.reduce((sum,b)=>sum+b.counts.created_at,0)}</span>
 <ResponsiveContainer width="55%" height={30}>
  <AreaChart data={metrics.data?.buckets} margin={{left:2,right:2,top:3,bottom:3}}>
   <XAxis hide dataKey="start"/><Tooltip contentStyle={tooltip} labelFormatter={v=>c.date(String(v))}/>
   <Area dataKey="counts.created_at" name="Créations" stroke="var(--primary)" type="linear" fill="var(--haze)" isAnimationActive={false}/>
  </AreaChart>
 </ResponsiveContainer></div></>}</Result></Panel>
  <Panel title="Posture Cloud" aside={<Link to="/cloud/posture" className="more">Audits CSPM →</Link>}>
 <select aria-label="Périmètre Cloud" value={scope} onChange={e=>setScope(e.target.value)}><option value="">Global · toutes provenances</option>{[...new Set(sources.data?.runs.map(x=>x.scope))].map(s=><option key={s}>{s}</option>)}</select>
 <Result q={posture}>{p=><><p className="line">Conformité <b>{p.evaluated&&p.compliance_rate!==null?(p.compliance_rate*100).toLocaleString('fr-FR')+' %':'Indéterminée'}</b></p><small>{p.counts.PASS??0} PASS · {p.counts.FAIL??0} FAIL · {p.counts.UNKNOWN??0} UNKNOWN</small></>}</Result></Panel>
 </>
}
export function Toolbar({children}:{children:ReactNode}){
 const host=document.getElementById('toolbar')
 return host?createPortal(children,host):children
}
export function Dashboard({op,analytics=false}:{op:boolean,analytics?:boolean}){
 return analytics?<Analytics op={op}/>:<Overview op={op}/>
}
function Analytics({op}:{op:boolean}){
 const {controls,range}=useWindow()
 const [source,setSource]=useState('wazuh'),[severity,setSeverity]=useState('')
 const query=useApi(base+'overview',c.overview)
 const filter={source,severity:source==='wazuh'?severity:''}
 const line=useApi(base+'timeline?'+params({...range(),...filter}),c.timeline)
 const previous=useApi(base+'timeline?'+params({...range(1),...filter}),c.timeline)
 const mit=useApi(base+'mitre',c.mitre)
 return <div className="workspace analytics">
 <SectionHeader title="Threat Analytics" subtitle="Analyse des détections et des règles"><Toolbar>{controls}</Toolbar></SectionHeader>
 <Result q={query}>{data=><div className="strip">
 <Kpi title="Détections" value={data.total} hint="Historique · tests inclus" icon={ShieldAlert}/>
 <Kpi title="Dernières 24 h" value={data.recent_24h} hint="Selon la dernière observation" color="violet" icon={Clock3}/>
 {op&&data.cloud?<><Kpi title="Actifs Cloud" value={data.cloud.inventoried_assets} hint="Inventaire global · simulation incluse" color="green" icon={Cloud}/>
 <Kpi title="Observations CSPM" value={data.cloud.recorded_findings} hint="Historique · tous statuts" color="orange" icon={Layers}/></>:<><Kpi title="Règles observées" value={data.rules.length} hint="Historique · limite de 100"/><Kpi title="Disponibilité" value={<Status/>} hint={<Status ready={false}/>}/></>}
 </div>}</Result>
 <div className="board">
 <ChartCard title="Chronologie des détections" aside={<div className="flex gap-2 flex-wrap">{op&&<select aria-label="Source temporelle" value={source} onChange={e=>setSource(e.target.value)}><option value="wazuh">Wazuh</option><option value="cloud">Cloud · global</option></select>}
 {source==='wazuh'&&<select aria-label="Sévérité temporelle" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">Toutes sévérités</option>{Object.keys(colors).map(s=><option key={s}>{s}</option>)}</select>}</div>}>
 <small>UTC · {range().bucket==='hour'?'par heure':'par jour'} · <b className="cyan">Période sélectionnée</b><span className="violet"> · Période précédente (décalée)</span></small>
 <Result q={line}>{r=><><div className="trend"><b>{r.buckets.reduce((sum,b)=>sum+b.count,0)}</b> détections sur la période</div><Chart data={r.buckets.map((b,i)=>({name:tick(b.start,range().bucket==='hour'),value:b.count,previous:previous.data?.buckets[i]?.count}))} compare={!!previous.data}/></>}</Result>
 {previous.isError&&<p className="error">Comparaison indisponible</p>}
 </ChartCard>
 <ActivityCard title="Sévérités" aside={<small>Historique</small>}><Result q={query}>{d=><Ring data={d.severity.map(x=>({name:x.severity,value:x.total}))}/>}</Result></ActivityCard>
 <ChartCard title="Distribution par règle" aside={<small>Historique · tests inclus</small>}>
 <Result q={query}>{d=>!d.rules.length?<Empty/>:<Chart bars data={d.rules.map(x=>({name:x.rule_id,value:x.total}))}/>}</Result></ChartCard>
 <Risk/>
 <ActivityCard title="Techniques MITRE observées" wide aside={<small>Wazuh · historique</small>}><Result q={mit}>{r=>r.items.length?<div className="sources">{r.items.slice(0,6).map(x=><div key={x.technique+x.rule_id}><b className="cyan">{x.technique}</b>{x.rule_id}<b>{x.total}</b></div>)}</div>:<Empty/>}</Result></ActivityCard>

 {op&&<ChartCard title="Détections par source" wide aside={<small>Historique · périmètres distincts</small>}><Result q={query}>{d=><><Chart bars data={[{name:'Wazuh',value:d.total},...(d.cloud?[{name:'Cloud',value:d.cloud.detections}]:[])]}/><small>Wazuh, tests inclus · Cloud, évaluations détectées uniquement. Les deux séries ne sont pas additionnées.</small></>}</Result></ChartCard>}
 </div></div>
}
function Overview({op}:{op:boolean}){
 const {controls,range}=useWindow(30)
 const [source,setSource]=useState('wazuh')
 const [severity,setSeverity]=useState('')
 const period=range()
 const filter=params(period)
 const stats=useApi(base+'overview',c.overview)
 const risk=useApi(base+'risk',c.risk)
 const mit=useApi(base+'mitre',c.mitre)
 const latest=useApi('/api/detections/?limit=6&offset=0',c.detections)
 const sources=useApi(base+'sources',c.sources,op)
 const incidents=useApi(base+'incidents',c.incidents,op)
 const history=useApi(base+'timeline?'+params({...period,source,severity:source==='wazuh'?severity:''}),c.timeline)
 return <>
 <SectionHeader title="SOC Overview" subtitle="Supervision des menaces et des incidents Cloud"><Link to="/analytics"><Activity size={16}/> Analyser</Link></SectionHeader>
 <Toolbar>
  {op&&<select aria-label="Source temporelle" value={source} onChange={e=>setSource(e.target.value)}>
   <option value="wazuh">Wazuh</option><option value="cloud">Cloud · global</option>
  </select>}
  {source==='wazuh'&&<select aria-label="Sévérité temporelle" value={severity} onChange={e=>setSeverity(e.target.value)}>
   <option value="">Toutes sévérités</option>{Object.keys(colors).map(s=><option key={s}>{s}</option>)}
  </select>}
  {controls}
 </Toolbar>
 <div className="cockpit">
  <div className="stack summary">
   <Panel title="Risque moyen" aside={<ShieldCheck size={18}/>}>
    <Result q={risk}>{r=><><Gauge value={r.versions.historical_unversioned?.mean??null}/>
     <div className="gaugeCaption">Wazuh · historique non versionné</div>
     {r.versions.historical_unversioned&&<div className="riskRows">{(['low','medium','high','critical'] as const).map((key,i)=><div key={key} style={{color:colors[key]}}><ShieldAlert size={16}/><span>{['Faible','Modéré','Élevé','Critique'][i]} · {['0–39','40–69','70–84','85–100'][i]}</span><b>{r.versions.historical_unversioned?.[key]}</b></div>)}</div>}</>}</Result>
   </Panel>
   <Panel title="Sévérités" aside={<small>Historique</small>}>
    <Result q={stats}>{d=><Ring data={d.severity.map(s=>({name:s.severity,value:s.total}))}/>}</Result>
   </Panel>
   <Risk/>
   <Panel title="Règles observées" aside={<Link to="/analytics" aria-label="Ouvrir les analyses"><ArrowUpRight size={17}/></Link>}>
    <Result q={stats}>{d=>d.rules.length?d.rules.slice(0,5).map((x,i)=><div className="rule" key={x.rule_id}>
     <span>{x.rule_id}</span><div className="meter"><span style={{'--share':100*x.total/d.total+'%','--bar':palette[i]} as React.CSSProperties}/></div><b>{x.total}</b></div>):<Empty/>}</Result>
   </Panel>
   <Panel title="Techniques MITRE observées" aside={<Link className="more" aria-label="Ouvrir les techniques" to="/mitre"> <ArrowUpRight size={14}/></Link>}>
    <Result q={mit}>{r=>r.items.length?<div className="sources">{r.items.slice(0,6).map(x=><div key={x.technique+x.rule_id}><Crosshair size={15}/><b className="cyan">{x.technique}</b>{x.rule_id}<b>{x.total}</b></div>)}</div>:<Empty/>}</Result>
   </Panel>
  </div>
  <div className="stack primaryCol">
   <Flow/>
   <Result q={stats}>{d=><div className="strip">
    <Kpi title="Détections" value={d.total} hint="Tests inclus" icon={ShieldAlert}/>
    <Kpi title="Critiques" value={d.severity.find(s=>s.severity==='critical')?.total??0} hint="Historique" color="red" icon={TriangleAlert}/>
    <Kpi title="Sur 24 h" value={d.recent_24h} hint="Détections" icon={Activity}/>
    {op&&<><Kpi title="Incidents" value={incidents.data?(incidents.data.status.find(s=>s.status==='OPEN')?.count??0):'—'} hint="Statut OPEN" icon={FolderOpen} color="orange"/>
    </>}
   </div>}</Result>
   <Panel title="Dernières détections" aside={<Link to="/detections" className="more">Tout voir <ArrowUpRight size={14}/></Link>}>
    <Result q={latest}>{r=>r.items.length?<div className="scroll"><table><thead><tr>
     <th>Dernière observation</th><th>Règle</th><th>Sévérité</th><th>Score</th><th>Statut</th>{op&&<th aria-label="Détail"/>}
    </tr></thead><tbody>{r.items.map(x=><tr key={x.id}>
     <td>{c.date(x.last_seen)}</td><td><b>{x.rule_id}</b></td><td><Badge text={x.severity}/></td><td>{x.risk_score??'—'}</td><td>{x.status??'—'}</td>
     {op&&<td><Link to={'/detections/'+x.id} aria-label={'Détail '+x.id}><ArrowUpRight size={15}/></Link></td>}
    </tr>)}</tbody></table></div>:<Empty/>}</Result>
   </Panel>

  </div>
  <div className="stack insights">
   {op&&<Panel title="Activité récente" aside={<Clock3 size={15}/>}>
    <Result q={latest}>{r=>r.items.length?<div className="feed">{r.items.map(x=><Link key={x.id} to={'/detections/'+x.id}>
      <ShieldAlert size={16}/><span>{x.rule_id}<small>{c.date(x.last_seen)}</small></span><Badge text={x.severity}/>
    </Link>)}</div>:<Empty/>}</Result>
   </Panel>}
   <Panel title="Disponibilité" aside={<Activity size={17}/>}>
    <div className="serviceLine"><Status ready={false}/><Status/></div>
    {op&&<div className="line"><Radio size={15}/> Sources enregistrées <b>{sources.data?.sources.length??'—'}</b></div>}
   </Panel>
   <Panel title="Activité" aside={<small>{source==='cloud'?'Cloud · global':'Wazuh'} · UTC</small>}>
    <Result q={history}>{r=><>
     <div className="trend"><b>{r.buckets.reduce((s,b)=>s+b.count,0)}</b> détections sur la période</div>
     <Chart data={r.buckets.map(b=>({name:tick(b.start,period.bucket==='hour'),value:b.count}))}/>
    </>}</Result>
   </Panel>
   {op&&stats.data?.cloud&&<Panel title="Inventaire Cloud" aside={<Cloud size={17}/>}>
    <div className="cloudNumbers"><div><b>{stats.data.cloud.inventoried_assets}</b>Actifs</div><div><b>{stats.data.cloud.recorded_findings}</b>Observations</div></div>
    <small>Global · simulations incluses</small>
    <div className="line"><Link className="more" to="/cloud/behavior">Analyse ML →</Link>
    <Link className="more" to="/intelligence">IOC et réputation →</Link></div>
   </Panel>}
   {op?<OperatorPanels filter={filter}/>:<Panel title="Historique d’activité" aside={<small>Wazuh</small>}>
    <Result q={latest}>{r=>r.items.length?r.items.map(x=><div className="observation" key={x.id}>
     <span><b>{x.rule_id}</b><small>{c.date(x.last_seen)}</small></span>
     <Badge text={x.severity}/>
    </div>):<Empty/>}</Result>
   </Panel>}
  </div>
  {op&&<OperatorPanels filter={filter} catalog/>}
 </div></>
}
function MitreCatalogueCoverage(){
 const coverage=useApi(base+'mitre/coverage',c.mitreCoverage)
 const labels={wazuh:'Wazuh · Windows et PostgreSQL',aws:'AWS CloudTrail',kubernetes:'Kubernetes'} as const
 return <Panel title="Couverture MITRE ATT&CK · catalogue" wide aside={<small>Règles configurées</small>}>
 <Result q={coverage}>{r=><>
  <div className="strip">
   <Kpi title="Identifiants MITRE distincts" value={r.techniques.length} hint="Techniques et sous-techniques" icon={Crosshair}/>
   <Kpi title="Règles mappées" value={r.mapped_rules+'/'+r.total_rules} hint="Catalogue de détection" icon={ShieldCheck}/>
   <Kpi title="Taux de règles associées" value={r.coverage_rate===null?'—':(100*r.coverage_rate).toLocaleString('fr-FR',{maximumFractionDigits:1})+' %'} hint="Hors historique" icon={Layers}/>
   <Kpi title="Non attribuées" value={r.unmapped_rules} hint="Règles sans correspondance" icon={Activity}/>
  </div>
  <div className="sources">{r.sources.map(s=><div key={s.source}><span>{labels[s.source]}<small>{s.techniques.length} identifiants MITRE distincts</small></span><b>{s.mapped_rules}/{s.total_rules} règles associées</b></div>)}</div>
  <details><summary>Afficher toutes les associations du catalogue</summary>
   <div className="scroll"><table><thead><tr><th>Source</th><th>Règle</th><th>MITRE ATT&CK</th></tr></thead><tbody>{r.sources.flatMap(s=>s.rules.map(rule=><tr key={rule.rule_id}><td>{labels[s.source]}</td><td>{rule.rule_id}</td><td>{rule.technique??'Non attribuée'}</td></tr>))}</tbody></table></div>
  </details>
  <small>Correspondances configurées, non une preuve d'attaque ni un taux de couverture de l'ensemble du référentiel MITRE. Les graphiques ci-dessous restent limités aux détections Wazuh observées.</small>
 </>}</Result></Panel>
}

export function Mitre({op=false}:{op?:boolean}={}){
 const {controls,range}=useWindow()
 const [technique,set]=useState('')
 const all=useApi(base+'mitre',c.mitre)
 const series=useApi(base+'mitre/timeline?'+params({...range(),source:'wazuh',technique}),c.techniques)
 return <div className="workspace mitre">
 <SectionHeader title="MITRE ATT&CK" subtitle="Techniques observées dans Wazuh · couverture partielle"><Toolbar><select aria-label="Technique" value={technique} onChange={e=>set(e.target.value)}><option value="">Top 20 techniques</option>{[...new Set(all.data?.items.map(x=>x.technique))].map(t=><option key={t}>{t}</option>)}</select>{controls}</Toolbar></SectionHeader>
 {op&&<MitreCatalogueCoverage/>}
 <Result q={all}>{r=><div className="strip">
  <Kpi title="Techniques" value={new Set(r.items.map(x=>x.technique)).size} hint="Historique retourné" icon={Crosshair}/>
  <Kpi title="Règles associées" value={new Set(r.items.map(x=>x.rule_id)).size} hint="Règles distinctes" icon={ShieldCheck}/>
  <Kpi title="Associations" value={r.items.reduce((sum,x)=>sum+x.total,0)} hint="Détection – technique · historique" icon={Layers}/>
  <Kpi title="Sur la période" value={series.data?.buckets.reduce((s,b)=>s+Object.values(b.counts).reduce((u,v)=>u+v,0),0)??'—'} hint={technique||'Top 20 · associations'} icon={Clock3}/>
 </div>}</Result>
 <div className="board"><ChartCard title="Évolution temporelle" aside={<small>Wazuh · {technique||'Top 20'}</small>}>
 <small>Associations détection–technique · UTC · une détection peut avoir plusieurs techniques</small>
 <Result q={series}>{r=>r.techniques.length?<Chart bars unit="Associations" data={r.buckets.map(b=>({name:tick(b.start,range().bucket==='hour'),value:Object.values(b.counts).reduce((s,x)=>s+x,0)}))}/>:<Empty>Aucune technique sur cette période</Empty>}</Result></ChartCard>
 <ActivityCard title="Intensité par technique" aside={<button className="cyan" onClick={()=>set('')}>Top 20</button>}>
 <small>Associations par intervalle · intensité relative au maximum observé</small>
 <Result q={series}>{r=><TechniqueMatrix techniques={r.techniques} buckets={r.buckets} select={set}/>}</Result>
 <small>Les tactiques ne sont pas renseignées par cette source.</small>
 </ActivityCard>
 <TableCard title="Techniques et règles" wide aside={<small>Historique · 200 associations maximum</small>}><Result q={all}>{r=>r.items.length?<div className="scroll"><table><thead><tr><th>Technique</th><th>Règle associée</th><th>Source</th><th>Détections</th></tr></thead><tbody>{r.items.map(x=><tr key={x.technique+x.rule_id}><td><button className="cyan" onClick={()=>set(x.technique)}>{x.technique}</button></td><td>{x.rule_id}</td><td>{r.source}</td><td>{x.total}</td></tr>)}</tbody></table></div>:<Empty/>}</Result></TableCard></div></div>
}

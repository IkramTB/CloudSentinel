export function Gauge({value,label='Risque moyen historique sur 100'}:{value:number|null,label?:string}){
 const valid=value!==null && value>=0 && value<=100
 const arc="M20 118 A100 100 0 0 1 220 118"
 return <div className="gauge">
  <svg aria-label={label} role="img" viewBox="0 0 240 140">
   {valid?['#39dfcf','#f3ba50','#ed8855','#f25258'].map((color,i)=>{
    const start=[0,40,70,85][i], length=[40,30,15,15][i]
    return <g key={color} transform={'rotate('+start*1.8+' 120 118)'} fill="none" stroke={color}>
     <path d={arc} pathLength="100" strokeWidth="18" opacity=".13" strokeDasharray={length+' 110'}/>
     <path d={arc} transform="translate(120 118) scale(1.09) translate(-120 -118)" pathLength="100" strokeWidth="3" strokeDasharray={(length-.5)+' 110'}/>
    </g>
   }):<path d={arc} fill="none" stroke="var(--track)" strokeWidth="8"/>}
   {valid&&<g transform={'rotate('+value*1.8+' 120 118)'}>
    <path d="M9 118H47" stroke="white" strokeWidth="2"/><circle cx="11" cy="118" r="4" fill="white"/>
   </g>}
   <text x="120" y="96" textAnchor="middle" fontWeight="400" fontSize={valid?36:17} fill="currentColor">{valid?value.toLocaleString('fr-FR',{maximumFractionDigits:1}):'Indéterminé'}</text>
   <g fontSize="12" fill="var(--muted)" textAnchor="middle"><text x="120" y="115">points / 100</text><text x="20" y="138">0</text><text x="218" y="138">100</text></g>
  </svg>
 </div>
}

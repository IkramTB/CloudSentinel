import {afterEach,expect,it,vi} from 'vitest'
import {cleanup,render,screen,fireEvent} from '@testing-library/react'
import {QueryClientProvider} from '@tanstack/react-query'
import {MemoryRouter} from 'react-router'
import {Findings} from '../src/pages/Cloud'
import {History} from '../src/pages/Response'
import {cache} from '../src/services/api'
import {type Case} from '../src/services/cases'

afterEach(()=>{cleanup();cache.clear();vi.unstubAllGlobals()})

it.each([
 ['S3-04','PASS','Versionnement activé'],
 ['S3-04','FAIL','Versionnement inactif'],
 ['S3-04','UNKNOWN','État du versionnement indéterminé'],
 ['S3-02','PASS','Blocage de l’accès public complet'],
 ['S3-03','UNKNOWN','Chiffrement par défaut indéterminé'],
 ['EC2-01','PASS','Aucune entrée SSH ouverte à Internet dans ce groupe'],
 ['EC2-02','PASS','Aucune entrée RDP ouverte à Internet dans ce groupe'],
 ['EC2-04','PASS','Aucune IPv4 publique détectée']
])('justifie %s %s sans réécrire la preuve',(control,status,label)=>{
 const row={control:'CS-CSPM-'+control,status,payload:{title:'Titre historique négatif'},
  id:'test',source:'moto',scope:'test',service:control.split('-')[0],run_id:1,account_id:'test',
  region:'test',resource_id:'fixture',observed_at:new Date().toISOString(),severity:'medium'}
 render(<Findings rows={[row]}/>)
 expect(screen.getByText(label).tagName).toBe('SUMMARY')
 expect(screen.getByText(status,{selector:'span.chip'})).toBeDefined()
 expect(row.payload.title).toBe('Titre historique négatif')
})

function show(status:string,viewer=1){
 const id='a'.repeat(32), book='s3-lab-remediation', at=new Date().toISOString()
 const pending=status==='PENDING', success=status==='SUCCEEDED'
 const before={public:true}, after={public:false}
 const proposal={reason:'Test',scope:{incident_id:id,proofs:[1],evidence_digest:'fixture'},
  playbook:{id:book,name:'Moto S3',source:'cloud',version:1,selectors:[],steps:[],risk:'sensitive',
   evidence:'posture',expected:'test',limit:'test',approval_required:true},remediation:{target:{},before}}
 const item={id,incident_id:id,playbook:book,playbook_version:1,incident_version:1,requested_by:1,
  requested_at:at,expires_at:new Date(Date.now()+60000).toISOString(),has_run:!pending,
  decided_by:pending?null:2,status:pending?'PENDING':'APPROVED',proposal:JSON.stringify(proposal)}
 const result={mode:'moto',status,verified:success,external_actions:success?2:null,before,after:success?after:undefined}
 const run={id,approval_id:id,actor_id:1,at,result:JSON.stringify(result)}
 vi.stubGlobal('fetch',vi.fn(async (url:string)=>Response.json({items:url.includes('/runs?')?[run]:[item]})))
 render(<QueryClientProvider client={cache}><MemoryRouter>
  <History c={{id,version:1,status:'TRIAGED',title:'Test'} as Case}
   user={{id:viewer,role:'admin',username:'test'}} mode={pending?'decide':'simulate'}/>
 </MemoryRouter></QueryClientProvider>)
}

it.each(['SUCCEEDED','UNCERTAIN'])('journal %s et blocage du rejeu',async status=>{
 show(status)
 await screen.findByText(status)
 await screen.findByText(/Une tentative est enregistrée/)
 expect(screen.queryByText('Exécuter la remédiation Moto')).toBeNull()
 fireEvent.click(screen.getByText('Preuves avant et après'))
 const proof=screen.getByText('Preuves avant et après').parentElement!.textContent!
 expect(proof).toContain('"public": true')
 expect(proof.includes('"public": false')).toBe(status==='SUCCEEDED')
})

it('refuse la décision du demandeur',async ()=>{
 show('PENDING')
 await screen.findByText(/Décision réservée/)
 expect(screen.queryByLabelText('Décision')).toBeNull()
})

it('propose la décision à un autre administrateur',async ()=>{
 show('PENDING',2)
 await screen.findByLabelText('Décision')
})

import {it,expect,afterEach} from 'vitest'
import {render,screen,cleanup,fireEvent} from '@testing-library/react'
import {MemoryRouter} from 'react-router'
import {AuditView} from '../src/components/PostureAudit'
import {compatible,type Case,type Book} from '../src/services/cases'
afterEach(cleanup)
const sample={request:'new',status:'partial',at:1700000000,mode:'manual',errors:{iam:['access_denied']},
 score:50,passed:1,failed:1,unknown:1,assets:1,new:1,changes:1,critical:[{
 control:'CS-CSPM-EC2-01',resource:'sg-test',remedy:'Restreindre les sources',incident:'case'}]}
const data={history:[sample,{...sample,request:'previous',score:null,critical:[]}],minutes:0,due:null,failure:null}

it('sépare indisponibilité et non-conformité et filtre les commandes',()=>{
 render(<MemoryRouter><AuditView data={data} admin={false}/></MemoryRouter>)
 expect(screen.queryByText('Auditer Moto')).toBeNull()
 expect(screen.getByText(/access_denied/)).toBeDefined()
 expect(screen.getByText(/Incident créé/).getAttribute('href')).toBe('/incidents/case')
 fireEvent.change(screen.getByLabelText('Historique des audits'),{target:{value:'previous'}})
 expect(screen.getByText(/Conformité par audit · Indéterminé/)).toBeDefined()
 expect(screen.queryByText(/Incident créé/)).toBeNull()
})

it('expose la planification administrateur et le playbook lié',()=>{
 render(<MemoryRouter><AuditView data={data} admin/></MemoryRouter>)
 expect(screen.getByText('Auditer Moto')).toBeDefined()
 expect(screen.getByLabelText('Intervalle en minutes')).toBeDefined()
 expect(compatible({cspm:{book:'security-group'}} as Case,{id:'security-group',evidence:'posture'} as Book)).toBe(true)
})

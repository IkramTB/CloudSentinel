import {it,expect,afterEach} from 'vitest'
import {render,screen,fireEvent,cleanup} from '@testing-library/react'
import {MemoryRouter} from 'react-router'
import {Explorer} from '../src/pages/Intelligence'

afterEach(cleanup)
it('limite la vue à la détection demandée',()=>{
 render(<MemoryRouter initialEntries={['/intelligence?detection=42']}><Explorer data={data} admin={false}/></MemoryRouter>)
 expect(screen.getByText(/Aucun indicateur/)).toBeDefined()
 fireEvent.click(screen.getByText(/afficher tous/))
 expect(screen.getByText(/2 résultats/)).toBeDefined()
})
const base={sources:['Local'],count:1,alerts:[],techniques:['T1112'],detections:[3],score:null}
const data={sources:[{name:'DROP',state:'expired',at:null}],items:[
 {...base,value:'example.test',kind:'domain' as const,status:'malicious' as const},
 {...base,value:'192.0.2.1',kind:'ip' as const,status:'unevaluated' as const,techniques:[]}
]}
it('sépare les verdicts et recherche par technique',()=>{
 render(<MemoryRouter><Explorer data={data} admin={false}/></MemoryRouter>)
 expect(screen.queryByText('Charger DROP')).toBeNull()
 expect(screen.getByText(/Cache expiré/)).toBeDefined()
 expect(screen.getByText('#3').getAttribute('href')).toBe('/detections/3')
 fireEvent.change(screen.getByLabelText('Recherche IOC'),{target:{value:'T1112'}})
 expect(screen.queryByText('192.0.2.1')).toBeNull()
 fireEvent.change(screen.getByLabelText('Verdict'),{target:{value:'unevaluated'}})
 expect(screen.getByText(/Aucun indicateur/)).toBeDefined()
})
it('réserve le contrôle des sources à l’administration',()=>{
 render(<MemoryRouter><Explorer data={data} admin/></MemoryRouter>)
 expect(screen.getByText('Charger DROP')).toBeDefined()
 fireEvent.change(screen.getByLabelText('Type'),{target:{value:'ip'}})
 expect(screen.getByText(/Confiance AbuseIPDB · Non disponible/)).toBeDefined()
 expect(screen.queryByText('example.test')).toBeNull()
})

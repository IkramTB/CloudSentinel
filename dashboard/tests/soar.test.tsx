import {it,expect,afterEach,vi} from 'vitest'
import {render,screen,fireEvent,cleanup,waitFor} from '@testing-library/react'
import {MemoryRouter} from 'react-router'
import {QueryClientProvider} from '@tanstack/react-query'
import {compatible,type Case,type Book} from '../src/services/cases'
import {cache} from '../src/services/api'
import {SoarInbox} from '../src/components/SoarInbox'
afterEach(()=>{cleanup();cache.clear();vi.unstubAllGlobals()})

it('réserve les playbooks de contexte aux preuves disponibles',()=>{
 const book={id:'ml-review',evidence:'context'} as Book
 expect(compatible({} as Case,book)).toBe(false)
 expect(compatible({triage:{books:['ioc-review']}} as Case,book)).toBe(false)
 expect(compatible({triage:{books:['ml-review']}} as Case,book)).toBe(true)
})

it('présente la priorité et confirme la lecture après réponse serveur',async()=>{
 let seen=false
 vi.stubGlobal('fetch',vi.fn(async (_:string,init:RequestInit)=>{
   if(init.method==='POST'){
    seen=JSON.parse(String(init.body)).seen
    return Response.json({seen})
   }
   return Response.json({total:1,unread:seen?0:1,items:[{id:'case',seen,title:'Cas de test',
    severity:'high',status:'OPEN',created_at:'2026-12-01T10:00:00Z',
    triage:{score:75,base:45,ml_bonus:10,ti_bonus:20,events:1,books:['ml-review']}}]})
 }))
 render(<QueryClientProvider client={cache}><MemoryRouter><SoarInbox/></MemoryRouter></QueryClientProvider>)
 expect(await screen.findByText(/priorité 75/)).toBeDefined()
 fireEvent.click(screen.getByText('Marquer lue'))
 await waitFor(()=>expect(screen.getByText('Marquer non lue')).toBeDefined())
 expect(screen.getByText(/0 non lues/)).toBeDefined()
})

import {it,expect,vi,afterEach} from 'vitest'
import {cleanup,render,screen} from '@testing-library/react'
import {RenderBoundary} from '../src/components/RenderBoundary'
import {cache} from '../src/services/api'

afterEach(()=>{cleanup();vi.restoreAllMocks();cache.clear()})
it('laisse passer un écran valide',()=>{
 render(<RenderBoundary><h1>Cloud Overview</h1></RenderBoundary>)
 expect(screen.getByText('Cloud Overview')).toBeTruthy()
})
it('annonce la panne, signale l’exception et purge les requêtes protégées',()=>{
 const log=vi.spyOn(console,'error').mockImplementation(()=>{})
 cache.setQueryData(['protected'],1)
 function Broken():never{throw new Error('détail interne de démonstration')}
 render(<RenderBoundary><Broken/></RenderBoundary>)
 expect(screen.getByRole('alert').textContent).not.toContain('détail interne')
 expect(screen.getByRole('button',{name:'Revenir à la connexion'})).toBeTruthy()
 expect(cache.getQueryData(['protected'])).toBeUndefined()
 expect(log).toHaveBeenCalledWith('CloudSentinel · erreur de rendu','Error',expect.any(String))
})

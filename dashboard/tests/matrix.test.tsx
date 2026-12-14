import {it,expect,vi,afterEach} from 'vitest'
import {render,screen,fireEvent,cleanup} from '@testing-library/react'
import {TechniqueMatrix} from '../src/components/TechniqueMatrix'
afterEach(cleanup)
it('affiche une absence de données sans créer de technique',()=>{
 render(<TechniqueMatrix techniques={[]} buckets={[]} select={vi.fn()}/>)
 expect(screen.getByText(/Aucune association/)).toBeDefined()
 expect(screen.queryByRole('img')).toBeNull()
})
it('distingue les intervalles vides et sélectionne uniquement la technique choisie',()=>{
 const select=vi.fn()
 render(<TechniqueMatrix techniques={['T1112']} buckets={[{start:'2026-12-01T00:00:00Z',counts:{T1112:3}},{start:'2026-12-02T00:00:00Z',counts:{}}]} select={select}/>)
 expect(screen.getByRole('img',{name:/0 associations/})).toBeDefined()
 expect(screen.getByText('3')).toBeDefined()
 fireEvent.click(screen.getByRole('button',{name:'T1112'}))
 expect(select).toHaveBeenCalledWith('T1112')
})

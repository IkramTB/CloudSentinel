import {it,expect,afterEach} from 'vitest'
import {render,screen,cleanup,fireEvent} from '@testing-library/react'
import {QueryClientProvider} from '@tanstack/react-query'
import {Gauge} from '../src/components/Gauge'
import {Flow} from '../src/components/Flow'
import {cache} from '../src/services/api'

afterEach(()=>{cleanup();cache.clear()})
it('distingue la moyenne nulle, le zéro et la moyenne décimale',()=>{
 const {rerender}=render(<Gauge value={null}/>)
 expect(screen.getByText('Indéterminé')).toBeDefined()
 rerender(<Gauge value={0}/>)
 expect(screen.queryByText('Indéterminé')).toBeNull()
 expect(screen.getAllByText('0')).toHaveLength(2)
 rerender(<Gauge value={49.7}/>)
 expect(screen.getByText('49,7')).toBeDefined()
})
it('ne représente pas les mesures hors échelle comme des valeurs valides',()=>{
 render(<Gauge value={104}/>)
 expect(screen.getByText('Indéterminé')).toBeDefined()
})
it('présente huit nœuds logiques sans inventer leur disponibilité',()=>{
 // Seule la réponse de la sonde est simulée pour ce test.
 cache.setQueryData(['/health/live'],{status:'healthy'})
 render(<QueryClientProvider client={cache}><Flow/></QueryClientProvider>)
 expect(screen.getAllByRole('button')).toHaveLength(8)
 expect(screen.getByText('FastAPI')).toBeDefined()
 const node=screen.getByRole('button',{name:'Wazuh Manager'})
 fireEvent.click(node)
 expect(node.getAttribute('aria-pressed')).toBe('true')
 expect(screen.getByText(/Analyse des événements/)).toBeDefined()
 fireEvent.click(node)
 expect(screen.getByText(/Architecture logique/)).toBeDefined()
})

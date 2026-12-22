import {it,expect,vi} from 'vitest'
import {render,screen,fireEvent} from '@testing-library/react'
import {Analysis} from '../src/pages/MachineLearning'

vi.mock('recharts',()=>({
 ResponsiveContainer:()=>null,AreaChart:()=>null,Area:()=>null,ReferenceLine:()=>null,
 XAxis:()=>null,YAxis:()=>null,Tooltip:()=>null
}))

it('classe les scores et permet de consulter une autre fenêtre sans confirmer une attaque',()=>{
 const hour='2026-01-01T03:00:00Z'
 render(<Analysis data={{id:'test',source:'Test',version:'1',train:10,analyzed:30,
 received:30,truncated:false,created:hour,split:hour,threshold:.6,anomalies:1,
 features:['Alertes'],median:[2],windows:[
 {hour,agent:'001',values:[2],score:.3,risk:'faible',factors:[]},
 {hour,agent:'002',values:[19],score:.8,risk:'élevé',factors:[0]}]}}/>)
 expect(screen.getByText(/risque élevé/)).toBeDefined()
 expect(screen.getByText(/ne confirme aucune attaque/)).toBeDefined()
 fireEvent.change(screen.getByRole('combobox'),{target:{value:'1'}})
 expect(screen.getByText(/risque faible/)).toBeDefined()
})

import {expect,it} from 'vitest'
import {availability} from '../src/services/availability'

const previous={data:{status:'ready'},isError:false,isPending:false}
it('ne confirme plus Wazuh après un échec de sonde avec réponse en cache',()=>{
 expect(availability({...previous,isError:true},'ready')).toBe('red')
})
it('distingue processus vivant et dépendances prêtes',()=>{
 expect(availability(previous,'healthy')).toBe('red')
 expect(availability({...previous,data:{status:'healthy'}},'ready')).toBe('red')
 expect(availability(previous,'ready')).toBe('green')
})
it('reste neutre pendant le chargement',()=>{
 expect(availability({isPending:true,isError:false},'ready')).toBe('muted')
})
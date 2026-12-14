import {it,expect} from 'vitest'
import {completeRows,rate,delta,isWindowSet} from '../src/services/cloud'
import {eligibility,next,compatible,type Approval,type Case,type Book} from '../src/services/cases'
import {validateImport} from '../src/services/imports'
import {clean,message} from '../src/services/ops'
import {ApiError} from '../src/services/api'
import {links} from '../src/pages/Incidents'
it('masque les indicateurs locaux si la plage est incomplète',()=>{
 const rows=Array.from({length:1000},(_,i)=>i)
 expect(completeRows({rows,capped:true})).toBeNull()
 expect(completeRows({rows:[],capped:false})).toEqual([])
 expect(completeRows()).toBeNull()
})
it('exclut les indéterminés du taux',()=>{expect(rate(5,3)).toBe(62.5);expect(rate(0,0)).toBeNull();expect(rate(0,3)).toBe(0)})
it('compare les versions sans exposer de secret',()=>{
 expect(delta({v:2},{v:1})).toHaveLength(1)
 expect(clean({token:'confidentiel'})).not.toContain('confidentiel')
})
it('rejette un corps trop grand en octets et les formats invalides',()=>{
 expect(validateImport('é'.repeat(8193),'cloudtrail').error).toContain('16 384')
 for(const raw of ['{','{}','{"findings":[]}'])expect(validateImport(raw,'prowler').body).toBeUndefined()
})
it('refuse les fenêtres répétées ou ouvertes',()=>{
 const windows=Array.from({length:8},(_,i)=>new Date(i*300000).toISOString())
 expect(isWindowSet(windows)).toBe(true)
 expect(isWindowSet([...windows,windows[0]])).toBe(false)
 expect(isWindowSet([...windows,new Date(Date.now()+300000).toISOString()])).toBe(false)
})
it('respecte les transitions et la clôture administrative',()=>{
 expect(next('OPEN',false)).toEqual(['TRIAGED'])
 expect(next('CLOSED',false)).toEqual([])
 expect(next('CLOSED',true)).toEqual(['OPEN'])
 expect(next('IN_PROGRESS',false)).toContain('RESOLVED')
})
it('valide et déduplique les liens',()=>{
 expect(links({detections:'3, 3',cloud:''})?.detection_ids).toEqual([3])
 expect(links({detections:'0',cloud:''})).toBeNull()
})
const c={id:'case',version:1,status:'TRIAGED',evidence:{wazuh:[{rule_id:'CS-FIM-001'}]}} as Case
const x={incident_id:'case',incident_version:1,requested_by:1,playbook:'a',playbook_version:1,status:'PENDING',expires_at:'2030-01-01T00:00:00Z',proposal:{scope:{incident_id:'case',proofs:[3]},playbook:{id:'a',version:1}}} as Approval
const admin={role:'admin',id:2}
it('exige une preuve compatible',()=>{
 expect(compatible(c,{source:'wazuh',selectors:['CS-FIM-001']} as Book)).toBe(true)
 expect(compatible(c,{source:'wazuh',selectors:['other']} as Book)).toBe(false)
})
it('refuse la décision du demandeur ou de l’analyste',()=>{
 expect(eligibility(x,c,admin,0).decide).toBe(true)
 expect(eligibility(x,c,{...admin,id:1},0).decide).toBe(false)
 expect(eligibility(x,c,{...admin,role:'analyst'},0).decide).toBe(false)
})
it('refuse une approbation périmée, consommée ou désynchronisée',()=>{
 const a={...x,decided_by:2,status:'APPROVED'}
 expect(eligibility(a,c,admin,0).simulate).toBe(true)
 expect(eligibility(a,c,admin,Date.parse(a.expires_at)).simulate).toBe(false)
 expect(eligibility({...a,status:'SIMULATED'},c,admin,0).simulate).toBe(false)
 expect(eligibility(a,{...c,version:2},admin,0).simulate).toBe(false)
})
it.each([401,403,409,422,429,503])('message sûr %i',code=>expect(message(new ApiError(code)).length).toBeGreaterThan(8))

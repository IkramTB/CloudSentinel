import {expect,it} from 'vitest'
import {identity,passwordError,csvSafe,validCase,account,retention} from '../src/services/office'
it('limite les identifiants et les rôles',()=>{
 expect(identity.test('soc-a.1')).toBe(true)
 expect(identity.test('<script>')).toBe(false)
 expect(account.safeParse({id:2,username:'lab',role:'operator',created_at:1,updated_at:1,last_login_at:null,active:1}).success).toBe(false)
})
it('contrôle la confirmation et le nombre de caractères Unicode',()=>{
 for(const n of [11,129])expect(passwordError('a'.repeat(n),'a'.repeat(n))).toBeTruthy()
 const p='😀'.repeat(12)
 expect(passwordError(p,p)).toBe('')
 expect(passwordError(p,p+'x')).toBeTruthy()
})
it('refuse les chemins dans un identifiant de rapport',()=>{
 expect(validCase.test('a'.repeat(32))).toBe(true)
 expect(validCase.test('../users')).toBe(false)
})
it('distingue la prévisualisation de la suppression',()=>{
 expect(retention.safeParse({dry_run:'false',limit_per_category:10,counts:{audit:1,expired_sessions:0,consumed_payloads:1}}).success).toBe(false)
})
const header='format_version,generated_at,name\r\n1,date,'
it.each(['=2','"  +2"', '-2','@x','"\tcmd"','"incomplet'])('bloque les cellules CSV non sûres %s',value=>expect(csvSafe(header+value)).toBe(false))
it('conserve les cellules neutralisées et multilignes',()=>{
 expect(csvSafe(header+"'+2")).toBe(true)
 expect(csvSafe(header+'"a,b\n""c"""')).toBe(true)
})

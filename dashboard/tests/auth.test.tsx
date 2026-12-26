// Réponses simulées uniquement pour les tests Vitest.
import {it,expect,vi,afterEach,describe} from 'vitest'
import {render,screen,cleanup,fireEvent,waitFor} from '@testing-library/react'
import {QueryClientProvider} from '@tanstack/react-query'
import {MemoryRouter} from 'react-router'
import {App} from '../src/App'
import {Badge,Empty,Result} from '../src/components/ui'
import {Login,loginMessage} from '../src/pages/Login'
import {ApiError,cache,clearSession,login,logout,me,request,useApi} from '../src/services/api'
import {duration,posture,techniqueIds,health} from '../src/services/contracts'

const mock=vi.fn()
function reply(data:unknown,status=200){return new Response(status===204?null:JSON.stringify(data),{status})}
function success(){
 vi.stubGlobal('fetch',mock)
 mock.mockResolvedValueOnce(reply({access_token:'a'.repeat(43),token_type:'bearer',expires_in:2})).mockResolvedValueOnce(reply({id:1,role:'analyst',username:'test'}))
}
afterEach(()=>{cleanup();clearSession();vi.useRealTimers();vi.unstubAllGlobals();mock.mockReset()})
describe('Contrats simulés',()=>{
 it('normalise uniquement l’identifiant du nouveau compte',async()=>{
  success()
  const password='  Test-fixture-Aa  '
  await login('  TeSt  ',password)
  expect(JSON.parse(mock.mock.calls[0][1].body)).toEqual({username:'test',password})
 })
 it.each([401,403,404,422,429,502,503])('erreur HTTP %i sans corps sensible',async code=>{
  vi.stubGlobal('fetch',mock.mockResolvedValue(reply({secret:'confidentiel'},code)))
  await expect(me()).rejects.toMatchObject({status:code,message:expect.not.stringContaining('confidentiel')})
 })
 it('rejette une réponse invalide',async()=>{
  vi.stubGlobal('fetch',mock.mockResolvedValue(reply({role:'operator'})))
  await expect(me()).rejects.toMatchObject({status:-1})
 })
 it('refuse une cible externe',async()=>{
  await expect(request('https://example.invalid',health)).rejects.toMatchObject({status:-1})
 })
 it('gère une panne réseau',async()=>{
  vi.stubGlobal('fetch',mock.mockRejectedValue(new Error()))
  await expect(me()).rejects.toMatchObject({status:0})
 })
 it('ne déduit pas de conformité sans contrôle',()=>{
  expect(posture.parse({counts:{},evaluated:0,compliance_rate:null}).compliance_rate).toBeNull()
  expect(duration(null)).toBe('Indéterminé')
  expect(duration(0)).toBe('0 s')
 })
 it('accepte les deux formats MITRE et les archives incomplètes',()=>{
  expect(techniqueIds('["T1001"]')).toEqual(['T1001'])
  expect(techniqueIds('{"technique_id":"T1001.002"}')).toEqual(['T1001.002'])
  expect(techniqueIds('invalide')).toEqual([])
 })
})
describe('Sessions et composants',()=>{
 it('connexion, Bearer en mémoire et vidage du cache',async()=>{
  success()
  expect((await login('test','fixture')).role).toBe('analyst')
  expect(mock.mock.calls[1][1].headers.Authorization).toMatch(/^Bearer /)
  cache.setQueryData(['secret'],1)
  mock.mockResolvedValueOnce(reply(null,204))
  await logout()
  expect(cache.getQueryData(['secret'])).toBeUndefined()
  expect(localStorage.length+sessionStorage.length).toBe(0)
 })
 it('expiration locale',async()=>{
  vi.useFakeTimers();success();await login('test','fixture')
  cache.setQueryData(['data'],1);vi.advanceTimersByTime(2001)
  expect(cache.getQueryData(['data'])).toBeUndefined()
 })
 it('révocation 401 purge les données',async()=>{
  success();await login('test','fixture');cache.setQueryData(['data'],1)
  mock.mockResolvedValueOnce(reply({},401));await expect(me()).rejects.toThrow()
  expect(cache.getQueryData(['data'])).toBeUndefined()
 })
 it('un profil non autorisé ne crée pas de session',async()=>{
  vi.stubGlobal('fetch',mock.mockResolvedValue(reply({username:'test',id:1,role:'operator'})))
  await expect(me()).rejects.toThrow()
 })
 it('protège une URL directe',()=>{
  vi.stubGlobal('fetch',mock.mockImplementation(async()=>reply({status:'healthy'})))
  render(<QueryClientProvider client={cache}><MemoryRouter initialEntries={['/detections/1']}><App/></MemoryRouter></QueryClientProvider>)
  expect(screen.getByText('Se connecter')).toBeDefined()
 })
 it('efface le mot de passe en cas de refus',async()=>{
  vi.stubGlobal('fetch',mock.mockImplementation(async(path:string)=>path.includes('/login')?reply({},401):reply({status:'healthy'})))
  render(<QueryClientProvider client={cache}><Login notice="" onLogin={vi.fn()}/></QueryClientProvider>)
  const field=screen.getByPlaceholderText('Votre mot de passe') as HTMLInputElement
  fireEvent.change(screen.getByPlaceholderText('Votre identifiant'),{target:{value:'test'}})
  fireEvent.change(field,{target:{value:'fixture'}})
  fireEvent.submit(field.form!)
  await waitFor(()=>expect(screen.getByRole('alert').textContent).toContain('incorrects'))
  expect(field.value).toBe('')
 })
 it('affiche du texte non fiable sans exécuter de balisage',()=>{
  const {container}=render(<><Badge text="<img onerror=alert(1)>"/><Empty/></>)
  expect(container.querySelector('img')).toBeNull()
  expect(screen.getByText('Aucune donnée disponible')).toBeDefined()
 })
 it('indique le chargement',()=>{
  vi.stubGlobal('fetch',mock.mockReturnValue(new Promise(()=>{})))
  function Probe(){return <Result q={useApi('/health/live',health)}>{d=>d.status}</Result>}
  render(<QueryClientProvider client={cache}><Probe/></QueryClientProvider>)
  expect(screen.getByLabelText('Chargement')).toBeDefined()
 })
})

function renderLogin(){
 render(<QueryClientProvider client={cache}><Login notice="" onLogin={vi.fn()}/></QueryClientProvider>)
}
it('bloque les champs vides et focalise le premier champ',()=>{
 vi.stubGlobal('fetch',mock.mockReturnValue(new Promise(()=>{})))
 renderLogin()
 fireEvent.click(screen.getByText('Se connecter'))
 expect(screen.getAllByRole('alert')).toHaveLength(2)
 expect(document.activeElement).toBe(screen.getByLabelText('Identifiant'))
 expect(mock.mock.calls.some(([p])=>p==='/api/auth/login')).toBe(false)
})
it('ne distingue pas les identifiants invalides des comptes non autorisés',()=>{
 expect(loginMessage(new ApiError(401))).toBe(loginMessage(new ApiError(403)))
})
it.each([[429,'Trop de tentatives'],[503,'indisponible'],[0,'réseau']] as const)('message de connexion %i',(code,message)=>{
 expect(loginMessage(new ApiError(code))).toContain(message)
})
it('annonce la dégradation uniquement si le service ready répond 503 et live est positif',async()=>{
 vi.stubGlobal('fetch',mock.mockImplementation(async(path:string)=>path.endsWith('live')?reply({status:'healthy'}):reply({},503)))
 renderLogin()
 expect(await screen.findByText('Services dégradés')).toBeDefined()
 expect(screen.getByText('API active')).toBeDefined()
})
it('ne soumet pas deux fois et efface le secret pendant la requête',()=>{
 vi.stubGlobal('fetch',mock.mockReturnValue(new Promise(()=>{})))
 renderLogin()
 const field=screen.getByLabelText('Mot de passe') as HTMLInputElement
 fireEvent.change(screen.getByLabelText('Identifiant'),{target:{value:'test'}})
 fireEvent.change(field,{target:{value:crypto.randomUUID()}})
 fireEvent.submit(field.form!)
 fireEvent.submit(field.form!)
 expect(field.value).toBe('')
 expect(mock.mock.calls.filter(([p])=>p==='/api/auth/login')).toHaveLength(1)
 expect((screen.getByText('Connexion en cours…') as HTMLButtonElement).disabled).toBe(true)
})

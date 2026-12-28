import {test,expect,type Page} from '@playwright/test'
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs'
const root=process.env.CS_PFA==='1'?'../reports/cloture_pfa/e2e/office/':process.env.CS_DIAGNOSTIC==='1'?'../reports/frontend/diagnostic_cloud/office/':'../reports/frontend/f5_f6/'
const names=["fig_f5_01_admin_overview.png","fig_f5_02_users_roles.png","fig_f5_03_user_creation.png","fig_f5_04_user_details.png","fig_f5_05_role_modification.png","fig_f5_06_account_deactivation.png","fig_f5_07_rbac_matrix.png","fig_f5_08_audit_logs.png","fig_f5_09_audit_details.png","fig_f5_10_retention_preview.png","fig_f5_11_retention_result.png","fig_f5_12_reports.png","fig_f5_13_csv_export.png","fig_f5_14_json_export.png","fig_f5_15_my_profile.png","fig_f5_16_account_security.png","fig_f5_17_system_health.png","fig_f6_01_application_complete.png","fig_f6_02_admin_navigation.png","fig_f6_03_analyst_navigation.png","fig_f6_04_observer_navigation.png","fig_f6_05_scenario_soc.png","fig_f6_06_scenario_cloud.png","fig_f6_07_scenario_incident.png","fig_f6_08_scenario_soar.png","fig_f6_09_backend_tests.png","fig_f6_10_frontend_tests.png","fig_f6_11_playwright.png","fig_f6_12_production_build.png","fig_f6_13_system_readiness.png","fig_f6_14_integrite_sqlite.png","fig_f6_15_responsive_mobile.png","fig_f6_16_responsive_tablette.png"]
const formats=[[1920,1080],[1536,864],[1366,768],[820,1180],[390,844]]
async function stable(p:Page){
 await expect(p.locator('.office')).toBeVisible()
 await expect(p.locator('.skeleton')).toHaveCount(0)
 await p.evaluate(()=>document.fonts.ready)
 await p.waitForTimeout(220)
}
async function go(p:Page,path:string){
 await p.evaluate(u=>{history.pushState(null,'',u);dispatchEvent(new PopStateEvent('popstate'))},path)
 await stable(p)
}
async function photo(p:Page,n:number,all=false){
 await stable(p)
 await expect(p.getByRole('alert')).toHaveCount(0)
 expect(await p.locator('.office input').evaluateAll(nodes=>nodes.every(el=>!(el instanceof HTMLInputElement&&el.autocomplete.includes('password')&&el.value)))).toBe(true)
 for(const el of await p.locator('.office :is(input,select):visible').all())await expect(el).toHaveAccessibleName(/\S/)
 const name=names[n-1]
 await p.evaluate(()=>scrollTo(0,0))
 if(process.env.CS_PFA!=='1')await p.screenshot({path:root+'captures/'+name,fullPage:true,animations:'disabled'})
 if(all&&!process.env.CS_QUICK){
  for(const [width,height] of formats){
   await p.setViewportSize({width,height})
   await stable(p)
   expect(await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth),name+' '+width).toBeLessThanOrEqual(0)
   if(process.env.CS_PFA!=='1')await p.screenshot({path:root+'responsive/'+width+'_'+name,fullPage:true,animations:'disabled'})
  }
  await p.setViewportSize({width:1440,height:900})
 }
}
const base='http://127.0.0.1:15173/api/'
const json={'Content-Type':'application/json'}
async function auth(username:string,password:string,code=200){
 const r=await fetch(base+'auth/login',{method:'POST',headers:json,body:JSON.stringify({username,password})})
 expect(r.status).toBe(code)
 return {...json,Authorization:'Bearer '+(code===200?(await r.json()).access_token:'')}
}
export function officeTests(enter:(p:Page,role:string)=>Promise<void>,key:string){
 mkdirSync(root+'captures',{recursive:true})
 test('F5 nouveaux comptes : création puis connexion et révocation pour chaque rôle',async({page:p})=>{
  await enter(p,'admin')
  p.on('dialog',d=>d.accept())
  const roles=['observer','analyst','admin']
  for(const role of roles){
   await go(p,'/admin/new')
   await p.locator('[name=username]').fill('Lab-'+role)
   await p.locator('[name=role]').selectOption(role)
   for(const id of ['password','confirm'])await p.locator('#'+id).fill(key+role)
   const created=p.waitForResponse(r=>r.url().endsWith('/api/users')&&r.request().method()==='POST')
   await p.getByRole('button',{name:'Créer le compte'}).click()
   expect((await created).status()).toBe(201)
   await expect(p.getByText(/Compte créé ·/)).toBeVisible()
  }
  const leave=async()=>{
   const end=p.waitForResponse(r=>r.url().endsWith('/auth/logout'))
   await p.getByRole('button',{name:'Déconnexion'}).click()
   expect((await end).status()).toBe(204)
   await expect(p.locator('#login-user')).toBeVisible()
  }
  await leave()
  for(const role of roles){
   await p.locator('#login-user').fill(role==='observer'?'lab-observer':' Lab-'+role+' ')
   await p.locator('#login-password').fill(key+role)
   const me=p.waitForResponse(r=>r.url().endsWith('/auth/me'))
   await p.getByRole('button',{name:'Se connecter'}).click()
   expect((await (await me).json()).role).toBe(role)
   await expect(p.getByRole('heading',{name:'SOC Overview'})).toBeVisible()
   await p.evaluate(()=>{history.pushState(null,'','/admin/users');dispatchEvent(new PopStateEvent('popstate'))})
   if(role==='admin')await stable(p)
   else await expect(p).toHaveURL('http://127.0.0.1:15173/')
   await leave()
  }
 })
 test('F5 administration et restitution sur copie',async({page:p})=>{
  test.setTimeout(240000)
  p.setDefaultTimeout(12000)
  await p.setViewportSize({width:1440,height:900})
  const metrics:{page:string,ms:number}[]=[],latencies:number[]=[]
  p.on('requestfinished',r=>{if(r.url().includes('/api/')&&r.timing().responseEnd>=0)latencies.push(r.timing().responseEnd)})
  const start=Date.now()
  await enter(p,'admin')
  metrics.push({page:'Connexion et SOC',ms:Date.now()-start})
  expect(await p.getByText('Base isolée',{exact:true}).count()).toBeGreaterThan(0)
  p.on('dialog',d=>d.accept())
  const button=(name:string)=>p.getByRole('button',{name,exact:true})
  const send=async(label:string,path:string,status:number)=>{
   const wait=p.waitForResponse(r=>new URL(r.url()).pathname.endsWith(path)&&r.request().method()!=='GET',{timeout:18000})
   await button(label).click()
   const r=await wait
   expect(r.status()).toBe(status)
   await stable(p)
  }
  for(const path of ['/admin','/admin/users','/reports','/system-health']){
   const t=Date.now()
   await p.evaluate(u=>{history.pushState(null,'',u);dispatchEvent(new PopStateEvent('popstate'))},path)
   await expect(p.locator('.office')).toBeVisible()
   await expect(p.locator('.skeleton')).toHaveCount(0)
   await p.evaluate(()=>new Promise<void>(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>r()))))
   metrics.push({page:path,ms:Date.now()-t})
  }
  writeFileSync(root+'performance.json',JSON.stringify({metrics,latencies},null,2))
  await go(p,'/admin');await photo(p,1,true)
  await go(p,'/admin/users');await photo(p,2,true)
  await go(p,'/admin/new');await photo(p,3,true)
  const password=key+'lab',username='lab-review'
  const fill=async(confirm:string)=>{
   await p.locator('[name=username]').fill(username)
   await p.locator('[name=role]').selectOption('analyst')
   await p.locator('#password').fill(password)
   await p.locator('#confirm').fill(confirm)
  }
  await fill('incorrect')
  await button('Créer le compte').click()
  await expect(p.getByRole('alert')).toContainText('diffèrent')
  await fill(password);await send('Créer le compte','/users',201)
  await fill(password);await send('Créer le compte','/users',409)
  await expect(p.getByRole('alert')).toBeVisible()
  const headers=await auth(username,password)
  const me=await (await fetch(base+'auth/me',{headers})).json()
  expect(me.role).toBe('analyst')
  expect((await fetch(base+'users',{headers})).status).toBe(403)
  await go(p,'/admin/users');await button(username).click();await photo(p,4)
  await p.getByLabel('Nouveau rôle').selectOption('observer');await photo(p,5)
  await send('Modifier le rôle','/users/'+me.id,200)
  expect((await fetch(base+'auth/me',{headers})).status).toBe(401)
  const h=await auth(username,password)
  await send('Désactiver','/users/'+me.id,200);await expect(button('Activer')).toBeVisible();await photo(p,6)
  expect((await fetch(base+'auth/me',{headers:h})).status).toBe(401)
  await auth(username,password,401)
  await send('Activer','/users/'+me.id,200)
  const admin=await auth('soc-admin',key+'admin')
  const self=await (await fetch(base+'auth/me',{headers:admin})).json()
  expect((await fetch(base+'users/'+self.id,{headers:admin,method:'PATCH',body:JSON.stringify({active:false})})).status).toBe(409)
  await go(p,'/admin/permissions');await photo(p,7,true)
  await go(p,'/admin/audit');await photo(p,8,true)
  await p.locator('.office tbody button').first().click();await photo(p,9)
  await go(p,'/admin/retention')
  await send('Prévisualiser','/retention',200);await photo(p,10,true)
  await send('Exécuter la purge','/retention',200)
  await expect(p.getByText('Purge exécutée')).toBeVisible();await photo(p,11)
  const events=(await (await fetch(base+'audit',{headers:admin})).json()).items.map((x:{event:string})=>x.event)
  expect(events).toEqual(expect.arrayContaining(['retention.preview','retention.applied','user.created']))
  await go(p,'/reports');await photo(p,12,true)
  for(const [i,type] of ['csv','json'].entries()){
   await p.locator('[name=format]').selectOption(type)
   const completed=p.waitForEvent('download',{timeout:15000})
   await button('Télécharger').click()
   const file=await completed
   expect(file.suggestedFilename()).toBe('cloudsentinel-detections.'+type)
   const body=readFileSync(await file.path(),'utf8')
   if(i)expect(JSON.parse(body).items.length).toBeGreaterThan(0)
   else expect(body.startsWith('format_version,generated_at')).toBe(true)
   await photo(p,13+i)
  }
  await go(p,'/account');await photo(p,15,true)
  await go(p,'/account/security');await photo(p,16,true)
  await go(p,'/system-health');await photo(p,17,true)
  await button('Déconnexion').click()
  await expect(button('Se connecter')).toBeVisible()
 })
 for(const role of ['analyst','observer'])test('F5 accès direct '+role,async({page:p})=>{
  await enter(p,role)
  const denied=['/admin','/admin/users','/admin/new','/admin/permissions','/admin/audit','/admin/retention']
  if(role==='observer')denied.push('/reports','/system-health','/cloud','/incidents')
  const calls:string[]=[]
  p.on('request',r=>{if(/\/api\/(users|audit|retention)/.test(r.url()))calls.push('interdit')})
  for(const path of denied){
   await p.evaluate(u=>{history.pushState(null,'',u);dispatchEvent(new PopStateEvent('popstate'))},path)
   await expect(p).toHaveURL('http://127.0.0.1:15173/')
  }
  expect(calls).toEqual([])
  await go(p,'/account');await expect(p.getByText('Mon compte')).toBeVisible()
  await go(p,'/account/security')
  const headers=await auth('soc-'+role,key+role)
  for(const path of ['audit','users','retention',...(role==='observer'?['cloud/assets','incidents','reports/detections']:[])]){
   expect((await fetch(base+path,{headers,...(path==='retention'?{method:'POST',body:'{}'}:{})})).status).toBe(403)
  }
  await p.getByRole('button',{name:'Déconnexion'}).click()
 })
 test('F5 changement du mot de passe et révocation',async({page:p})=>{
  test.setTimeout(150000)
  // Laisser expirer la fenêtre des connexions précédentes sans modifier le quota serveur.
  await p.waitForTimeout(61000)
  p.on('dialog',d=>d.accept())
  await enter(p,'observer')
  const previous=await auth('soc-observer',key+'observer')
  const change=async(old:string,code:number)=>{
   await go(p,'/account/security')
   await p.locator('#current_password').fill(old)
   await p.locator('#password').fill(key+'new')
   await p.locator('#confirm').fill(key+'new')
   const event=p.waitForResponse(r=>r.url().endsWith('/auth/change-password'))
   await p.getByRole('button',{name:'Modifier le mot de passe'}).click()
   expect((await event).status()).toBe(code)
   await expect(p.getByRole('button',{name:'Se connecter'})).toBeVisible()
  }
  await change('incorrect',401)
  await enter(p,'observer')
  await change(key+'observer',204)
  expect((await fetch(base+'auth/me',{headers:previous})).status).toBe(401)
  await auth('soc-observer',key+'observer',401)
  const headers=await auth('soc-observer',key+'new')
  expect((await fetch(base+'auth/logout',{headers,method:'POST'})).status).toBe(204)
  expect((await fetch(base+'auth/me',{headers})).status).toBe(401)
 })
}

import {operations} from './operations'
import {test,expect,chromium,type Page} from '@playwright/test'
import {spawn,type ChildProcess} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {once} from 'node:events'
import {mkdirSync} from 'node:fs'
const key=randomBytes(32).toString('hex')
import {officeTests} from './office'
const finalReview=process.env.CS_LAYOUT==='f5_f6'
import {cloudRender} from './cloud-render'
const diagnostic=process.env.CS_DIAGNOSTIC==='1'
const closing=finalReview||process.env.CS_LAYOUT==='cloture_f3_f4'
const extended=closing||process.env.CS_LAYOUT==='f3_f4'
const closure=extended||process.env.CS_LAYOUT==='cloture'
const authReview=closure||process.env.CS_LAYOUT==='auth'
const pfa=process.env.CS_PFA==='1'
const evidence=pfa?'../cloture_pfa/e2e/reference':diagnostic?'diagnostic_cloud/reference':finalReview?'f5_f6/reference':closing?'cloture_f3_f4/reference':extended?'f3_f4/reference':closure?'cloture_f1_f2':'authentification_finale'
const root=pfa?'../cloture_pfa/e2e/'+(process.env.CS_LAYOUT==='portfolio'?'portfolio':finalReview?'f5_f6':'cloud_probe'):process.env.CS_LAYOUT==='portfolio'?'f5_f6/portfolio':authReview?evidence+'/verification':process.env.CS_LAYOUT==='harmonisation'?'harmonisation':
 process.env.CS_LAYOUT==='draft'?'validation_visuelle/iteration1':
 process.env.CS_LAYOUT==='final'?'validation_visuelle/finale':
 process.env.CS_FINAL_REVIEW==='1'?'recette_finale':'refonte_visuelle'
const captures='../reports/frontend/'+root+'/captures/'
const review='../reports/frontend/'+root+'/recette/'
mkdirSync(review,{recursive:true})
const figures:Record<string,string>={
 '01_login':'01_login','02_soc_overview':'02_soc_overview','03_threat_analytics':'03_threat_analytics',
 '04_detections':'04_detections','05_detection_details':'05_detection_details','06_mitre_attack':'06_mitre_attack',
 '07_sidebar':'07_sidebar','08_desktop_full':'08_desktop_full','10_responsive_tablet':'09_tablette','11_responsive_mobile':'10_mobile'
}
mkdirSync(captures,{recursive:true})
let server:ChildProcess
test.beforeAll(async({request})=>{
 const probe=()=>request.get('http://127.0.0.1:18081/health/live',{timeout:2000}).then(r=>r.status()===200).catch(()=>false)
 expect(await probe()).toBe(false)
 server=spawn('wsl.exe',['-d','Ubuntu-24.04','--exec','env','TMPDIR=/mnt/d/CloudSentinel/reports/cloture_pfa','PYTHONPATH=../backend','CLOUDSENTINEL_PROFILE=development','CLOUDSENTINEL_DOCS=false','../backend/.venv/bin/python','-B','tests/isolated_api.py',...(process.env.CS_LAYOUT==='portfolio'?['--portfolio']:[])],{stdio:['pipe','ignore','pipe']})
 server.stderr?.on('data',()=>{})
 server.stdin!.write(key+'\n')
 await expect.poll(probe,{timeout:85000}).toBe(true)
 expect((await request.get('/api/auth/me')).status()).toBe(401)
})
test.afterAll(async()=>{if(server?.exitCode===null){server.stdin?.end('stop\n');await once(server,'exit')}})
async function snap(page:Page,name:string){
 await expect(page.locator('.skeleton')).toHaveCount(0)
 await expect(page.locator('.status.muted')).toHaveCount(0)
 await expect(page.getByText('Actualisation…')).toHaveCount(0)
 await page.mouse.move(1,1)
 await page.evaluate(()=>document.fonts.ready)
 await page.waitForTimeout(450)
 await expect(page.getByRole('alert')).toHaveCount(0)
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true)
 const path=figures[name]?captures+'fig_ui'+figures[name]+'.png':review+name+'.png'
 if(!pfa||figures[name])await page.screenshot({path,fullPage:true,animations:'disabled'})
}
async function responsive(page:Page,name:string){
 if(!closure&&process.env.CS_LAYOUT!=='harmonisation')return
 for(const [width,height] of [[1920,1080],[1536,864],[1366,768],[820,1180],[390,844]]){
  await page.setViewportSize({width,height})
  await snap(page,name+'_'+width)
  if(width===390&&name==='04_detections'){
   const link=page.getByText('Consulter').first()
   await expect(link).toBeVisible()
   const box=await link.boundingBox()
   expect(box!.x+box!.width).toBeLessThanOrEqual(width)
  }
 }
 await page.setViewportSize({width:1440,height:900})
}
async function enter(page:Page,role:string){
 await page.goto('/login')
 await expect(page.getByText('Validation · Base isolée')).toBeVisible()
 await page.getByLabel('Identifiant').fill('soc-'+role)
 await page.locator('input[type=password]').fill(key+role)
 await page.getByRole('button',{name:'Se connecter'}).click()
 await expect(page.getByRole('heading',{name:'SOC Overview'})).toBeVisible()
 await expect(page.locator('.kpi').first()).toContainText('55')
 expect(await page.evaluate(()=>[localStorage.length,sessionStorage.length])).toEqual([0,0])
}
test('connexion, analyse, détections, détail, MITRE et déconnexion',async({page})=>{
 if(pfa)test.setTimeout(360000)
 await page.setViewportSize({width:1440,height:900})
 await page.goto('/detections/1')
 await expect(page).toHaveURL(/login$/)
 await snap(page,'01_login')
 await enter(page,'admin')
 await snap(page,'02_soc_overview')
 await page.getByRole('button',{name:'SQLite'}).click()
 await expect(page.getByText(/Stockage local/)).toBeVisible()
 await page.getByRole('button',{name:'SQLite'}).click()
 await page.getByLabel('Source temporelle').selectOption('cloud')
 await expect(page.getByLabel('Sévérité temporelle')).toHaveCount(0)
 await page.getByLabel('Source temporelle').selectOption('wazuh')
 await page.getByLabel('Sévérité temporelle').selectOption('medium')
 await page.getByLabel('Sévérité temporelle').selectOption('')
 for(const [width,height] of [[1366,768],[1536,864],[1920,1080]]){
  await page.setViewportSize({width,height})
  await snap(page,width===1920?'08_desktop_full':'desktop_'+width)
  const heading=await page.locator('.flow h2').boundingBox()
  const note=await page.locator('.mapNote').boundingBox()
  expect(note!.y).toBeGreaterThanOrEqual(heading!.y+heading!.height)
  expect(await page.locator('.apiJunction span').evaluate(el=>el.getClientRects().length===1 && el.clientHeight<25)).toBe(true)
  if(process.env.CS_LAYOUT&&!pfa)await page.screenshot({path:review+'viewport_'+width+'.png'})
  expect(await page.locator('.cockpit').evaluate(el=>getComputedStyle(el).gridTemplateColumns.split(' ').length)).toBe(3)
 }
 await page.setViewportSize({width:1440,height:900})
 await page.getByLabel('Développer la navigation').click()
 await snap(page,'07_sidebar')
 await page.getByLabel('Replier la navigation').click()
 await page.getByRole('link',{name:'Threat Analytics'}).click()
 await expect(page.getByRole('heading',{name:'Threat Analytics',exact:true})).toBeVisible()
 await page.getByLabel('Période').selectOption('30')
 await expect(page.locator('.chart svg').first()).toBeVisible()
 await snap(page,'03_threat_analytics')
 await responsive(page,'03_threat_analytics')
 await page.getByRole('link',{name:'Detections'}).click()
 await expect(page.locator('tbody tr')).toHaveCount(10)
 await snap(page,'04_detections')
 await responsive(page,'04_detections')
 await page.getByLabel('Suivante').click()
 await expect(page.locator('.pagination small')).toHaveText(/^Page 2(?: ·|$)/)
 await expect(page.locator('tbody tr')).toHaveCount(10)
 await page.getByLabel('Règle',{exact:true}).fill('TEST-001')
 await page.getByLabel('Tri').selectOption('risk')
 await page.getByRole('button',{name:'Rechercher'}).click()
 await expect(page.locator('tbody tr')).toHaveCount(1)
 await page.getByText('Consulter').click()
 await expect(page.getByText('Événements sources')).toBeVisible()
 await snap(page,'05_detection_details')
 await responsive(page,'05_detection_details')
 await page.getByRole('link',{name:'MITRE ATT&CK'}).click()
 await expect(page.getByRole('heading',{name:'MITRE ATT&CK',exact:true})).toBeVisible()
 await page.getByLabel('Période').selectOption('30')
 await expect(page.locator('tbody tr').first()).toContainText('T1112')
 await snap(page,'06_mitre_attack')
 await responsive(page,'06_mitre_attack')
 await page.getByLabel('Déconnexion').click()
 await expect(page).toHaveURL(/login$/)
 await page.goBack()
 await expect(page.getByText('Se connecter')).toBeVisible()
})
for(const [i,role] of ['admin','analyst','observer'].entries()){
 test('permissions et navigation '+role,async({page})=>{
  const paths:string[]=[]
  page.on('request',r=>paths.push(new URL(r.url()).pathname))
  await enter(page,role)
  await expect(page.getByText(/Users & Roles/)).toHaveCount(i===0?1:0)
  await expect(page.getByText('Posture Cloud')).toHaveCount(i===2?0:1)
  await page.getByRole('button',{name:'Profil'}).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await snap(page,'0'+(7+i)+'_'+role+'_navigation')
  if(i===2){
   await page.getByRole('link',{name:'Detections'}).click()
   await expect(page.locator('tbody tr')).toHaveCount(10)
   await expect(page.getByText('Consulter')).toHaveCount(0)
   expect(paths.some(p=>/posture|incidents|sources|detections\/search/.test(p))).toBe(false)
  }
  if(i===1){
   await page.setViewportSize({width:820,height:1180})
   await snap(page,'10_responsive_tablet')
   await page.setViewportSize({width:390,height:844})
   await snap(page,'11_responsive_mobile')
   await page.getByLabel('Ouvrir la navigation').click()
   await page.getByRole('link',{name:'Detections'}).click()
   await expect(page.locator('tbody tr')).toHaveCount(10)
  }
  await page.reload()
  await expect(page.getByText('Se connecter')).toBeVisible()
 })
}

test('FastAPI refuse les identifiants invalides, le détail observateur et la session révoquée',async()=>{
 const base='http://127.0.0.1:15173/api/'
 const authenticate=(password:string)=>fetch(base+'auth/login',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({username:'soc-observer',password})})
 expect((await authenticate('invalid-fixture')).status).toBe(401)
 const res=await authenticate(key+'observer')
 expect(res.status).toBe(200)
 const headers={Authorization:'Bearer '+(await res.json()).access_token}
 for(const path of ['detections/search','detections/1','dashboard/posture','dashboard/incidents','users']){
  expect((await fetch(base+path,{headers})).status).toBe(403)
 }
 expect((await fetch(base+'auth/logout',{method:'POST',headers})).status).toBe(204)
 expect((await fetch(base+'auth/me',{headers})).status).toBe(401)
})

if(authReview){
 const folder='../reports/frontend/'+evidence+'/captures/'
 mkdirSync(folder,{recursive:true})
 const degraded=process.env.CS_EXPECT_DEGRADED==='1'
 const healthLabel=degraded?'Services dégradés':'Services prêts'
 test('Connexion • clavier, affichage, refus réel, indisponibilité et formats'+(degraded?' · amont dégradé':''),async({page,context})=>{
  if(pfa)test.setTimeout(240000)
  const user=page.getByLabel('Identifiant'),pass=page.locator('#login-password')
  const submit=page.getByRole('button',{name:'Se connecter'})
  const photo=async(name:string)=>{
   await expect(pass).toHaveValue('')
   await page.mouse.move(1,1)
   await page.screenshot({path:folder+'fig_auth'+name+'.png',animations:'disabled',fullPage:true})
  }
  await page.goto('/login')
  await expect(page.getByText(healthLabel)).toBeVisible()
  await expect(page.getByText('API active')).toBeVisible()
  for(const [width,height] of [[1920,1080],[1536,864],[1366,768],[820,1180],[390,844]]){
   await page.setViewportSize({width,height})
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth&&document.documentElement.scrollHeight<=innerHeight)).toBe(true)
   if(width===1920){
    await photo('01_login_desktop')
    await page.locator('.hero').screenshot({path:folder+'fig_auth02_login_radar.png',animations:'disabled'})
   }else if(width===820)await photo('06_login_tablette')
   else if(width===390)await photo('07_login_mobile')
   else await page.screenshot({path:review+'login_'+width+'.png',animations:'disabled'})
  }
  await page.setViewportSize({width:1536,height:864})
  await expect(page.locator('.sweep')).toHaveCSS('animation-name','cs-scan')
  await page.emulateMedia({reducedMotion:'reduce'})
  await expect(page.locator('.sweep')).toHaveCSS('animation-name','none')
  await submit.click()
  await expect(page.getByRole('alert')).toHaveCount(2)
  await expect(user).toBeFocused()
  await user.fill('soc-observer')
  await page.keyboard.press('Tab')
  await expect(pass).toBeFocused()
  await page.keyboard.press('Tab')
  await page.keyboard.press('Enter')
  await expect(pass).toHaveAttribute('type','text')
  await page.keyboard.press('Enter')
  await expect(pass).toHaveAttribute('type','password')
  const cdp=await context.newCDPSession(page)
  await cdp.send('Network.enable')
  await cdp.send('Network.emulateNetworkConditions',{offline:false,latency:1800,downloadThroughput:-1,uploadThroughput:-1})
  await pass.fill(randomBytes(30).toString('hex'))
  const response=page.waitForResponse(r=>r.url().endsWith('/api/auth/login'))
  await submit.click()
  await expect(page.getByText('Connexion en cours…')).toBeDisabled()
  await photo('04_login_loading')
  expect((await response).status()).toBe(401)
  await expect(page.getByRole('alert')).toContainText('Identifiants incorrects')
  await cdp.detach()
  await expect(page.getByText(healthLabel)).toBeVisible()
  await photo('03_login_error')
  await page.reload()
  await expect(page.getByText(healthLabel)).toBeVisible()
  await context.setOffline(true)
  try{
   await page.getByLabel('Vérifier les services').click()
   await expect(page.getByText('API indisponible')).toBeVisible()
   await expect(page.getByText('Services indisponibles')).toBeVisible()
   await photo('05_login_services_indisponibles')
  }finally{await context.setOffline(false)}
  await page.getByLabel('Vérifier les services').click()
  await expect(page.getByText(healthLabel)).toBeVisible()
 })
 for(const channel of ['chrome','msedge']){
  test('Style autofill via DevTools • '+channel,async()=>{
   const browser=await chromium.launch({channel})
   try{
    const p=await browser.newPage()
    await p.goto('http://127.0.0.1:15173/login')
    await p.getByLabel('Identifiant').fill('soc-observer')
    const dev=await p.context().newCDPSession(p)
    await dev.send('DOM.enable');await dev.send('CSS.enable')
    const {root}=await dev.send('DOM.getDocument')
    for(const selector of ['#login-user','#login-password']){
     const field=p.locator(selector)
     const {nodeId}=await dev.send('DOM.querySelector',{nodeId:root.nodeId,selector})
     await dev.send('CSS.forcePseudoState',{nodeId,forcedPseudoClasses:['autofill']})
     await field.focus()
     await expect(field).toHaveCSS('-webkit-text-fill-color','rgb(242, 244, 245)')
     await expect(field).toHaveCSS('box-shadow',/rgb\(8, 14, 16\).*1000px/)
     await expect(field.locator('..')).toHaveCSS('border-top-color','rgb(45, 212, 191)')
    }
    await p.locator('form').screenshot({path:review+channel+'-autofill.png',animations:'disabled'})
   }finally{await browser.close()}
  })
 }
}
if(process.env.CS_LAYOUT==='cloud_probe')cloudRender(key)
if(extended)operations(enter,key)
if(finalReview)officeTests(enter,key)
if(process.env.CS_LAYOUT==='portfolio')test('F6 portfolio des cinq playbooks',async({page:analyst,browser})=>{
 test.setTimeout(180000)
 const admin=await browser.newPage({baseURL:'http://127.0.0.1:15173',locale:'fr-FR'})
 for(const p of [analyst,admin]){
  p.setDefaultTimeout(16000)
  p.on('dialog',d=>d.accept())
 }
 const go=async(p:Page,path:string)=>p.evaluate(u=>{history.pushState(null,'',u);dispatchEvent(new PopStateEvent('popstate'))},path)
 try{
  await enter(analyst,'analyst')
  await enter(admin,'admin')
  for(const book of ['auth-failures','windows-registry','security-group','bucket-exposure','iam-change']){
   await go(analyst,'/incidents')
   await analyst.getByRole('link',{name:'Exercice '+book}).click()
   const id=new URL(analyst.url()).pathname.split('/').pop()
   await analyst.locator('select[name=playbook]').selectOption(book)
   await analyst.getByLabel('Justification').fill('Exercice de soutenance')
   await analyst.getByRole('button',{name:'Demander l’approbation'}).click()
   await expect(analyst.getByText(/Demande enregistrée/)).toBeVisible()
   await go(admin,'/approvals?incident='+id)
   await admin.getByLabel('Motif de décision').fill('Périmètre vérifié')
   const approval=admin.waitForResponse(r=>r.url().endsWith('/approve'))
   await admin.getByRole('button',{name:'Enregistrer la décision'}).click()
   expect((await approval).status()).toBe(200)
   await go(analyst,'/simulations?incident='+id)
   const simulated=analyst.waitForResponse(r=>r.url().endsWith('/simulate'))
   await analyst.getByRole('button',{name:'Simuler la réponse'}).click()
   expect((await (await simulated).json()).simulation.external_actions).toBe(0)
   await expect(analyst.getByText(/Simulation consignée/)).toBeVisible()
   await expect(analyst.getByText('0 action externe')).toBeVisible()
   console.log(book,'OK · analyste et administrateur distincts · simulation et journal · 0 action externe')
  }
 }finally{await admin.close()}
})

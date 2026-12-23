import {test,expect,type Page} from '@playwright/test'
import {mkdirSync,writeFileSync} from 'node:fs'

const finalPfa=process.env.CS_PFA==='1'
const dir=finalPfa?'../reports/cloture_pfa/e2e/chrome/':'../reports/frontend/diagnostic_cloud/'
const main='http://127.0.0.1:5173'
const isolated='http://127.0.0.1:18081'
const groups=[
 ['/intelligence','Threat Intelligence'],
 ['/cloud','Cloud Overview'],['/cloud/assets','Cloud Assets'],['/cloud/posture','Cloud Posture'],
 ['/cloud/collections','Collectes Cloud'],['/cloud/sources','Data Sources'],['/cloud/imports','Imports Cloud'],
 ['/cloud/behavior','Behavioral Analytics'],['/response','Incidents Overview'],['/incidents','Incidents'],
 ['/playbooks','Playbooks'],['/approvals','Approbations'],['/simulations','Simulations SOAR'],
 ['/reports','Reports & Exports'],['/system-health','System Health']
]
const administration=[
 ['/admin','Administration'],['/admin/users','Users & Roles'],['/admin/new','Créer un compte'],
 ['/admin/audit','Audit Logs'],['/admin/retention','Data Retention'],['/admin/permissions','Matrice RBAC']
]
const common=[['/analytics','Threat Analytics'],['/mitre','MITRE ATT&CK'],['/detections','Detections'],['/account','My Profile'],['/account/security','Account Security']]
async function loginPage(p:Page){
 await expect(p).toHaveURL(main+'/login')
 await expect(p.getByRole('button',{name:'Se connecter'})).toBeVisible()
 await expect(p.locator('#root')).not.toBeEmpty()
}
export function cloudRender(key:string){
 mkdirSync(dir,{recursive:true})
 const degraded=process.env.CS_EXPECT_DEGRADED==='1'
 test('Rendu principal · navigation réelle et sessions privées'+(degraded?' · services dégradés':''),async({browser})=>{
  test.setTimeout(finalPfa?540000:240000)
  const context=await browser.newContext({locale:'fr-FR',serviceWorkers:'block',viewport:finalPfa?{width:1920,height:1080}:{width:1536,height:864}})
  const errors:string[]=[],verified:string[]=[]
  let forwarded=0
  // Seules les ressources de l’interface proviennent de Vite 5173.
  // Aucune authentification ne doit tomber sur le proxy de la base réelle.
  await context.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url())
   if(url.origin!==main)return route.abort()
   if(/^\/(api|health)(\/|$)/.test(url.pathname)){
    const response=await route.fetch({url:isolated+url.pathname+url.search,maxRedirects:0})
    forwarded++
    return route.fulfill({response})
   }
   if(req.method()!=='GET')return route.abort()
   return route.continue()
  })
  const p=await context.newPage()
  p.setDefaultTimeout(finalPfa?60000:15000)
  p.on('pageerror',e=>errors.push(e.name))
  let unavailable=0
  p.on('console',m=>{
   if(m.type()!=='error')return
   if(degraded&&m.location().url===main+'/health/ready'&&m.text().includes('503'))return
   errors.push('console '+new URL(m.location().url||main).pathname)
  })
  p.on('response',r=>{
   if(degraded&&r.url()===main+'/health/ready'&&r.status()===503){unavailable++;return}
   if(r.status()>=400)errors.push(r.status()+' '+new URL(r.url()).pathname)
  })
  p.on('requestfailed',r=>{if(r.failure()?.errorText!=='net::ERR_ABORTED')errors.push('network '+new URL(r.url()).pathname)})
  const cdp=await context.newCDPSession(p)
  async function capture(name:string){
   if(!finalPfa||!['soc-admin','mitre','detections','details'].includes(name))return
   await p.evaluate(()=>document.fonts.ready)
   await p.mouse.move(1,1)
   await p.waitForTimeout(400)
   await p.screenshot({path:dir+name+'.png',animations:'disabled',fullPage:true})
  }
  const ready=async(title:string)=>{
   await expect(p.getByRole('heading',{name:title,exact:true}).first()).toBeVisible()
   await expect(p.locator('.skeleton')).toHaveCount(0)
   if(['Approbations','Simulations SOAR'].includes(title)){
    await expect(p.getByText('Aucun dossier visible',{exact:true}).or(p.getByLabel('Dossier',{exact:true}))).toBeVisible()
   }else await expect(p.locator('main .panel').first()).toBeVisible()
   await expect(p.getByRole('alert')).toHaveCount(0)
   expect(errors).toEqual([])
  }
  const signIn=async(role:string)=>{
   await loginPage(p)
   await p.getByLabel('Identifiant').fill('soc-'+role)
   await p.locator('input[type=password]').fill(key+role)
   await p.getByRole('button',{name:'Se connecter'}).click()
   await ready('SOC Overview')
   verified.push(role+' · Login → SOC Overview')
  }
  try{
   await p.goto(main+'/cloud')
   await loginPage(p)
   if(degraded){
    await expect(p.getByText('Services dégradés')).toBeVisible()
    expect(unavailable).toBeGreaterThan(0)
    verified.push('Dégradation attendue et affichée · /health/ready 503')
   }
   for(const role of ['admin','analyst','observer']){
    if(role==='admin')await capture('login')
    await signIn(role)
    await capture('soc-'+role)
    for(const [path,title] of [...common,...(role==='observer'?[]:groups),...(role==='admin'?administration:[])]){
     await p.locator('aside nav a[href="'+path+'"], .subnav a[href="'+path+'"]').first().click()
     await ready(title)
     await expect(p).toHaveURL(main+path)
     if(role==='admin')await capture(path.slice(1).replaceAll('/','-'))
     verified.push(role+' · '+title+' '+path)
     if(path==='/detections'&&role!=='observer'){
      await p.getByText('Consulter',{exact:true}).first().click()
      await expect(p.getByText('Événements sources')).toBeVisible()
      await expect(p.getByRole('alert')).toHaveCount(0)
      if(role==='admin')await capture('details')
      verified.push(role+' · Detection Details')
     }
     if(path==='/cloud'){
      await expect(p.getByText('62,5 %').first()).toBeVisible()
      await p.evaluate(()=>document.fonts.ready)
      await p.mouse.move(1,1)
      await p.waitForTimeout(400)
      if(role==='admin'&&!finalPfa)await p.screenshot({path:dir+'cloud_5173.png',fullPage:true,animations:'disabled'})
     }
    }
    if(role==='admin'){
     for(const ignoreCache of [false,true]){
      await p.locator('aside nav a[href="/cloud"]').click()
      await ready('Cloud Overview')
      await cdp.send('Page.reload',{ignoreCache})
      await loginPage(p)
      verified.push('Rechargement /cloud, ignoreCache='+ignoreCache+' → /login')
      await signIn(role)
     }
    }
    if(role!=='admin')await expect(p.locator('aside a[href="/admin"]')).toHaveCount(0)
    if(role==='observer')await expect(p.locator('aside a[href="/cloud"],aside a[href="/intelligence"]')).toHaveCount(0)
    await p.getByRole('button',{name:'Déconnexion'}).click()
    await loginPage(p)
   }
   for(const path of [...common,...groups,...administration,['/detections/3']]){
    await p.goto(main+path[0])
    await loginPage(p)
    verified.push('Sans session '+path[0]+' → /login')
   }
   expect(forwarded).toBeGreaterThan(0)
   expect(errors).toEqual([])
  }finally{
   writeFileSync(dir+'navigation-5173.txt',[...verified,'API 18081 = '+forwarded,'Erreurs = '+JSON.stringify(errors)].join('\n'))
   await context.unrouteAll({behavior:'wait'})
   await context.close()
  }
 })
 test('Rendu principal · anciennes définitions Vite absentes',async({page})=>{
  const errors:string[]=[]
  page.on('pageerror',e=>errors.push(e.name))
  let intercepted=false
  await page.route('**/src/components/ui.tsx*',async route=>{
   const response=await route.fetch()
   const body=(await response.text()).replaceAll('__DEMO__','__ABSENT_DEMO__').replaceAll('__ISOLATED__','__ABSENT_ISOLATED__')
   intercepted=true
   await route.fulfill({response,body})
  })
  await page.goto('/cloud')
  await expect(page.getByRole('button',{name:'Se connecter'})).toBeVisible()
  expect(intercepted).toBe(true)
  expect(errors).toEqual([])
 })
 test('Rendu principal · récupération après défaillance de module sur le serveur de test',async({page})=>{
  await page.route('**/src/App.tsx*',r=>r.fulfill({contentType:'text/javascript',body:'throw new Error("test de chargement")'}))
  await page.goto('/cloud')
  await expect(page.getByRole('alert')).toContainText('Impossible d’afficher')
  await page.screenshot({path:dir+'recuperation_15173.png'})
  await page.unroute('**/src/App.tsx*')
  await page.getByRole('button',{name:'Revenir à la connexion'}).click()
  await expect(page.getByRole('button',{name:'Se connecter'})).toBeVisible()
 })
}

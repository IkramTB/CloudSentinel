import {expect,test,type Page} from '@playwright/test'
import {mkdirSync} from 'node:fs'
const dir=process.env.CS_PFA==='1'?'../reports/cloture_pfa/e2e/operations/':process.env.CS_DIAGNOSTIC==='1'?'../reports/frontend/diagnostic_cloud/operations/':process.env.CS_LAYOUT==='f5_f6'?'../reports/frontend/f5_f6/operations/':process.env.CS_LAYOUT==='cloture_f3_f4'?'../reports/frontend/cloture_f3_f4/':'../reports/frontend/f3_f4/'
const names=["fig_f3_01_cloud_overview.png","fig_f3_02_cloud_assets.png","fig_f3_03_iam_assets.png","fig_f3_04_s3_assets.png","fig_f3_05_ec2_assets.png","fig_f3_06_asset_details.png","fig_f3_07_asset_history.png","fig_f3_08_cloud_posture.png","fig_f3_09_cloud_findings.png","fig_f3_10_cloud_collection.png","fig_f3_11_data_sources.png","fig_f3_12_cloudtrail_import.png","fig_f3_13_prowler_import.png","fig_f3_14_behavioral_analytics.png","fig_f4_01_incidents_overview.png","fig_f4_02_incidents_list.png","fig_f4_03_incident_creation.png","fig_f4_04_incident_details.png","fig_f4_05_incident_assignment.png","fig_f4_06_investigation.png","fig_f4_07_incident_timeline.png","fig_f4_08_playbooks.png","fig_f4_09_approval_request.png","fig_f4_10_approval_decision.png","fig_f4_11_soar_simulation.png","fig_f4_12_replay_denied.png","fig_f4_13_incident_export.png"]
const account='000000000000',region='us-east-1'
const starts=Array.from({length:9},(_,i)=>new Date(Date.UTC(2026,10,10,8,i*5)).toISOString())
const trail={provenance:'synthetic',records:starts.map((eventTime,i)=>({eventID:'lab-soc-'+i,eventTime,eventName:i===8?'PutBucketPolicy':'ListBuckets',eventSource:'s3.amazonaws.com',recipientAccountId:account,awsRegion:region,userIdentity:{principalId:'soc-lab'}}))}
const asff={provenance:'synthetic',findings:[{Id:'lab-01',GeneratorId:'LAB-01',ProductArn:'arn:aws:securityhub:us-east-1::product/prowler/prowler',AwsAccountId:account,Region:region,UpdatedAt:starts[0],Compliance:{Status:'WARNING'},Severity:{Label:'LOW'},Resources:[{Id:'arn:aws:s3:::lab-synthetic',Type:'AwsS3Bucket'}],Title:'Exemple synthétique à vérifier'}]}
async function stable(p:Page){
 await expect(p.locator('.ops h1')).toBeVisible()
 await expect(p.locator('.skeleton')).toHaveCount(0)
 await p.mouse.move(1,1)
 await p.evaluate(()=>document.fonts.ready)
 await p.waitForTimeout(240)
}
async function go(p:Page,path:string){
 await p.evaluate(u=>{history.pushState(null,'',u);dispatchEvent(new PopStateEvent('popstate'))},path)
 await expect(p.locator('.ops')).toBeVisible()
 await stable(p)
}
async function shot(p:Page,n:number,formats=false){
 await stable(p)
 if(n!==26)await expect(p.getByRole('alert')).toHaveCount(0)
 if(n!==21)await p.evaluate(()=>window.scrollTo(0,0))
 const inputs=p.locator('.ops :is(input,textarea,select):visible')
 for(const input of await inputs.all())await expect(input).toHaveAccessibleName(/\S/)
 const name=names[n-1]
 if(process.env.CS_PFA!=='1')await p.screenshot({path:dir+'captures/'+name,animations:'disabled',fullPage:n!==21})
 if(!formats||process.env.CS_QUICK)return
 for(const [width,height] of [[1920,1080],[1536,864],[1366,768],[820,1180],[390,844]]){
  await p.setViewportSize({width,height})
  await stable(p)
  if(process.env.CS_PFA!=='1')await p.screenshot({path:dir+'responsive/'+width+'_'+name,animations:'disabled',fullPage:true})
  expect(await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth),name+' '+width).toBeLessThanOrEqual(0)
 }
 await p.setViewportSize({width:1440,height:900})
}
async function send(p:Page,button:string,path:string,status=200){
 const wait=p.waitForResponse(r=>r.request().method()!=='GET'&&new URL(r.url()).pathname.endsWith(path),{timeout:path==='/collect/moto'?82000:20000})
 await p.getByRole('button',{name:button,exact:true}).click()
 const r=await wait
 expect(r.status(),path).toBe(status)
 const body=status===409||['/notes','/assign','/transition','/approve'].includes(path)?null:await r.json()
 await stable(p)
 return body
}
async function init(p:Page){
 await p.setViewportSize({width:1440,height:900})
 p.setDefaultTimeout(16000)
 p.on('dialog',d=>d.accept())
 p.on('pageerror',e=>console.log('Erreur de rendu',e.name))
}
export function operations(enter:(p:Page,role:string)=>Promise<void>,key:string){
 mkdirSync(dir+'captures',{recursive:true})
 test('F3 · inventaire, historique et posture du laboratoire',async({page:p})=>{
  test.setTimeout(200000)
  await init(p);await enter(p,'admin')
  await p.getByRole('link',{name:'Cloud Security'}).click()
  await expect(p.getByText('62,5 %').first()).toBeVisible()
  await shot(p,1,true)
  await p.getByRole('link',{name:'Assets',exact:true}).click()
  await expect(p.locator('tbody tr')).toHaveCount(8)
  await shot(p,2,true)
  for(const [i,v] of ['iam','s3','ec2'].entries()){
   await p.getByLabel('service',{exact:true}).selectOption(v)
   await expect(p.locator('tbody tr')).toHaveCount([2,2,4][i])
   await shot(p,3+i)
  }
  await p.locator('tbody a').first().click()
  await p.getByText('Configuration',{exact:true}).click()
  await shot(p,6,true)
  await p.getByText('Voir cette version').first().click()
  await shot(p,7)
  await go(p,'/cloud/posture')
  await shot(p,8,true)
  await p.getByLabel('Résultat',{exact:true}).selectOption('FAIL')
  await expect(p.locator('section').filter({has:p.getByRole('heading',{name:'Observations CSPM'})}).locator('tbody tr')).toHaveCount(3)
  await shot(p,9)
  await go(p,'/cloud/sources');await shot(p,11,true)
 })
 test('F3 · collecte Moto et imports synthétiques, déduplication et MAD',async({page:p})=>{
  test.setTimeout(320000)
  await init(p);await enter(p,'admin')
  await go(p,'/cloud/collections')
  for(const service of ['iam','s3','ec2']){
   await p.locator('select[name=service]').selectOption(service)
   const result=await send(p,'Collecter','/collect/moto')
   expect(result.runs[0].source).toBe('moto')
   expect(result.runs[0].status).toBe('ok')
   console.log('Moto',service,result.runs[0].status,result.runs[0].asset_changes)
  }
  await shot(p,10,true)
  await go(p,'/cloud/imports')
  const input=p.getByLabel('Document JSON',{exact:true})
  await input.focus()
  await p.keyboard.press('Tab')
  await p.keyboard.press('Shift+Tab')
  await expect(input).toBeFocused()
  expect(await input.evaluate(e=>parseFloat(getComputedStyle(e).outlineWidth))).toBeGreaterThan(0)
  await input.fill('{')
  await expect(p.getByRole('alert')).toBeVisible()
  await expect(p.getByText('Confirmer l’import')).toBeDisabled()
  for(const [kind,data,n] of [['cloudtrail',trail,12],['prowler',asff,13]] as const){
   await p.getByLabel('Format',{exact:true}).selectOption(kind)
   const field=kind==='cloudtrail'?'events_added':'findings_added'
   for(const attempt of [1,2]){
    await input.fill(JSON.stringify(data))
    const result=await send(p,'Confirmer l’import','/imports/'+kind)
    expect(result.runs[0][field]).toBe(attempt===2?0:kind==='cloudtrail'?9:1)
    if(attempt===1)await shot(p,n,n===12)
   }
  }
  await go(p,'/cloud/posture')
  await p.getByLabel('Périmètre',{exact:true}).selectOption('synthetic:'+account+':'+region)
  await expect(p.getByText('Indéterminé').first()).toBeVisible()
  await go(p,'/cloud/behavior')
  await p.getByLabel('Événement',{exact:true}).selectOption({index:1})
  await p.getByLabel('Fenêtres UTC').fill(starts.slice(0,8).join('\n'))
  await p.locator('#benign').check()
  const b=await send(p,'Approuver la référence','/advanced/baselines')
  expect(b.sample_count).toBe(8)
  const evaluated=await send(p,'Évaluer','/advanced/evaluate')
  expect(evaluated.baseline_id).toBe(b.id)
  await p.getByText('Anomalie, facteurs et corrélation').first().click()
  await shot(p,14,true)
 })
 test('F4 · investigation, séparation des rôles, concurrence, simulation et export',async({page:p,browser})=>{
  test.setTimeout(260000)
  await init(p);await enter(p,'admin')
  const analyst=await browser.newPage({baseURL:'http://127.0.0.1:15173',locale:'fr-FR'})
  try{
   await init(analyst);await enter(analyst,'analyst')
   const base='http://127.0.0.1:15173/api/'
   const auth=await fetch(base+'auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'soc-admin',password:key+'admin'})})
   expect(auth.status).toBe(200)
   const headers={Authorization:'Bearer '+(await auth.json()).access_token,'Content-Type':'application/json'}
   const post=(path:string,data?:unknown)=>fetch(base+path,{method:'POST',headers,body:JSON.stringify(data)})
   await p.getByRole('link',{name:'Detections',exact:true}).click()
   await p.getByLabel('Règle',{exact:true}).fill('CS-FIM-001')
   await p.getByRole('button',{name:'Rechercher',exact:true}).click()
   await p.getByText('CS-FIM-001',{exact:true}).first().waitFor()
   await p.getByText('Consulter').first().click()
   await p.getByText('Créer un incident').click()
   await p.getByLabel('Titre',{exact:true}).fill('Laboratoire · analyse FIM synthétique')
   await p.getByLabel('Catégorie').fill('Intégrité')
   await p.getByLabel('Description').fill('Exercice isolé de revue des événements du registre.')
   await p.getByLabel('Priorité').selectOption('high')
   await shot(p,17,true)
   const created=await send(p,'Créer le dossier','/incidents',201)
   const path='incidents/'+created.id
   await p.getByText('Investigation',{exact:true}).first().waitFor()
   await shot(p,18,true)
   expect((await post(path+'/transition',{version:1,status:'CLOSED',reason:'Test isolé'})).status).toBe(409)
   const action=p.getByLabel('Action d’investigation')
   await action.selectOption('assign')
   await p.locator('select[name=assignee]').selectOption({index:1})
   await p.getByLabel('Motif',{exact:true}).fill('Revue par l’analyste de laboratoire')
   await shot(p,19)
   await send(p,'Enregistrer','/assign')
   await action.selectOption('transition')
   await p.getByLabel('Nouvel état').selectOption('TRIAGED')
   await p.getByLabel('Motif',{exact:true}).fill('Preuve FIM vérifiée')
   await send(p,'Enregistrer','/transition')
   await go(analyst,'/'+path)
   await expect(analyst.locator('option[value=assign]')).toHaveCount(0)
   await p.getByLabel('Note',{exact:true}).fill('Contrôle de version concurrente')
   await analyst.getByLabel('Note',{exact:true}).fill('Exercice synthétique · événement source contrôlé.')
   await send(analyst,'Enregistrer','/notes')
   await send(p,'Enregistrer','/notes',409)
   await expect(p.getByText(/Conflit de version/)).toBeVisible()
   await go(p,'/playbooks')
   await expect(p.locator('.tiles .panel')).toHaveCount(8);await shot(p,22,true)
   await go(p,'/'+path)
   await shot(p,20)
   await p.locator('.timeline').last().scrollIntoViewIfNeeded()
   await shot(p,21)
   const proposal={version:4,playbook:'windows-registry',reason:'Revue synthétique'}
   const self=await post(path+'/playbooks',proposal)
   expect(self.status).toBe(200)
   const selfId=(await self.json()).id
   expect((await post('response/approvals/'+selfId+'/approve',{reason:'Test de séparation'})).status).toBe(403)
   expect((await post('response/approvals/'+selfId+'/simulate')).status).toBe(409)
   await analyst.getByLabel('Note',{exact:true}).fill('Nouvelle version · revue distincte demandée.')
   await send(analyst,'Enregistrer','/notes')
   await analyst.getByLabel('Justification').fill('Recommandations défensives pour la preuve FIM.')
   await shot(analyst,23)
   const req=await send(analyst,'Demander l’approbation','/playbooks')
   await go(p,'/approvals?incident='+created.id)
   await p.getByLabel('Motif de décision').fill('Preuves et version validées en laboratoire')
   await shot(p,24,true)
   await send(p,'Enregistrer la décision','/approve')
   await go(analyst,'/simulations?incident='+created.id)
   await go(p,'/simulations?incident='+created.id)
   await expect(p.getByText('Simuler la réponse')).toBeVisible()
   const sim=await send(analyst,'Simuler la réponse','/simulate')
   expect(sim.simulation.external_actions).toBe(0)
   await shot(analyst,25,true)
   await send(p,'Simuler la réponse','/simulate',409)
   await expect(p.getByRole('alert')).toBeVisible()
   await shot(p,26)
   expect((await post('response/approvals/'+req.id+'/simulate')).status).toBe(409)
   await go(p,'/response');await shot(p,15,true)
   await go(p,'/incidents');await shot(p,16,true)
   await go(p,'/'+path)
   const file=p.waitForEvent('download')
   await p.getByText('Exporter JSON').click()
   expect((await file).suggestedFilename()).toBe('incident-'+created.id+'.json')
   await expect(p.getByText(/Export JSON préparé/)).toBeVisible()
   await shot(p,27)
   await post('auth/logout')
  }finally{await analyst.close()}
 })
 test('F3 F4 · URLs directes refusées à observer',async({page:p})=>{
  await enter(p,'observer')
  const forbidden:string[]=[]
  p.on('request',r=>{if(/\/api\/(cloud|incidents|response|playbooks|users)/.test(r.url()))forbidden.push('appel')})
  for(const path of ['/cloud/assets','/incidents/new','/approvals','/simulations']){
   await p.evaluate(u=>{history.pushState(null,'',u);dispatchEvent(new PopStateEvent('popstate'))},path)
   await expect(p).toHaveURL('http://127.0.0.1:15173/')
  }
  expect(forbidden).toEqual([])
 })
}

// Captures locales des fichiers texte réels, sans transcription ni imitation de console.
import {chromium} from '@playwright/test'
import {pathToFileURL} from 'node:url'
import {resolve} from 'node:path'
const root=resolve('../reports/frontend/f1_f2')
const browser=await chromium.launch({channel:'chrome'})
try{
 const page=await browser.newPage({viewport:{width:1440,height:760},deviceScaleFactor:1.5})
 for(const name of ['architecture','session']){
  await page.goto(pathToFileURL(resolve(root,'schemas',name+'.html')).href)
  await page.screenshot({path:resolve(root,'schemas',name+'.png'),fullPage:true})
 }
 for(const [name,file,height] of [['vitest','12_frontend_tests',230],['build','13_production_build',370]]){
  await page.setViewportSize({width:780,height})
  await page.goto(pathToFileURL(resolve(root,name+'.txt')).href)
  await page.screenshot({path:resolve(root,'captures','fig_f'+file+'.png'),fullPage:true})
 }
}finally{await browser.close()}

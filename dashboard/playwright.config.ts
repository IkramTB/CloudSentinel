import {defineConfig} from '@playwright/test'
export default defineConfig({
 testDir:'./tests',testMatch:'**/*.spec.ts',workers:1,retries:0,timeout:90000,
 reporter:'list',expect:{timeout:15000},
 use:{baseURL:'http://127.0.0.1:15173',locale:'fr-FR',channel:'chrome',headless:true,trace:'off',screenshot:'off',video:'off',viewport:{width:1500,height:960}},
 webServer:{command:'npm run dev -- --port 15173 --bypass-lock',url:'http://127.0.0.1:15173',env:{CS_API_PORT:'18081'},reuseExistingServer:false}
})

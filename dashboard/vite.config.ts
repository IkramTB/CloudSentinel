import {defineConfig} from 'vitest/config'
import react from '@vitejs/plugin-react'
import tailwind from '@tailwindcss/vite'

const port = process.env.CS_API_PORT ?? '8001'
if (!['8000','8001','18081','18181'].includes(port)) throw Error('Port API non autorisé')
const server = {
  host:'127.0.0.1',port:5173,strictPort:true,cors:false,hmr:false,
  fs:{deny:['.env','.env.*','*.{crt,pem}','**/.git/**','**/.tools/**','**/.artifacts/**']},
  headers:{'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
    'Content-Security-Policy':"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:*; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"},
  proxy:{'^/(api/|health(/|$))':{target:'http://127.0.0.1:'+port,changeOrigin:true}}
}
export default defineConfig({cacheDir:port==='18181'?'node_modules/.vite-demo':port==='18081'?'node_modules/.vite-e2e':'node_modules/.vite',plugins:[react(),tailwind()],server,preview:server,
  define:{__DEMO__:JSON.stringify(port==='18181'),__ISOLATED__:JSON.stringify(port==='18081'||port==='18181')},
  test:{environment:'jsdom',include:['tests/**/*.test.tsx']}})

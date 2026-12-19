import './services/validation'
import {lazy,Suspense} from 'react'
import {createRoot} from 'react-dom/client'
import {BrowserRouter} from 'react-router'
import {QueryClientProvider} from '@tanstack/react-query'
import {cache} from './services/api'
import {RenderBoundary} from './components/RenderBoundary'
import './style.css'
import './console.css'
import './overview.css'
import './workspace.css'
const App=lazy(()=>import('./App').then(module=>({default:module.App})))
createRoot(document.getElementById('root')!).render(
 <RenderBoundary>
  <Suspense fallback={<p role="status">Chargement de CloudSentinel…</p>}>
   <BrowserRouter><QueryClientProvider client={cache}><App/></QueryClientProvider></BrowserRouter>
  </Suspense>
 </RenderBoundary>
)

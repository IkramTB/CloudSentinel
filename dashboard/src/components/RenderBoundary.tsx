import {Component,type ErrorInfo,type ReactNode} from 'react'
import {clearSession} from '../services/api'
import './recovery.css'

export class RenderBoundary extends Component<{children:ReactNode}>{
 state={failed:false}
 static getDerivedStateFromError(){return {failed:true}}
 componentDidCatch(error:unknown,info:ErrorInfo){
  // Aucune donnée de requête ou de formulaire dans le diagnostic.
  console.error('CloudSentinel · erreur de rendu',error instanceof Error?error.name:'Error',info.componentStack)
  clearSession()
 }
 render(){
  if(!this.state.failed)return this.props.children
  return <main className="cs-recovery" role="alert">
   <section>
    <strong>CloudSentinel</strong>
    <h1>Impossible d’afficher cette page</h1>
    <p>La session locale a été fermée par sécurité. Rechargez l’application pour vous reconnecter.</p>
    <button type="button" onClick={()=>window.location.replace('/login')}>Revenir à la connexion</button>
   </section>
  </main>
 }
}

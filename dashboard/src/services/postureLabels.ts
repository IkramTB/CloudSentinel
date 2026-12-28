type Labels = {title:string, PASS:string, FAIL:string, UNKNOWN:string}

function ingress(protocol:string):Labels {
 return {
  title:'Accès Internet '+protocol,
  PASS:'Aucune entrée '+protocol+' ouverte à Internet dans ce groupe',
  FAIL:'Entrée '+protocol+' ouverte à Internet dans ce groupe',
  UNKNOWN:'Exposition '+protocol+' indéterminée'
 }
}

const labels:Record<string,Labels> = {
 'CS-CSPM-EC2-01':ingress('SSH'),
 'CS-CSPM-EC2-02':ingress('RDP'),
 'CS-CSPM-EC2-03':{title:'Chiffrement EBS',PASS:'Volume chiffré',FAIL:'Volume non chiffré',UNKNOWN:'Chiffrement du volume indéterminé'},
 'CS-CSPM-EC2-04':{title:'Adressage IPv4',PASS:'Aucune IPv4 publique détectée',FAIL:'IPv4 publique détectée',UNKNOWN:'Présence d’une IPv4 publique indéterminée'},
 'CS-CSPM-S3-01':{title:'Politique S3',PASS:'Politique non classée publique ou absente',FAIL:'Politique classée publique',UNKNOWN:'Caractère public de la politique indéterminé'},
 'CS-CSPM-S3-02':{title:'Protections du bucket',PASS:'Blocage de l’accès public complet',FAIL:'Blocage de l’accès public incomplet',UNKNOWN:'Blocage de l’accès public indéterminé'},
 'CS-CSPM-S3-03':{title:'Chiffrement S3',PASS:'Chiffrement par défaut reconnu',FAIL:'Contrôle de chiffrement non conforme',UNKNOWN:'Chiffrement par défaut indéterminé'},
 'CS-CSPM-S3-04':{title:'Versionnement S3',PASS:'Versionnement activé',FAIL:'Versionnement inactif',UNKNOWN:'État du versionnement indéterminé'},
 'CS-CSPM-S3-05':{title:'Journaux S3',PASS:'Journalisation activée',FAIL:'Journalisation inactive',UNKNOWN:'État de journalisation indéterminé'},
 'CS-CSPM-IAM-01':{title:'Authentification multifacteur',PASS:'MFA présent',FAIL:'MFA absent',UNKNOWN:'Présence du MFA indéterminée'},
 'CS-CSPM-IAM-02':{title:'Ancienneté des clés',PASS:'Aucune clé active de plus de 90 jours détectée',FAIL:'Clé active de plus de 90 jours',UNKNOWN:'Ancienneté des clés indéterminée'},
 'CS-CSPM-IAM-03':{title:'Étendue des actions IAM',PASS:'Aucune autorisation globale détectée',FAIL:'Toutes les actions sont autorisées',UNKNOWN:'Étendue des autorisations indéterminée'}
}

export function postureLabel(control:string,status:string) {
 const entry = Object.hasOwn(labels,control) ? labels[control] : undefined
 if (entry && (status==='PASS'||status==='FAIL'||status==='UNKNOWN'))
  return {title:entry.title, reason:entry[status]}
 return {title:control, reason:'Consulter les preuves du contrôle'}
}

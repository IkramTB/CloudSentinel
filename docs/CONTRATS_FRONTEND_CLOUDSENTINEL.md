# Contrats frontend CloudSentinel

FastAPI fournit les ressources. Le frontend conservera la session Bearer selon son modèle de sécurité. POST /api/auth/login reçoit username et password et fournit un jeton opaque. GET /api/auth/me vérifie la session. POST /api/auth/logout révoque la session. Le serveur applique les permissions même si l'interface masque une action. Afficher notes, titres et justifications comme texte non interprété. Exclure les jetons et les réponses d'investigation des journaux navigateur.

| Écran proposé | Lectures ou actions |
|---|---|
| Vue SOC | /api/dashboard/overview, timeline, risk, mitre |
| Vue Cloud opérateur | /api/dashboard/assets, posture, sources ; /api/cloud/assets/{id} |
| Détections opérateur | /api/detections/search, /api/detections/{id}, /api/detections/advanced/assessments |
| Incidents (SQLite v6) | GET/POST /api/incidents ; GET/PATCH /api/incidents/{id} |
| Dossier d'incident | actions POST assign, transition, detections, notes, playbooks ; GET timeline et notes |
| Réponse | GET /api/playbooks, /api/playbooks/{id} ; GET /api/response/approvals et runs avec incident_id |
| Décision | POST /api/response/approvals/{id}/approve, reject, simulate |
| Indicateurs et export | GET /api/dashboard/incidents ; /api/reports/incidents/{id} ; /api/reports/detections ; /api/reports/cloud/{assets,findings} |

Les tableaux utilisent limit et offset bornés. L'API de recherche accepte rule_id, severity, agent, username, technique, min_risk, max_risk, start et end et sort=recent ou risk. L'inventaire accepte region, resource, service et provenance. La chronologie accepte period=24h, 7d ou 30d, bucket=hour, day ou week et source=wazuh ou cloud. Les bornes sont [start, end) en UTC. Les séries utilisent chaque intervalle retourné et doivent distinguer absence de données et absence de collecte. Les scores historiques et 2.0-cloud sont des séries distinctes. Un taux null signifie que le dénominateur est indisponible.

```json
{"total":0,"recent_24h":0,"severity":[],"rules":[],"cloud":null}
```

```json
{"version":3,"status":"IN_PROGRESS","reason":"Examen de la preuve en cours"}
```

Les mutations d'incident portent version lue, sauf la création et les décisions sur demandes immuables. Sur 409 actualiser le dossier avant de proposer une nouvelle décision. HTTP 401 impose une reconnexion, 403 signale une permission insuffisante, 404 une ressource absente ou invisible, 422 un formulaire invalide, et 503 un schéma ou service indisponible. Les rapports Cloud et détections sont JSON ou CSV avec format=json ou csv. Les dossiers s'exportent en JSON borné et audité. Les opérateurs sont administrateurs et analystes. Les observateurs ont accès aux agrégats Wazuh uniquement. Un dossier est visible par l'administrateur, son créateur opérateur et l'analyste attribué. L'attribution et les décisions d'approbation appartiennent à l'administrateur, et l'approbateur est distinct du demandeur.

Les routes de dossiers exigent un schéma v6. L'instance de laboratoire a été migrée après validation sur copie. Les actions du moteur se limitent à la simulation locale. La collecte réelle LocalStack et l'audit Prowler sur ressources restent à qualifier.

## Extensions du bloc 8

Pour la transmission backend–frontend, utiliser l'export hors ligne `reports/block8/evidence/openapi_offline.json` et la matrice `routes_permissions.json` pour les méthodes, paramètres et permissions. Les écrans du tableau précédent couvrent la supervision, les incidents, les comptes et l'audit. Le laboratoire Moto fournit sept actifs reproductibles dans une base isolée. La politique signatures–MAD est opérationnelle et la variante contextuelle reste expérimentale. Les schémas v6 et v7 partagent les mêmes contrats applicatifs.

| Écran | Nouvelle lecture ou action | Permission |
|---|---|---|
| MITRE | GET /api/dashboard/mitre/timeline, start/end, bucket hour/day, technique, source wazuh | Session avec read |
| Cloud Assets et Sources | provenance moto sur la recherche ; POST /api/cloud/collect/moto sur le seul endpoint loopback, compte de test, région et service | cloud_read ou cloud_write |
| Posture | GET /api/dashboard/posture/groups, group et scope ; statuts distincts par groupe | cloud_read |
| Incidents et investigation | GET /api/dashboard/incidents/metrics, start/end, bucket ; séries, attribution, compteurs et durées | cloud_read et visibilité dossier |
| Comptes | GET/POST /api/users, PATCH /api/users/{id} | users |
| Audit | GET /api/audit avec curseur before et limit | audit |
| Réglages | Afficher les capacités accessibles et les routes de santé. La configuration Wazuh reste côté exploitation. | Selon la route |

Les écrans utilisent l'inventaire de chemins et paramètres OpenAPI exporté hors ligne. Afficher le chargement jusqu'au résultat, une liste vide pour une collection vide, et « indéterminé » pour une mesure null. Réauthentifier sur 401, indiquer le manque de droits sur 403, gérer 404 comme ressource indisponible, 409 comme conflit de version, et afficher 422 près du champ invalide. Un client externe requiert HTTPS et une origine CORS explicite. Les notes, noms importés et résultats sont du texte non fiable. Éviter l'injection HTML et la journalisation de jetons.

MTTA : création jusqu'au premier passage en IN_PROGRESS, en secondes, pour les incidents de la période de création possédant un passage valide. MTTR : création jusqu'à résolution pour les dossiers RESOLVED ou CLOSED de la période qui n'ont pas été réouverts. Les faux positifs ne comptent pas comme résolution dans ces indicateurs. Les moyennes et nombres de dossiers éligibles sont distincts. Une moyenne sur zéro dossier est null. Les séries de résolution montrent l'horodatage actuellement conservé dans les dossiers résolus ou clos ; les anciennes résolutions après réouverture restent dans la chronologie. Les listes sont limitées à 100 groupes et la série MITRE à 20 techniques.

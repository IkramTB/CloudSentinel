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

# Traçabilité fonctionnelle CloudSentinel

Référentiel hors ligne du bloc 8, 69 opérations sur 65 chemins. Correspondance contrôlée entre openapi_offline.json et routes_permissions.json. A désigne l’administrateur, S l’analyste SOC et O l’observateur. Les autorisations par dossier et par champ restent applicables. L’analyste consulte ses dossiers créés ou attribués. Décision réservée à un administrateur distinct. Les modules désignent les domaines FastAPI.

Les 56 opérations directement intégrées sont distinguées des 13 autres. Une référence à un scénario indique la preuve du module, sans prétendre que chaque variante de l’opération est rejouée. Les mentions indirectes décrivent une fonctionnalité obtenue via un autre contrat et non un appel HTTP à la route citée. Suites sous dashboard/tests, live.spec.ts, operations.ts et office.ts. UI correspond aux figures de référence, F3/F4 au dossier f3_f4 et F5 à f5_f6. Pour la couverture par route côté serveur, consulter les tests backend et le journal Pytest. Aucun pourcentage de couverture du code déduit.

| N° | Cas | Acteurs | Interface | Opération | Domaine | Suite et figure | Intégration |
|---|---|---|---|---|---|---|---|
| 1 | Supervision amont | A, S | — | `GET /api/wazuh/manager/status` | wazuh | — | Indirect · sonde conjointe |
| 2 | Supervision amont | A, S | — | `GET /api/wazuh/agents` | wazuh | — | Non intégrée · parc agents |
| 3 | Supervision amont | A, S | — | `GET /api/alerts/` | alerts | — | Non intégrée · alertes brutes |
| 4 | Détections | A, S, O | /detections | `GET /api/detections/` | detections | live · UI04 | Direct · scénario du module |
| 5 | Ingestion | A, S | — | `POST /api/detections/run` | detections | — | Technique · ingestion manuelle exclue |
| 6 | Connexion et session | Public | /login, /account | `POST /api/auth/login` | security | live · UI01 | Direct · scénario du module |
| 7 | Connexion et session | A, S, O | /login, /account | `GET /api/auth/me` | security | live · UI01 | Direct · scénario du module |
| 8 | Connexion et session | A, S, O | /login, /account | `POST /api/auth/logout` | security | live · UI01 | Direct · scénario du module |
| 9 | Mot de passe | A, S, O | /account/security | `POST /api/auth/change-password` | security | office · F5.16 | Direct · scénario du module |
| 10 | Comptes | A | /admin/users, /admin/new | `GET /api/users` | security | office · F5.02–06 | Direct · scénario du module |
| 11 | Comptes | A | /admin/users, /admin/new | `POST /api/users` | security | office · F5.02–06 | Direct · scénario du module |
| 12 | Comptes | A | /admin/users, /admin/new | `PATCH /api/users/{user_id}` | security | office · F5.02–06 | Direct · scénario du module |
| 13 | Audit | A | /admin/audit | `GET /api/audit` | security | office · F5.08–09 | Direct · scénario du module |
| 14 | Rétention | A | /admin/retention | `POST /api/retention` | security | office · F5.10–11 | Direct · scénario du module |
| 15 | Checkpoint | A, S | — | `GET /api/ingestion/status` | security | — | Indirect · dashboard/sources |
| 16 | Inventaire et posture | A, S | /cloud, /cloud/assets, /cloud/posture | `GET /api/cloud/sources` | cloud | operations · F3.01–09 | Direct · scénario du module |
| 17 | Inventaire et posture | A, S | /cloud, /cloud/assets, /cloud/posture | `GET /api/cloud/assets` | cloud | operations · F3.01–09 | Direct · scénario du module |
| 18 | Inventaire et posture | A, S | /cloud, /cloud/assets, /cloud/posture | `GET /api/cloud/assets/{asset_id}` | cloud | operations · F3.01–09 | Direct · scénario du module |
| 19 | Inventaire et posture | A, S | /cloud, /cloud/assets, /cloud/posture | `GET /api/cloud/findings` | cloud | operations · F3.01–09 | Direct · scénario du module |
| 20 | Inventaire et posture | A, S | — | `GET /api/cloud/posture/summary` | cloud | — | Alternative · dashboard/posture |
| 21 | Événements | A, S | /cloud/behavior | `GET /api/cloud/events` | cloud | operations · F3.14 | Direct · scénario du module |
| 22 | Collecte et imports | A, S | /cloud/collections, /cloud/imports | `GET /api/cloud/collectors/status` | cloud | operations · F3.10–13 | Direct · scénario du module |
| 23 | Collecte et imports | A, S | — | `POST /api/cloud/imports/inventory` | cloud | — | Non intégrée · inventaire JSON |
| 24 | Collecte et imports | A, S | /cloud/collections, /cloud/imports | `POST /api/cloud/imports/cloudtrail` | cloud | operations · F3.10–13 | Direct · scénario du module |
| 25 | Collecte et imports | A, S | /cloud/collections, /cloud/imports | `POST /api/cloud/imports/prowler` | cloud | operations · F3.10–13 | Direct · scénario du module |
| 26 | Collecte et imports | A, S | — | `POST /api/cloud/collect/localstack` | cloud | — | Non qualifiée · LocalStack |
| 27 | Collecte et imports | A, S | /cloud/collections, /cloud/imports | `POST /api/cloud/collect/moto` | cloud | operations · F3.10–13 | Direct · scénario du module |
| 28 | Analyse MAD | A, S | /cloud/behavior | `GET /api/detections/advanced/catalog` | advanced | operations · F3.14 | Direct · scénario du module |
| 29 | Analyse MAD | A, S | /cloud/behavior | `GET /api/detections/advanced/assessments` | advanced | operations · F3.14 | Direct · scénario du module |
| 30 | Analyse MAD | A, S | /cloud/behavior | `GET /api/detections/advanced/baselines` | advanced | operations · F3.14 | Direct · scénario du module |
| 31 | Analyse MAD | A | /cloud/behavior | `POST /api/detections/advanced/bindings` | advanced | operations · F3.14 | Direct · intégration, hors parcours complet |
| 32 | Analyse MAD | A | /cloud/behavior | `POST /api/detections/advanced/baselines` | advanced | operations · F3.14 | Direct · scénario du module |
| 33 | Analyse MAD | A, S | /cloud/behavior | `POST /api/detections/advanced/evaluate` | advanced | operations · F3.14 | Direct · scénario du module |
| 34 | Indicateurs SOC | A, S, O | /, /analytics | `GET /api/dashboard/overview` | soc | live · UI02–03 | Direct · scénario du module |
| 35 | Indicateurs SOC | A, S, O | /, /analytics | `GET /api/dashboard/timeline` | soc | live · UI02–03 | Direct · scénario du module |
| 36 | Indicateurs SOC | A, S, O | /, /analytics | `GET /api/dashboard/risk` | soc | live · UI02–03 | Direct · scénario du module |
| 37 | Techniques | A, S, O | /mitre | `GET /api/dashboard/mitre` | soc | live · UI06 | Direct · scénario du module |
| 38 | Techniques | A, S, O | /mitre | `GET /api/dashboard/mitre/timeline` | soc | live · UI06 | Direct · scénario du module |
| 39 | Conformité | A, S | /cloud/posture | `GET /api/dashboard/posture` | soc | operations · F3.08 | Direct · scénario du module |
| 40 | Conformité | A, S | — | `GET /api/dashboard/posture/groups` | soc | — | Non intégrée · ventilation locale distincte |
| 41 | Durées | A, S | /response | `GET /api/dashboard/incidents/metrics` | soc | operations · F4.01 | Direct · scénario du module |
| 42 | Disponibilité | A, S | /system-health, /cloud/sources | `GET /api/dashboard/sources` | soc | office · F5.17 | Direct · scénario du module |
| 43 | Investigation SOC | A, S | /detections, /detections/:id | `GET /api/detections/search` | soc | live · UI04–05 | Direct · scénario du module |
| 44 | Investigation SOC | A, S | — | `GET /api/dashboard/assets` | soc | — | Alternative · cloud/assets |
| 45 | Investigation SOC | A, S | /detections, /detections/:id | `GET /api/detections/{identifier}` | soc | live · UI04–05 | Direct · scénario du module |
| 46 | Exports | A, S | /reports | `GET /api/reports/detections` | soc | office · F5.12–14 | Direct · scénario du module |
| 47 | Exports | A, S | /reports | `GET /api/reports/cloud/{collection}` | soc | demo-browser.txt · F5.12 | Direct · navigateur CSV actifs et observations |
| 48 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `GET /api/incidents` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 49 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `POST /api/incidents` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 50 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `GET /api/incidents/{identifier}` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 51 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `PATCH /api/incidents/{identifier}` | incidents | operations · F4.02–07 | Direct · intégration, hors parcours complet |
| 52 | Incidents et notes | A | /incidents, /incidents/new, /incidents/:id | `POST /api/incidents/{identifier}/assign` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 53 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `POST /api/incidents/{identifier}/transition` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 54 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `POST /api/incidents/{identifier}/detections` | incidents | operations · F4.02–07 | Direct · intégration, hors parcours complet |
| 55 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `POST /api/incidents/{identifier}/notes` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 56 | Incidents et notes | A, S | /incidents, /incidents/new, /incidents/:id | `GET /api/incidents/{identifier}/{collection}` | incidents | operations · F4.02–07 | Direct · scénario du module |
| 57 | Catalogue et proposition | A, S | /playbooks, /incidents/:id | `GET /api/playbooks` | incidents | operations · F4.08–09 | Direct · scénario du module |
| 58 | Catalogue et proposition | A, S | — | `GET /api/playbooks/{identifier}` | incidents | — | Alternative · catalogue complet |
| 59 | Catalogue et proposition | A, S | /playbooks, /incidents/:id | `POST /api/incidents/{identifier}/playbooks` | incidents | operations · F4.08–09 | Direct · scénario du module |
| 60 | Décision et simulation | A, S | /approvals, /simulations | `GET /api/response/{collection}` | incidents | operations + API · F4.10–12 | Direct · scénario du module |
| 61 | Décision et simulation | A | /approvals, /simulations | `POST /api/response/approvals/{identifier}/approve` | incidents | operations + API · F4.10–12 | Direct · scénario du module |
| 62 | Décision et simulation | A | /approvals, /simulations | `POST /api/response/approvals/{identifier}/reject` | incidents | operations + API · F4.10–12 | Direct · intégration, hors parcours complet |
| 63 | Décision et simulation | A, S | /approvals, /simulations | `POST /api/response/approvals/{identifier}/simulate` | incidents | operations + API · F4.10–12 | Direct · scénario du module |
| 64 | Synthèse | A, S | /response | `GET /api/dashboard/incidents` | incidents | operations · F4.01 | Direct · scénario du module |
| 65 | Dossier JSON | A, S | /incidents/:id, /reports | `GET /api/reports/incidents/{identifier}` | incidents | operations · F4.13 | Direct · scénario du module |
| 66 | Santé | Public | — | `GET /` | main | — | Technique · racine |
| 67 | Santé | Public | /system-health | `GET /health/live` | main | office · F5.17 | Direct · scénario du module |
| 68 | Santé | Public | — | `GET /health` | main | — | Alternative · health/live |
| 69 | Santé | Public | /system-health | `GET /health/ready` | main | office · F5.17 | Direct · scénario du module |

## Limites

Les contrats ne permettent pas l’édition de permissions dynamiques, l’inscription publique, la récupération autonome des mots de passe, un PDF métier, ni une vue séparée de chaque sonde Wazuh à partir de readiness. La liste des catégories de rétention ne publie pas les durées effectives. Le détail des comptes est dérivé de la liste autorisée. Les simulations sont locales. Le scénario catalogue.txt a exercé les cinq playbooks dans le navigateur avec des dossiers préparés. Les refus et altérations de preuves de chaque playbook sont couverts par la preuve API de clôture F3/F4. Les techniques MITRE ne fournissent pas de rattachement aux tactiques.

## Complément de recette du 26 décembre 2026

La cartographie d’API ci-dessus est historique. La revue ciblée POST /api/soar/review/{detection_id} et l’exécution POST /api/response/approvals/{identifier}/execute sont réservées aux administrateurs. Le total historique des routes n’a pas été recalculé.

| Livrable demandé | État justifié | Preuve ou réserve |
|---|---|---|
| 1. Cahier des charges et état de l’art | À vérifier académiquement | La recette technique ne valide pas la bibliographie. |
| 2. Architecture | Partiel | Architecture et flux dans le [rapport](RAPPORT_VALIDATION_TECHNIQUE.md), cohérence UML finale à relire. |
| 3. IaC versionnée | Validé pour Moto | [Ansible](VALIDATION_IAC_ANSIBLE.md), commit 16a6f9a, 7 ressources, deuxième passage sans changement. |
| 4. Supervision | Partiel | API et services en écoute, tests isolés, interface compilée. Démonstration interactive à confirmer. |
| 5. Quinze règles Cloud | Validé en laboratoire | [Matrice](MATRICE_MITRE_CLOUD.md), test_all_cloud_rules.py et test_context_isolation.py. |
| 6. Tests et métriques | Documenté en laboratoire | [Campagne synthétique](RAPPORT_VALIDATION_TECHNIQUE.md), délai événement–alerte non mesuré. |
| 7. Trois playbooks | Validé dans le périmètre décrit | [Deux simulations et une remédiation Moto historique](../reports/soar/VALIDATION_TROIS_PLAYBOOKS.md). |
| 8. Rapport final, présentation et démonstration | À finaliser | Relecture du mémoire, répétition et soutenance non attestées par les tests. |

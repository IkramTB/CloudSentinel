# Transmission technique après F3 et F4

Version de travail du 14 décembre 2026. Aucun module F5 ou F6 démarré.

## Repères

React, TypeScript, Vite et TanStack Query. App.tsx détermine la session, les routes accessibles et les menus. La référence visuelle reste SOC Overview. Les pages Cloud et Incident sont chargées à la demande. Consulter la [matrice des routes et des droits](ARCHITECTURE_FRONTEND.md) avant de modifier un contrat. Toutes les routes API ci-dessous sont relatives à /api.

| Domaine | Lecture | Opérations |
|---|---|---|
| Supervision et posture | dashboard/overview, dashboard/posture, cloud/assets et détail, cloud/findings | Filtrage, historique, calcul PASS / (PASS + FAIL) |
| Sources et collecte | dashboard/sources, cloud/sources, cloud/collectors/status | POST cloud/collect/moto, cloud/imports/cloudtrail, cloud/imports/prowler |
| Comportement | cloud/events, detections/advanced/catalog, assessments et baselines | POST sous detections/advanced pour baselines, evaluate et bindings |
| Incidents | dashboard/incidents, dashboard/incidents/metrics, incidents, détail, notes, timeline, users selon habilitation | POST incidents, PATCH détail, assign, notes, detections, transition, playbooks |
| Réponse | playbooks, response/approvals, response/runs, reports/incidents/{id} | POST response/approvals/{id}/approve, reject ou simulate |

Réutiliser Page, Stats, Grid, Facts, Evidence, Pager, Confirm et Feedback de components/Operations ainsi que Panel, Result, Badge, Kpi, Empty et SectionHeader de components/ui. Utiliser les schémas Zod des services et le client commun. Conserver les erreurs typées, le verrou de soumission et la relecture après écriture. Aucun rejeu automatique de mutation. Une erreur de version exige une revue par l’opérateur.

## Droits et données

Le jeton reste en mémoire. Aucun stockage navigateur persistant. Garder le proxy local, TLS strict et la validation des droits côté serveur. L’observateur reste exclu des routes détaillées F3/F4 et de leurs requêtes. L’analyste travaille sur les dossiers créés ou attribués. L’administration gère les attributions, les décisions distinctes, les opérations terminales et les références comportementales. Une approbation est liée au contenu des preuves, à une version et à une durée. La simulation ne produit aucune action externe.

Privilégier les agrégats serveur. Les listes locales plafonnées à 1 000 lignes doivent signaler leur périmètre. completeRows renvoie null en cas de troncature possible. Une durée sans effectif ou un taux sans contrôles évalués reste indéterminé. Les imports sont bornés à 16 384 octets. Ne pas assimiler import ASFF et audit Prowler, ni import et collecte CloudTrail directe.

## Interface et validation

Suivre le [design system](DESIGN_SYSTEM_CLOUDSENTINEL.md). Préserver le fond noir, les tons turquoise et émeraude, les alertes ambre, les tableaux compacts, les focus visibles et les confirmations. Identifier chaque champ par un nom accessible et annoncer les erreurs. Vérifier les cinq formats de 390 à 1920 px.

Depuis dashboard avec le Node local, lancer npm run typecheck, npm run build, npm run test puis npm run test:e2e avec CS_LAYOUT=cloture_f3_f4. Archiver d’abord les sorties existantes. Vite 15173 cible exclusivement FastAPI 18081. Le jeu de référence suppose le schéma v7, 55 détections et les actifs Moto du laboratoire. Dans WSL depuis dashboard, exécuter également PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false ../backend/.venv/bin/python -B tests/check_playbooks.py sur copie temporaire automatique. Comparer les empreintes et l’audit avant et après.

Avant les prochains blocs, recenser les permissions et contrats disponibles, isoler les nouvelles routes, ajouter leurs tests de refus et de succès puis rejouer les scénarios antérieurs. Ne pas transformer une absence de contrat en donnée fictive. Voir [suivi et limites](SUIVI_FRONTEND_F3_F4.md).

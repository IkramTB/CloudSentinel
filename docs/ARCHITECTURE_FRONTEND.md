# Architecture frontend — F1 et F2

Architecture de clôture du 14 décembre 2026. Le registre des versions et la progression figurent dans [le plan F1/F2](SUIVI_FRONTEND_F1_F2.md).

## Organisation

Sous dashboard, public/sentinel.svg porte le logo. Dans src, main.tsx monte BrowserRouter et QueryClientProvider. App.tsx gère les routes, la session réactive, les menus, les notifications et le profil. components/ui.tsx regroupe Brand, Status, Empty, Result, Panel, Kpi et Badge. services/api.ts centralise fetch, le jeton et le cache. services/contracts.ts décrit les réponses Zod. pages/Login.tsx gère la connexion. pages/Dashboard.tsx contient la supervision, l’analytique et MITRE chargés à la demande. pages/Detections.tsx contient la liste et le détail. style.css charge Tailwind et les styles du design system. Les pages consomment des requêtes TanStack Query distinctes par ressource, filtre et périmètre de session. Les requêtes sont indépendantes, sans nouvelle tentative automatique. Le cache considère les valeurs fraîches pendant 30 secondes et libère les requêtes inactives après deux minutes. La déconnexion vide le cache immédiatement après la tentative de révocation. Les routes client sont /login, /, /analytics, /detections, /detections/:id et /mitre.

[Schéma de déploiement](../reports/frontend/f1_f2/schemas/architecture.html) et [cycle de session](../reports/frontend/f1_f2/schemas/session.html).

Les paramètres sont issus de reports/block8/evidence/openapi_offline.json. Vérifier les réponses peu structurées dans le schéma contre les sérialisations FastAPI, puis les valider avec Zod et en déduire les types. Refuser une structure invalide au niveau du panneau. Ne pas envoyer de valeur non fournie dans les filtres.

## F1 — réseau et session

Vite écoute sur 127.0.0.1:5173 avec port strict. CS_API_PORT règle la cible du proxy, par défaut 127.0.0.1:8001 pour la session observée, avec possibilité de sélectionner le port 8000 du guide. Ne pas basculer automatiquement de serveur pendant une session. Restreindre le proxy aux chemins /api et /health. Aucun secret dans les variables exposées au navigateur. Aucune modification de CORS ou TLS.

POST /api/auth/login reçoit username et password. Effacer le champ de mot de passe après soumission. Conserver access_token et l’échéance issue de expires_in en mémoire uniquement. GET /api/auth/me établit l’identité et le rôle. Ne jamais placer le jeton dans une URL, le cache de données, les journaux ou un stockage persistant. Un rechargement exige une nouvelle connexion. Il ne révoque pas automatiquement la session serveur.

La session est réévaluée au retour du focus et toutes les 60 secondes lorsque la page est visible. Si cette vérification échoue, le client ferme la session locale par précaution. Sur expiration, révocation ou 401 authentifié, annuler les requêtes et vider session et cache. Distinguer le refus de connexion initial. POST /api/auth/logout attend 204. Si le serveur est inaccessible, fermer localement et signaler que la révocation distante reste incertaine. Pas de nouvelle tentative automatique sur les mutations. Gérer 403 par refus local, 404 par ressource indisponible, 422 par message de validation, 429 par invitation à patienter et 503 par indisponibilité. N’afficher aucun corps d’erreur brut.

## F2 — matrice de lecture

| Écran | GET | Périmètre |
|---|---|---|
| Santé | /health/live, /health/ready | Disponibilité distincte du processus et de ses dépendances |
| SOC et analytique | /api/dashboard/overview, /api/dashboard/risk | read. Contenu Cloud limité aux opérateurs |
| Chronologie | /api/dashboard/timeline | read pour wazuh, opérateurs pour cloud. Pas de sévérité sur cloud |
| MITRE ATT&CK | /api/dashboard/mitre, /api/dashboard/mitre/timeline | read, Wazuh uniquement. Respecter les limites de 200 associations et 20 techniques temporelles |
| Sources et posture | /api/dashboard/sources, /api/dashboard/posture | cloud_read, distinguer catalogue, dernières exécutions et état de santé |
| Incidents | /api/dashboard/incidents, /api/dashboard/incidents/metrics | cloud_read, visibilité du compte. MTTA et MTTR en secondes avec effectif éligible |
| Détections restreintes | /api/detections/ | read. Projection réduite pour observer, limit, offset et status |
| Recherche et détail | /api/detections/search, /api/detections/{identifier} | cloud_read pour admin et analyst. Ne pas appeler pour observer |

Les contrôles de navigation complètent les autorisations FastAPI. Aucun appel d’ingestion, collecte, évaluation ou réponse aux incidents dans F1/F2.

## Interprétation

- Recherche par rule_id, severity, agent, technique, min_risk, max_risk, start et end. Tri recent ou risk. La réponse de recherche fournit items, offset et limit sans total filtré. La recherche demande onze lignes pour en afficher dix et vérifier la présence de la suivante. Aucun champ de recherche libre fictif.
- MITRE et source ne figurent pas dans la projection de recherche. Le détail est chargé pour chaque ligne affichée aux opérateurs, soit dix appels supplémentaires maximum par page, mutualisés avec la page de détail par le cache. Il contient jusqu’à 100 preuves et un indicateur de troncature. Version et facteurs historiques peuvent être nuls. Ne déduire ni description ni facteur absent.
- Seules les routes acceptant des dates réagissent au filtre temporel. Intervalles comparables de même durée, calculés en UTC. Ne pas reconstituer de série depuis un total. Séparer Wazuh et Cloud, historical_unversioned et 2.0-cloud. Un score est un indicateur de risque.
- Identifier les agrégats globaux et les données de test incluses. Ne pas attribuer de provenance lorsque le serveur ne la donne pas. Comparer les sources uniquement avec des mesures de même définition et période. Sélectionner un scope Cloud explicite pour isoler Moto des exports. Afficher « Indéterminé » lorsque PASS + FAIL vaut zéro.

## Routes et limites des responsabilités

| Route | Vue et données | Accès |
|---|---|---|
| `/login` | Login, sondes publiques, formulaire et retour de session | Visiteur |
| `/` | SOC Overview, flux logique, historique du risque et activité | Trois rôles, panneaux opérationnels conditionnels |
| `/analytics` | Chronologie et comparaison, distributions, scores et associations MITRE | Trois rôles, Cloud réservé aux opérateurs |
| `/detections` | Journal paginé et filtres | Lecture réduite pour observer, recherche pour admin et analyst |
| `/detections/:id` | Provenance, score, techniques et événements sources | admin et analyst |
| `/mitre` | Série, intensité et règles Wazuh | Trois rôles |

Le visiteur est redirigé vers la connexion. Une session valide ouvre la vue SOC. Une route absente du périmètre courant revient à la vue SOC. FastAPI reste responsable de chaque autorisation. Une déclaration « À venir » dans le menu ne crée aucune route.

PageShell et TopBar organisent le cadre. Toolbar monte les filtres dans l’en-tête par portail React. Le module Dashboard est chargé à la demande. Flow représente les composants logiques sans inférer le trafic. Gauge sert au risque moyen et au score individuel. TechniqueMatrix utilise les intervalles UTC renvoyés, sans déduire les tactiques manquantes. Les conventions graphiques sont décrites dans le [design system](DESIGN_SYSTEM_CLOUDSENTINEL.md).

La connexion valide les champs obligatoires, verrouille les soumissions concurrentes et efface le secret dès l’envoi. Les refus 401 et 403 de connexion partagent un message générique. Les deux sondes du formulaire sont renouvelées toutes les 30 secondes et à la demande. Une réponse de vie positive avec préparation HTTP 503 indique un service dégradé. La déconnexion purge la session locale même si la révocation distante ne peut être attestée.

## Recette et déploiement

Le client de développement relaie les appels vers FastAPI sans accès direct à SQLite ou Wazuh. La version compilée dans dist nécessite un hébergement avec repli SPA, un relais des routes API et de santé et une politique de sécurité adaptée. Aucun déploiement de production n’est inclus. Les tests réels utilisent un second Vite avec cache séparé et une instance FastAPI dédiée, ouverte uniquement après copie privée de la base. Voir les [commandes](SUIVI_FRONTEND_F1_F2.md) et la [transmission](TRANSMISSION_FRONTEND_F3_F4.md).

## Extension F3 et F4 — validation en cours

Les routes opérateur sont chargées à la demande. App.tsx réserve les composants aux rôles admin et analyst. Un accès direct sans session revient à la connexion. Un observateur authentifié revient à SOC Overview. Les groupes Cloud Security, Incident Management et SOAR gardent le rail et ouvrent une navigation secondaire. Les modules ultérieurs restent inactifs.

Operations.tsx fournit les conteneurs, listes, faits, pagination et retours de mutation. services/ops.ts utilise le client en mémoire existant, valide chaque réponse et sépare les clés TanStack des projections F2. Les lectures sont annulables. Les écritures utilisent un verrou local, une confirmation pour les opérations à effet et une invalidation des requêtes. Le délai des seules collectes Moto est porté à 75 secondes. Une réponse perdue doit être vérifiée dans l’historique, sans rejeu automatique. Le serveur arbitre les autorisations, versions, limites et transactions.

### Matrice pages et contrats

Préfixe commun des chemins serveur `/api/`. GET sauf indication explicite.

| Route React | Contrats FastAPI |
|---|---|
| /cloud | dashboard/overview, dashboard/posture, cloud/assets, cloud/findings, cloud/collectors/status |
| /cloud/assets | cloud/assets |
| /cloud/assets/:id | cloud/assets/{asset_id}, cloud/findings |
| /cloud/posture | dashboard/posture, dashboard/overview, cloud/assets, cloud/findings, cloud/collectors/status |
| /cloud/collections | POST cloud/collect/moto, cloud/collectors/status |
| /cloud/sources | cloud/sources, dashboard/sources, cloud/collectors/status |
| /cloud/imports | POST cloud/imports/cloudtrail et cloud/imports/prowler, cloud/collectors/status |
| /cloud/behavior | cloud/events, detections/advanced/catalog, assessments et baselines sous detections/advanced, POST detections/advanced/evaluate, baselines et bindings |
| /response | dashboard/incidents, dashboard/incidents/metrics |
| /incidents | incidents avec status, limit, offset et incidents/{id} pour les preuves et dates visibles |
| /incidents/new | POST incidents, préassociation depuis /detections/:id |
| /incidents/:id | GET et PATCH incidents/{id}, GET notes et timeline, POST assign, transition, notes, detections et playbooks sous incidents/{id}, users pour l’administration, playbooks, response/approvals, response/runs, reports/incidents/{id} |
| /playbooks | playbooks |
| /approvals | incidents, incidents/{id}, response/approvals, response/runs, POST response/approvals/{id}/approve ou reject |
| /simulations | incidents, incidents/{id}, response/approvals, response/runs, POST response/approvals/{id}/simulate |

### Matrice de permissions

| Fonction | Administrateur | Analyste | Observateur |
|---|---|---|---|
| F3, lecture, collecte locale, imports, évaluation | Oui | Oui | Non |
| Approbation de référence et association d’identité | Oui | Non | Non |
| Dossiers et export JSON | Tous | Créés ou attribués | Non |
| Création, édition, notes, preuves, transitions non terminales | Oui | Selon visibilité | Non |
| Attribution à un analyste actif, clôture, faux positif et réouverture | Oui | Non | Non |
| Consulter et demander un playbook | Oui | Selon visibilité | Non |
| Approuver ou rejeter | Oui, distinct du demandeur | Non | Non |
| Simuler | Si autorisé | Si autorisé et dossier visible | Non |

Les approbations sont propres à un dossier et une version. Une modification invalide les demandes en attente ou approuvées. La décision est réservée à un administrateur distinct. Le client contrôle l’échéance, l’état et les références de version. Le serveur vérifie à nouveau le catalogue et l’empreinte complète des preuves. Une simulation produit des recommandations et zéro action externe. Une contrainte unique et l’état SIMULATED empêchent la réutilisation.

Le MTTA est le délai moyen avant la première transition IN_PROGRESS. Le MTTR considère les dossiers résolus ou clos sans réouverture et avec date de résolution valide. La population est définie par la création sur la période. Chaque durée conserve son effectif éligible. Les détails d’analyste et les agrégats globaux de demandes expirées ne sont pas reconstruits.

Les sources SVG des cinq schémas pédagogiques sont sous reports/frontend/f3_f4/schemas. La matrice et les schémas décrivent la version de travail, sans modification des diagrammes UML validés.
### Contrôle des agrégats et des réponses

Les KPI d’inventaire, de posture et d’incidents utilisent les agrégats serveur. Les ventilations locales et les identités en échec ne sont calculées que sur un historique complet. À 1 000 observations, completeRows suspend le calcul par prudence, même lorsque le total vaut exactement 1 000. Les filtres et graphiques historiques indiquent leur population. Le catalogue est relu par tests/check_playbooks.py avec deux administrateurs éphémères sur copie indépendante. Le contrôle des preuves est réexécuté par le serveur à la simulation.

## Administration, restitution et démonstration

Les routes F5 sont déclarées dans App.tsx selon le rôle de session. Le composant Office chargé à la demande utilise Page avec un groupe de liens explicite. Les contrats et contrôles de fichiers se trouvent dans services/office.ts. Le schéma public des comptes omet les champs non requis. Le formulaire emploie FormData à la soumission, sans placer les secrets dans le cache. Le client accepte du texte CSV uniquement sur demande explicite et après contrôle du type de réponse.

| Vues | Contrats | Limites |
|---|---|---|
| /account, /account/security | GET /api/auth/me, POST /api/auth/change-password | Tous les rôles. Le changement révoque les sessions |
| /admin, /admin/users, /admin/new | GET et POST /api/users, PATCH /api/users/{user_id} | Administration. Curseur after, aperçu plafonné à 100 comptes |
| /admin/permissions | Matrice informative, app/core/permissions.py | Aucune édition des permissions |
| /admin/audit | GET /api/audit | Curseur before. Les événements SOAR détaillés relèvent de la chronologie du dossier |
| /admin/retention | POST /api/retention | dry_run puis confirmation distincte. Limite par catégorie 1 à 1 000 |
| /reports | GET /api/reports/detections, /api/reports/cloud/{collection}, /api/reports/incidents/{identifier} | Opérateurs. Listes JSON et CSV, incident JSON seul |
| /system-health | GET /health/live, /health/ready et /api/dashboard/sources | Opérateurs. Sonde Wazuh conjointe |

Le port par défaut reste 8001. Tests sur 15173 et 18081. Démonstration sur 15174 et 18181 avec copie du schéma et sélection des seules ressources Moto. Le processus de démonstration bloque les lectures Wazuh brutes, la collecte et le déclenchement de l’ingestion. Le bandeau de démonstration est lié au profil de proxy. Voir la [matrice](MATRICE_TRACABILITE_COMPLETE.md) et le [guide de démarrage](GUIDE_DEMARRAGE_GLOBAL.md).

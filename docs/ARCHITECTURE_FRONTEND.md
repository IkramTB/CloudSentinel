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

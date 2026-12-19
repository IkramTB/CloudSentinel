# CloudSentinel — Intégration du frontend et soutenance F6

Campagne locale des 19 et 20 décembre 2026. Cette note complète les contrats et la matrice fonctionnelle. La recette applicative est réussie sur copie isolée. La clôture d’exploitation reste ouverte.

## Architecture et responsabilités

Le navigateur charge la SPA React et TypeScript depuis Vite. Le point d’entrée monte la frontière de rendu avant le chargement différé des pages. App.tsx porte la navigation, la session et les permissions d’affichage. Les composants Panel, Grid, Badge et Result partagent les conventions de présentation. Les pages consomment les contrats Zod via TanStack Query. Les clés distinguent routes et filtres. Les métriques temporelles proviennent des intervalles du serveur. Un inventaire historique ne démontre pas le fonctionnement présent d’un collecteur.

| Périmètre | Composants | Flux et limite |
|---|---|---|
| F1 | Login, App, RenderBoundary, api.ts | Connexion, révocation, cache mémoire, retour à la connexion en cas d’échec |
| F2 | Dashboard, Flow, Detections | Agrégats SOC, chronologie, MITRE et événements sources. Le flux est un schéma logique |
| F3 | Cloud, Collection, Behavior | Inventaire, constats, imports et conformité. Distinguer Moto et provenance réelle |
| F4 | Investigation, Response | Dossiers visibles selon rôle et attribution. Approbation distincte de la demande, exécution simulée |
| F5 | Office, Reports | Utilisateurs, journal, rôles, exports, état système |
| F6 | Harnais Playwright, contrôle du rendu, laboratoire | Trois campagnes sur copies privées. Démonstration distincte du service principal |

### Diagramme de composants UML

```plantuml
@startuml
left to right direction
actor "Utilisateur" as U
component "React Router\nPages et composants" as UI
component "TanStack Query\nfetch et Zod" as Client
component "Proxy local Vite" as Proxy
component "FastAPI\nSession et permissions" as API
database "SQLite" as DB
component "Manager Wazuh" as Manager
component "Indexer Wazuh" as Index
component "Filebeat" as FB
U --> UI
UI --> Client
Client --> Proxy : /api, /health
Proxy --> API : HTTP local
API --> DB : données et audit
API --> Manager : HTTPS
API --> Index : HTTPS
Manager --> FB : alertes
FB --> Index : TLS
@enduml
```

### Diagramme de séquence UML

```plantuml
@startuml
actor Utilisateur as U
participant React as R
participant FastAPI as F
database SQLite as D
U -> R : Connexion
R -> F : POST /api/auth/login
F -> D : Vérifier le compte, ouvrir la session
F --> R : Jeton et durée de validité
R -> F : GET /api/auth/me
F --> R : Rôle établi par le serveur
R -> F : GET /api/dashboard/overview
alt Session valide
 F -> D : Agrégats autorisés
 F --> R : 200 et projection par rôle
else Session révoquée
 F --> R : 401
 R -> R : Vider session et cache
end
R -> F : GET /api/users
alt Administrateur
 F --> R : 200
else Analyste ou observateur
 F --> R : 403
end
R -> F : POST /api/auth/logout
F --> R : 204
@enduml
```

## Frontières de sécurité

Le jeton Bearer reste en mémoire. Les requêtes excluent les cookies et refusent les redirections. Un 401 authentifié déclenche la purge locale. Le rôle affiché ne dispense jamais du contrôle FastAPI. Le client traite séparément 403, erreur amont et contrat invalide. Une erreur après une réponse saine invalide maintenant l’indicateur vert. SQLite et Wazuh restent indéterminés si la sonde commune échoue. Un 503 seul ne localise pas la panne.

La revue statique du code source n’a pas relevé d’injection HTML directe, de stockage Web des jetons ou de secret explicite dans les variables frontend examinées. Les diagnostics de rendu consignent le type et la pile de composants. La politique CSP, la validation des contrats, les tests des cellules CSV dangereuses et les contrôles des rôles réduisent les risques. Ces vérifications ne valent ni audit exhaustif de sécurité ni certification d’accessibilité. La révocation a été rejouée, sans attente chronométrée de toute la durée de vie d’une session réelle.

## Parcours de soutenance — 10 minutes

Avant projection, vérifier /health/ready, la liaison Filebeat, l’agent 001, l’historique et l’espace libre. Utiliser uniquement des comptes autorisés. Préparer l’authentification hors projection. Ne jamais montrer l’onglet réseau, les en-têtes, une réponse brute sensible, les fichiers de configuration ou les journaux privés.

| Temps | Étape | Preuve et discours |
|---|---|---|
| 0:00 | 1. Connexion | Montrer le mode, le rôle, les indicateurs de disponibilité. Masquer la saisie |
| 0:40 | 2. Vue SOC | Distinguer historique, risque et période. Les 55 détections incluent des essais |
| 1:25 | 3. Agent | Si disponible, montrer le statut dans Wazuh. Sinon utiliser la preuve datée et annoncer son ancienneté |
| 2:00 | 4. Alerte | Dans Wazuh autorisé, sélectionner une alerte et son niveau. En secours, présenter la mesure API horodatée |
| 2:40 | 5. Détection | Filtrer puis consulter une fiche. Ne pas attribuer une alerte récente à cette fiche sans identifiant commun |
| 3:25 | 6. Corrélation | Ouvrir les événements sources et les techniques MITRE. Une source unique ne démontre pas une corrélation multiple |
| 4:10 | 7. Incident | Passer explicitement au laboratoire pour présenter un dossier synthétique, sa chronologie et les rôles |
| 5:00 | 8. CSPM | Montrer les 8 actifs Moto et les services IAM, S3 et EC2. Aucune ressource AWS réelle revendiquée |
| 5:45 | 9. Conformité | 5 succès, 3 échecs et 2 inconnus donnent 5/8, soit 62,5 % sur les résultats évaluables |
| 6:25 | 10. SOAR | Ouvrir une simulation existante et son journal. Expliquer la séparation demandeur/approbateur sans action externe |
| 7:35 | 11. Administration | Montrer la matrice, l’audit, les formats CSV et JSON. Éviter toute purge et tout changement de compte réel |
| 8:45 | 12. Résultats | Présenter 123 tests Python, 64 Vitest, 20 Playwright, puis les limites de disponibilité et le mode de secours |

## Solution de secours

Le contrôle du laboratoire est disponible via `pwsh.exe -File dashboard/demo/start.ps1 -Mode check` depuis la racine. Pour la présentation, lancer le même script en mode `api` puis `ui` dans deux terminaux distincts. Saisir trois secrets temporaires hors projection. Vérifier le bandeau de démonstration sur http://127.0.0.1:15174 avant connexion. Le serveur de secours sur 18181 utilise une base éphémère et interdit les opérations amont. Le mode check a confirmé les connexions, les trois vues SOC et les liens référentiels. Cette campagne n’a pas répété une soutenance interactive complète sur 15174.

Si WSL lui-même est indisponible, ouvrir hors ligne la galerie de la campagne dans reports/captures_frontend_finales/F6_20261220_0005/index.html. Les figures sont datées. Les fiches Wazuh et tests synthétisent les observations, sans simuler des écrans du produit.

## Limites et perspectives

Les routes du parc d’agents et des alertes brutes sont vérifiées côté API. La matrice ne prévoit pas de page React dédiée dans la livraison observée. Les lire dans Wazuh ou présenter les preuves. L’extension de ce périmètre requiert une décision de conception. Priorité avant clôture à la stabilisation du stockage, à la validation durable des alertes et à une répétition nominale sans altérer l’historique.

# Bloc 3 — Sécurisation et fiabilisation du backend

## Connexion après création d’un compte — 23 décembre 2026

Utiliser l’identifiant du compte, puis le mot de passe exact. React met l’identifiant en minuscules et retire les espaces périphériques. FastAPI applique désormais cette normalisation aux identifiants ASCII avant le contrôle du format, à la création comme à la connexion. Auparavant, le motif rejetait les majuscules avant la conversion Pydantic, avec un HTTP 422 avant la vérification du secret. La casse et les espaces du mot de passe restent significatifs.

Pour changer de compte, utiliser Déconnexion et attendre le formulaire. La session est conservée en mémoire dans chaque onglet. Une actualisation impose une nouvelle connexion. Une readiness Wazuh dégradée ne doit pas bloquer la consultation du SOC local. Une route protégée non autorisée renvoie au SOC et l’API contrôle les droits indépendamment.

En cas d’échec, relever uniquement l’heure, le statut HTTP de POST /api/auth/login puis celui de GET /api/auth/me et la route obtenue. Ne pas exporter les corps, les en-têtes ni les jetons. Un refus 401, une validation 422 et une limitation 429 correspondent à des étapes différentes. L’absence de login.denied ne prouve pas qu’aucune tentative n’a eu lieu.

Sur la base principale, le compte Observateur créé via l’administration était actif et deux connexions ont réussi le 23 décembre à 15 h 07 et 15 h 08 UTC. La première a précédé le correctif. Le premier échec signalé en minuscules reste inexpliqué. Les essais de création des trois rôles utilisent une copie isolée pour éviter d’introduire des comptes de test dans la base principale. Voir backend/tests/test_security.py, dashboard/tests/auth.test.tsx et dashboard/tests/office.ts.

## Contexte et audit initial

Au commit `0996bbc`, la collecte incrémentale et les commits par page étaient opérationnels. L’API n’authentifiait pas les clients et n’établissait pas de séparation entre lecture, déclenchement et administration. Les identifiants Wazuh étaient techniques et externes au dépôt, mais les deux clients permettaient la désactivation de TLS. L’exposition OpenAPI était permanente, les réponses Manager étaient peu filtrées, la santé ne sondait aucune dépendance, et les fichiers WAL/SHM n’étaient pas spécifiquement ignorés. Le bloc 3 ajoute une frontière de sécurité sans modifier les algorithmes de détecteur.

Références de méthode : [OWASP API Security Top 10 2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/), [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats), [SSL avec HTTPX](https://www.python-httpx.org/advanced/ssl/). Cette revue est limitée au prototype et aux scénarios testés.

## Exigences et traçabilité

Les identifiants du bloc 1 et du bloc 2 ne changent pas. Les exigences ci-dessous précisent le périmètre d’identité, autorisation, audit et fiabilisation.

| Exigence | Implémentation | Vérification |
|---|---|---|
| EF-15.1 | Comptes, connexion, sessions limitées, changement de mot de passe, déconnexion et initialisation CLI. | Connexion, durée, révocation, mot de passe, compte désactivé. |
| EF-15.2 | Autorisation par rôle, résumé pour observateur, administration contrôlée. | Accès anonyme, restrictions d’objet et de propriété, refus d’élévation, dernier admin. |
| EF-17.1 | Audit SQLite et événements HTTP structurés. | Connexion acceptée/refusée, accès interdit, changement administratif et résultat d’ingestion. |
| EF-17.2 | Rétention par catégories à durée configurable, dry-run et exécution explicite. | Conservation des candidats actifs, registre idempotent, purge bornée et rollback. |
| EF-17.3 | Santé publique minimale et état opérationnel protégé. | Sondes amont simulées, panne SQLite, métriques d’ingestion et temporisation. |
| ENF-06 | TLS strict, CA configurable, secrets hors dépôt et entrées bornées. | CA, refus, absence de repli, contrôle CORS, limite de corps et de fréquence. |
| ENF-07 | Migration v3 additive sur bases isolées, protection de la base du laboratoire. | Migration depuis v2, seconde exécution, erreur DDL atomique, vérification SHA-256. |

## Conception et menaces STRIDE

Actifs : mots de passe, sessions, comptes, détections, registre d’ingestion, identifiants Wazuh et preuve d’audit. Acteurs : observateur, analyste, administrateur, client anonyme et services externes. Frontières : API HTTP, fichier SQLite, processus backend et HTTPS Wazuh. Échelle locale : vraisemblance 1 à 3 et impact 1 à 3. Produit de 1 à 2 faible, 3 à 4 moyen, 6 à 9 élevé. Les valeurs orientent la priorité et ne mesurent pas un risque de production.

| Menace | Point d'entrée et conséquence | Score initial | Réduction et résidu |
|---|---|---:|---|
| Usurpation | API anonyme ou interception d’un jeton. | 9 | Sessions à durée limitée et comptes actifs. HTTPS entrant et stockage navigateur restent à sécuriser au déploiement. |
| Altération | Rôle transmis par le client, écritures ou état usurpés. | 9 | RBAC serveur, validation stricte et opérations administratives transactionnelles. Un OS compromis contourne ces contrôles. |
| Répudiation | Analyse ou changement de compte sans preuve d’auteur. | 6 | Audit corrélé à l’ID généré. SQLite reste modifiable par un administrateur de l’hôte. |
| Divulgation | Champs amont, corps d’erreur, jetons et données d’audit. | 9 | Filtrage, erreurs minimales, pas de jeton ni de corps dans le journal HTTP. Les dossiers locaux nécessitent des permissions système. |
| Déni de service | KDF coûteux, appels d’analyse ou flux trop grands. | 6 | Quotas, sémaphore de calcul et limites de pages/corps. Protection par processus, proxy et quotas distribués futurs. |
| Élévation | Appel de route administrative, désactivation du dernier admin. | 9 | Rôle contrôlé à chaque session et dans les écritures sensibles. Les requêtes déjà autorisées peuvent aller à leur terme pendant une révocation. |

## Identité, mots de passe et jetons

[scrypt dans la bibliothèque standard](https://docs.python.org/3/library/hashlib.html#hashlib.scrypt) utilise un sel aléatoire de 16 octets et `N=32768, r=8, p=3`. La comparaison est constante pour le condensat. Le format `scrypt-v1` permet d'identifier les paramètres et de prévoir le changement de version. Aucun renouvellement automatique du format n'est activé. Un nouveau mot de passe doit compter 12 à 128 caractères. La vérification d'un utilisateur inconnu exécute le même KDF sur une empreinte factice. Le budget est limité à deux calculs simultanés par processus.

Les jetons opaques Bearer proviennent de 32 octets aléatoires. Il n'y a ni JWT CloudSentinel, ni clé de signature, ni algorithme sélectionné par le client. SQLite garde leur SHA-256 et leur expiration, jamais le jeton brut. Chaque utilisation résout le compte actif et son rôle actuel en une requête. Le logout révoque la session courante, le changement de mot de passe et les modifications de rôle ou de statut révoquent les sessions concernées. Dix sessions au plus par utilisateur sont conservées à la connexion, et la durée par défaut est de 1800 secondes. Il n'y a pas de refresh token. La gestion du JWT technique Wazuh est indépendante de l'authentification CloudSentinel.

## Matrice RBAC et protection HTTP

| Route ou catégorie | Public | Observateur | Analyste SOC | Administrateur |
|---|---|---|---|---|
| /, /health, /health/live, /health/ready | Oui | Oui | Oui | Oui |
| POST /api/auth/login | Oui, avec quota | Oui | Oui | Oui |
| /api/auth/me, logout, change-password | Non | Soi | Soi | Soi |
| GET /api/detections/ | Non | Résumé | Oui | Oui |
| GET /api/alerts/, /api/wazuh/*, /api/ingestion/status | Non | Non | Oui | Oui |
| POST /api/detections/run | Non | Non | Oui | Oui |
| /api/users, /api/users/{id}, GET /api/audit, POST /api/retention | Non | Non | Non | Oui |

Les modifications de rôle ou de statut sur soi sont refusées. L’invariant du dernier administrateur actif est vérifié dans la transaction d’écriture. Le quota de connexion combine une limite globale (120/min) et une limite IP (12/min), sans blocage par nom d'utilisateur. Le changement de mot de passe et la création de comptes partagent un budget par utilisateur (8/min). L'analyse est limitée à 8 déclenchements/min par utilisateur, et les bornes de page héritées restent en place. Les corps des opérations JSON sont limités à 16 Kio. Le middleware utilise un identifiant de requête généré, protège les caches et renvoie un message générique pour les erreurs inattendues. La validation Pydantic refuse les champs supplémentaires pour les écrits de sécurité et ne réinjecte pas les valeurs invalides dans les réponses.

CORS est désactivé par défaut, avec liste d'origines stricte et sans cookies CORS. OpenAPI, Swagger et Redoc sont désactivés sauf opt-in du profil de développement. Protéger les proxys de confiance et désactiver leurs en-têtes transférés lorsqu'ils sont inutiles. Pour éviter la duplication de journaux HTTP bruts par Uvicorn, déployer avec `--no-access-log` ou configurer le format de journaux du frontal.

## Configuration et TLS

Le profil par défaut est `production`. Le fichier `backend/.env.example` ne contient que des paramètres fictifs ou vides. Les clients exigent HTTPS et refusent une URL comportant des identifiants ou un chemin. La CA configurée est chargée dans un contexte SSL qui vérifie chaîne et nom. Les connexions ignorent la configuration proxy héritée de l'environnement. Les erreurs de certificat ne provoquent aucune nouvelle tentative en clair ou sans vérification. L'exception exige à la fois le profil `lab`, `CLOUDSENTINEL_ALLOW_INSECURE_WAZUH=true` et un `*_VERIFY_SSL=false` explicite. Elle reste impossible en production.

| Service | Résultat réel strict | Remise en service proposée |
|---|---|---|
| Manager 55000 | Certificat auto-signé, SAN `DNS:localhost`. La CA locale du clone ne le valide pas (18). Avec ce certificat public explicitement approuvé en mémoire, `localhost` réussit et `127.0.0.1` échoue sur le nom (64). | Faire vérifier la provenance du certificat Manager, le fournir comme ancre dédiée ou déployer une chaîne approuvée, puis utiliser un nom correspondant au SAN. |
| Indexer 9200 | Certificat signé par la CA du laboratoire, SAN `DNS:wazuh.indexer`. Le magasin système seul refuse la chaîne (20). La CA locale accepte `wazuh.indexer`, mais refuse l'adresse configurée (64). | Fournir la CA et résoudre `wazuh.indexer` vers le service dans l’environnement de déploiement. |

Les paramètres `.env` du laboratoire contenaient les anciennes désactivations TLS pendant la validation isolée. Ils sont passés en mode strict lors de l'activation partielle consignée ci-dessous. La future exposition HTTPS de CloudSentinel nécessite un frontal maîtrisé.

## Journalisation, audit et rétention

Le journal HTTP JSON contient UTC, niveau, composant, événement, identifiant de requête, ID interne facultatif, code et durée. Les chemins bruts, mots de passe, jetons et corps en sont exclus. L’audit SQLite garde les identifiants interne acteur/cible, l'opération, l'heure et le résultat. Les opérations d’écriture des comptes, sessions et rétention sont auditées dans leur transaction. L’ingestion enregistre un début et un résultat. Les refus d’accès sont audités dans la limite d'un budget et les résultats secondaires sont en meilleur effort afin de ne pas réécrire une opération déjà validée.

La rétention administrative est **dry-run par défaut**. L’application effective exige une activation explicite et limite chaque catégorie à 1–1000 éléments par appel. Les sessions expirées et audits plus vieux que 90 jours sont supprimables. Le JSON des candidats consommés plus vieux que 30 jours peut être remplacé par `{}`, mais l'identifiant et le statut restent. Les seuils d’audit et de candidats sont réglables (1 à 3650 jours). Les candidats actifs, événements confirmés ou rejetés, leurs identités, détections, liens, checkpoint et balayage ne sont pas purgés. Cette conservation limite les doublons au rejeu et nécessite un arbitrage de croissance ultérieur. Le résultat de dry-run produit une estimation bornée et sa propre trace d'audit. Aucune purge automatique n'est lancée.

## Disponibilité et observabilité

`/health` et `/health/live` indiquent la présence du processus. `/health/ready` exige SQLite v3, un administrateur actif et deux dépendances amont joignables selon les sondes. Le Manager doit signaler trois services principaux actifs, et l’Indexer retourner une page de recherche valide de taille 1. Le cache de 15 secondes est local au processus, avec timeout de 3 secondes et réponse minimale. `/api/ingestion/status` protège l'heure de progression, l'état du balayage, le nombre d'événements enregistrés/rejetés et les compteurs d'audit d'erreur, conflit et succès. Les compteurs d'audit portent sur les lignes encore retenues. Ils ne sont pas des métriques distribuées ni des débits.

## Migration v3 et procédure de déploiement

La version 3 ajoute `security_users`, `security_sessions`, `security_audit` et leurs index. Elle exige le schéma v2 complet et conserve les lignes et contraintes des blocs précédents, y compris le balayage actif. La commande est transactionnelle et réexécutable. Une erreur de création laisse la version v2. Une base nouvelle est initialisée v2 puis v3. Une base existante n'est pas promue par le démarrage. Aucune création automatique de compte n'est prévue.

1. Sur une base isolée ou après autorisation pour le laboratoire, arrêter proprement les écrivains et faire une sauvegarde cohérente via SQLite backup. Vérifier `integrity_check`, `foreign_key_check`, le SHA-256 et les compteurs.
2. Exécuter depuis `backend/` : `./.venv/bin/python -m app.services.security_schema --database /chemin/autorise/cloudsentinel.db`.
3. Vérifier la version 3, l’intégrité et la conservation des résultats et de la progression.
4. Préparer les CA, noms et identifiants techniques. Déployer le frontal HTTPS avec des permissions fichier et de sauvegarde appropriées. Exemple local : `uvicorn app.main:app --host 127.0.0.1 --no-access-log --no-proxy-headers`.
5. Initialiser **uniquement sur une base autorisée** via `./.venv/bin/python -m app.services.accounts --database /chemin/autorise/cloudsentinel.db --username admin-local`. L'opérateur saisit deux fois le mot de passe sans l'afficher. Le mécanisme refuse une base contenant déjà un utilisateur.
6. Pour restaurer, conserver la base courante et ses compagnons, utiliser SQLite backup pour écrire la sauvegarde dans un fichier distinct, vérifier la copie, puis la promouvoir sur autorisation. Une restauration v2 remet les routes protégées en indisponibilité jusqu'à nouvelle migration.

## Revue OWASP et limites

| Risque 2023 | Mesure et preuve | Limite |
|---|---|---|
| API1, API3, API5 | Session vérifiée côté serveur, restrictions de routes, liste blanche pour propriétés des agents et des résumés. Tests d’élévation et de propriétés. | Pas de cloisonnement multi-tenant ou d’attribution par incident. |
| API2 | scrypt, jeton opaque, expiration, invalidation et refus génériques. Tests de jeton expiré, malformé et révoqué. | Aucun MFA ni fournisseur d’identité. |
| API4, API6 | Quotas, limites de corps et pages, sémaphore KDF. Tests 413 et 429. | Pas de politique multi-worker globale ni gestion avancée de débit réseau. |
| API7 | Hôtes amont configurés côté serveur en HTTPS, aucune URL reçue du client. | Le fichier de configuration reste une frontière d’administration. |
| API8 | Vérification TLS et CORS restrictif, docs fermées par défaut, traces réduites. | HTTPS entrant et correction des CA et noms restent à déployer. |
| API9 | Inventaire des routes et profils, contrôle des schémas SQLite. | L'inventaire de déploiement doit suivre les futurs services et versions. |
| API10 | Réponses amont filtrées, délais et erreurs génériques, refus du TLS invalide. | La validation métier complète de chaque document Wazuh demeure partielle. |

## Vérification isolée et perspective académique

La référence avant changement a donné 67 tests réussis en 6,28 s. La suite finale passe avec 90 tests en 21,85 s, zéro échec, aucun test ignoré et zéro accès SQLite interdit après la sonde de vérification du garde-fou. Les suites ciblées ont confirmé 23 tests de sécurité en 16,34 s, deux tests de migration en 4,18 s et 67 tests de non-régression en 9,73 s. La syntaxe des 32 fichiers Python a été vérifiée.

Une copie cohérente de la base du laboratoire a conservé 55 détections, 55 sources, un événement confirmé, l'identité correspondante, le registre, le checkpoint et le balayage actif après deux migrations. Le compte créé sur la copie a permis connexion et consultation. À cette étape isolée, la base réelle conservait son schéma v2, son checkpoint et le SHA-256 `0de2d4413fa05a4d6bda47ce3837dcba3a235c52f11775216c663b4c8e2771de`.

La contribution est la séparation entre identité utilisateur et compte Wazuh, avec autorisation serveur et conservation prudente des événements de reprise. La portée des preuves ne constitue ni certification ni test de pénétration. Pour le bloc 4, préparer un connecteur Cloud à identité limitée. La campagne d’activation ci-dessous distingue les opérations réalisées des préconditions encore ouvertes.

## Activation partielle du laboratoire

Le 11 décembre 2026, une sauvegarde cohérente a été créée via l'API SQLite en ouvrant la source en lecture seule. Son chemin est `database/backups/cloudsentinel_pre_v3_20261211T221334597372Z.db`. Après restauration sur un fichier isolé, deux migrations v3 et trois validations de rôle sur cette copie ont réussi. Aucun utilisateur de test n'a été créé sur la base réelle.

La migration réelle v2 vers v3 a ensuite réussi. Les sept tables métier et leurs définitions SQL sont identiques à celles de la sauvegarde : 55 détections, 55 liens, 0 candidat, 1 événement d'ingestion, 1 checkpoint, 1 balayage et 1 identité. La révision 2, la borne haute et le curseur actif ont été conservés. `integrity_check` indique `ok` et `foreign_key_check` ne renvoie aucune ligne. Les trois tables de sécurité et leurs index ont été ajoutés sans modifier les anciennes structures.

| Étape | SHA-256 |
|---|---|
| Base v2 avant migration | `0de2d4413fa05a4d6bda47ce3837dcba3a235c52f11775216c663b4c8e2771de` |
| Sauvegarde SQLite v2 | `ff9d7cc3ef5b9b31a2662aa95e0e845f9b0e87677871abed21e4fe779196f39a` |
| Base réelle v3, avant sondes HTTP | `c17348e2bef822ab013fbf539aca462fe94ad1f02b64dbeb249286f860cfab24` |
| Base v3 après les refus HTTP audités | `295f18e2957219d83d2b0a64db8313af3cdad15b3a31076385b1d7485e494d42` |

La sauvegarde et la restauration utilisent `source.backup(destination)` vers un fichier distinct, puis contrôle SQLite, compteurs et progression. Une restauration réelle exige l'arrêt des écrivains, la préservation de la base active et de ses fichiers compagnons, puis une promotion explicitement autorisée.

Le certificat public Manager a été comparé en DER avec le fichier public du Manager dans le conteneur. Empreinte `5718dfe56289ff43f2faab95cca185980df6c3dfae8ddedc49a2613629745ee1`, SAN `localhost`, validité du 30 novembre 2026 au 30 novembre 2027. Le client réel a authentifié le Manager et consulté son statut et ses agents en mode strict. L'Indexer a répondu HTTP 200 à une recherche bornée de diagnostic avec la CA locale, le SAN `wazuh.indexer` et une résolution valable pour cette seule commande. Le résolveur normal WSL ne résout toujours pas ce nom. Aucun fichier hosts ni DNS système n'a été modifié.

Seules six variables TLS ont été mises à jour dans `.env`, après sauvegarde dont l'accès Windows est restreint au compte local et à SYSTEM. Les variables hors TLS ont été comparées à la sauvegarde et sont identiques. Les deux clients restent en vérification stricte, sans repli. Le diagnostic Indexer n'a pas été utilisé pour contourner le résolveur du backend.

Le backend a été démarré temporairement sur `127.0.0.1:8013` sous WSL2. Liveness et santé simple ont répondu 200, Swagger et OpenAPI 404, les appels protégés sans session 401, et readiness 503. Les sept refus audités ont légitimement modifié la base v3, sans changement de la progression d'ingestion. Aucun mot de passe, en-tête d'authentification ou jeton n'a été constaté dans les journaux de cette sonde. Le premier administrateur nécessite une saisie interactive masquée dans un terminal WSL. À ce relevé, aucun administrateur réel n'était présent.

Sur une copie v3 avec le Manager réel strict, connexion invalide/valide et déconnexion/rejeu ont donné 401/200/204/401. Statut Manager, agents, détections, audit et état d'ingestion authentifiés ont donné 200. Les alertes ont donné 502 et readiness 503 à cause de la résolution Indexer. Le dry-run sur copie a compté zéro candidat consommé, audit ou session expirée admissible sur ce lot, sans suppression.

La suite finale après les sondes réelles a obtenu 90 réussites en 24,17 s, sans échec, sans ignoré et sans ouverture SQLite interdite après la sonde du garde-fou. Le SHA-256 est resté `295f18e2957219d83d2b0a64db8313af3cdad15b3a31076385b1d7485e494d42` avant et après les tests.

La validation des routes authentifiées, du dry-run de rétention et d'une ingestion réelle reste à finaliser après le bootstrap et la résolution Indexer. Aucune donnée métier n'a été purgée et aucun rattrapage historique n'a été lancé. Le commit de clôture reste conditionné à ces validations.

## Reprise après la création du compte administrateur

Le bootstrap manuel a créé le seul compte `admin`, actif et de rôle `admin`. Un prédicat SQL confirme le format `scrypt-v1` sans extraire le condensat. La base reste en v3, avec 55 détections, 55 liens, un événement d'ingestion et aucun changement du checkpoint ni de la révision 2. Les contrôles d'intégrité et de clés étrangères sont valides.

Une nouvelle sonde a vérifié la CA et le SAN `wazuh.indexer` sur le port local 9200. Le résolveur normal de WSL reste sans résultat. Le fichier hosts est généré automatiquement et dépourvu d'entrée concurrente. Son écriture exige sudo interactif. L'entrée manuelle devra être vérifiée après redémarrage de WSL. Aucune baisse de sécurité TLS n'est envisagée.

La suite de clôture relancée a donné **90 réussites en 21,81 s**, zéro échec, zéro ignoré et aucune connexion SQLite interdite après le contrôle du garde-fou. Après le bootstrap manuel, le SHA-256 de la base est resté `10570d186897bc81252fedaa2c1f743042bfc1a1eaedaf27a6186a13b22ea5fe` avant et après pytest. Le script local de validation authentifiée, avec saisie masquée et preuve filtrée, est prêt. Readiness, dry-run, unique page réelle et rejeu sur copie restent à confirmer après les interventions interactives.

## Diagrammes de l’implémentation

### 1. Architecture globale

Montre les composants déployés par le backend v3. Exigences EF-15.1 à EF-17.3. Sources : main.py, permissions.py, accounts.py, config.py. Les services Wazuh sont externes; le frontal HTTPS CloudSentinel reste à déployer.

~~~mermaid
flowchart LR
    C["Client HTTPS via frontal futur"] --> A["API FastAPI"]
    A --> G["Contrôles et RBAC"]
    G --> S["Comptes, sessions et audit"]
    S --> D["SQLite v3"]
    G --> P["Ingestion et consultation"]
    P --> W["Wazuh HTTPS vérifié"]
~~~

### 2. Cas d’utilisation par rôle

Indique les actions permises. EF-15.2. Source : permissions.py. L'administration du premier compte se fait hors HTTP.

~~~mermaid
flowchart LR
    O["Observateur"] --> R["Lire les détections résumées"]
    N["Analyste SOC"] --> R
    N --> I["Lire Wazuh et lancer une analyse"]
    A["Administrateur"] --> R
    A --> I
    A --> U["Gérer comptes, audit et rétention"]
~~~

### 3. Composants

Sépare les fonctions d’identité, stockage et observation. EF-15.1, EF-17. Source : app/api/security.py et services/accounts.py, operations.py. SQLite reste local.

~~~mermaid
flowchart LR
    M["Middleware HTTP"] --> R["Routeurs"]
    R --> P["Permissions"]
    P --> A["Comptes et sessions"]
    R --> O["Rétention et indicateurs"]
    A --> D["SQLite"]
    O --> D
~~~

### 4. Séquence de connexion

EF-15.1. Source : api/security.py et accounts.py. Le jeton est retourné une seule fois et le nombre de sessions est borné.

~~~mermaid
sequenceDiagram
    participant C as Client
    participant A as Login
    participant D as SQLite
    C->>A: Identifiants JSON
    A->>A: Quotas puis vérification scrypt
    A->>D: Revalider et stocker empreinte et audit
    D-->>A: Session validée
    A-->>C: Jeton opaque et durée
~~~

### 5. Séquence de validation du jeton

EF-15.1. Source : permissions.py et accounts.session_user. L'invalidation couvre les requêtes ultérieures.

~~~mermaid
sequenceDiagram
    participant C as Client
    participant P as Dépendance
    participant D as SQLite
    C->>P: Authorization Bearer
    P->>P: Valider format et hacher
    P->>D: Jointure session valide et compte actif
    D-->>P: Identité et rôle actuels
    P-->>C: Continuer ou 401
~~~

### 6. Séquence RBAC

EF-15.2. Source : permissions.require. Aucun rôle déclaré par le client n'est utilisé.

~~~mermaid
sequenceDiagram
    participant R as Route
    participant P as Contrôle
    participant A as Audit
    R->>P: Exiger une permission explicite
    P->>P: Chercher le rôle serveur
    alt Permission présente
      P-->>R: Autoriser
    else Absente
      P->>A: Refus 403 si budget disponible
      P-->>R: Refuser
    end
~~~

### 7. Activité de contrôle d'accès

EF-15.2. Sources : permissions.py et routeurs. La validation des entrées suivra le contrat de la route.

~~~mermaid
flowchart TD
    A["Requête privée"] --> T{"Session valide ?"}
    T -->|Non| B["401"]
    T -->|Oui| P{"Permission présente ?"}
    P -->|Non| C["403"]
    P -->|Oui| D["Appliquer validation et quotas de la route"]
~~~

### 8. États du compte

EF-15.2. Source : accounts.update_account. Le dernier administrateur actif et les modifications administratives sur soi-même sont protégés.

~~~mermaid
stateDiagram-v2
    [*] --> actif : création autorisée
    actif --> inactif : désactivation et révocation
    inactif --> actif : réactivation administrative
    actif --> actif : rôle ou mot de passe modifié et révocation
~~~

### 9. Relations SQLite

EF-15.1 à EF-17. Source : security_schema.py. Les tables du bloc 2 ne sont reliées par aucune nouvelle FK.

~~~mermaid
erDiagram
    SECURITY_USERS ||--o{ SECURITY_SESSIONS : possede
    SECURITY_USERS |o--o{ SECURITY_AUDIT : acteur
    SECURITY_USERS {
        int id PK
        string username UK
        string role
        int active
    }
    SECURITY_SESSIONS {
        string digest PK
        int user_id FK
        int expires_at
    }
    SECURITY_AUDIT {
        int id PK
        int actor_id FK
        int target_id FK
        int status
    }
~~~

### 10. TLS sortant

ENF-06. Source : config.tls_verify et clients HTTPX. Une exception de laboratoire doublement explicite reste distincte du chemin strict.

~~~mermaid
flowchart LR
    A["Client HTTPX"] --> C["Contexte SSL, CA système ou configurée"]
    C --> N{"Chaîne et nom valides ?"}
    N -->|Oui| W["Wazuh"]
    N -->|Non| B["Refus, pas de repli"]
~~~

### 11. Frontières de confiance

ENF-06. Sources : configuration et comptes. Le contrôle de l'HTTPS entrant est une condition de déploiement.

~~~mermaid
flowchart LR
    X["Navigateur non approuvé"] --> Y["Frontière HTTP"]
    Y --> B["Processus FastAPI"]
    B --> W["Frontière réseau Wazuh"]
    B --> F["Frontière fichier SQLite"]
    F --> S["Stockage et sauvegardes"]
~~~

### 12. Audit

EF-17.1. Sources : http_security.py, accounts.py, detections.py. SQLite ne fournit pas un journal inviolable.

~~~mermaid
flowchart LR
    C["Requête"] --> I["ID généré"]
    I --> H["Journal HTTP structuré"]
    I --> S["Action sensible"]
    S --> D["Audit SQLite"]
    D --> A["Lecture admin paginée"]
~~~

### 13. Rétention

EF-17.2. Source : operations.retention. Aucune purge automatique ni suppression des identifiants métier.

~~~mermaid
flowchart TD
    A["Appel admin"] --> D{"dry_run ?"}
    D -->|Oui| E["Estimer par catégorie et auditer"]
    D -->|Non| B{"Exécution explicitement activée ?"}
    B -->|Non| C["403 et audit"]
    B -->|Oui| F["Transaction par lots et audit"]
~~~

### 14. Santé

EF-17.3. Source : operations.Readiness et main.py. Le cache amont est borné à 15 s et ne mesure pas toute la chaîne.

~~~mermaid
flowchart LR
    C["Sonde"] --> L["Liveness : processus"]
    C --> R["Readiness"]
    R --> D["SQLite v3 et administrateur actif"]
    R --> W["Sondes Manager et Indexer mises en cache"]
    D --> X["200 ou 503 générique"]
    W --> X
~~~

Les quatorze diagrammes ont été relus sous forme source. Aucun moteur Mermaid local n'a été installé pour le rendu.


## Clôture opérationnelle finale

L'entrée `127.0.0.1 wazuh.indexer` ajoutée par l'opératrice dans Ubuntu WSL2 résout le nom attendu par le certificat. Le backend utilise `https://wazuh.indexer:9200` avec la CA locale et `https://localhost:55000` avec le certificat public Manager vérifié. Les véritables clients ont confirmé la lecture d'une alerte côté Indexer, l'authentification, le statut et les agents côté Manager. Une sonde indépendante du backend a confirmé liveness et readiness à 200. Vérifier la résolution après tout redémarrage de WSL : il peut régénérer le fichier hosts.

La preuve locale `reports/block3/evidence/operational_validation.json` enregistre une connexion du compte réel à 200, les routes détections, alertes, statut Manager, agents, état d'ingestion et audit à 200, un accès anonyme à 401 et OpenAPI à 404. La déconnexion a répondu 204 et la réutilisation du jeton 401. Le contrôle des journaux du script n'a pas détecté les secrets vérifiés. Les cas Analyste et Observateur avaient été couverts sur des copies temporaires.

Le dry-run réel a renvoyé zéro JSON consommé, audit ou session expirée admissible, avec une limite de 100 par catégorie. Une seule page réelle a récupéré et confirmé un événement, sans rejet, candidat, doublon ni détection. SQLite conserve 55 détections et 55 liens et compte deux événements d'ingestion et deux identités. Le checkpoint a progressé de `2026-11-30T00:11:23.110000+00:00` à `2026-11-30T00:11:23.120000+00:00`, et la révision de 2 à 3. Le balayage reste actif. Le rejeu exact sur copie a reconnu un événement déjà traité, sans détection persistée. Aucun test de clôture n'a relancé une ingestion réelle.


Après la validation opérationnelle, la suite complète sous Ubuntu WSL2 a donné **90 réussites en 29,60 s**, zéro échec, zéro ignoré et aucune connexion SQLite interdite après la sonde du garde-fou. Le SHA-256 de la base réelle est identique à la preuve et avant/après pytest : `d62799c1f02a4a2423b72d9b818bf836734f8c98793dc2a52ea3b1e0dfdd7fcd`. Les contrôles SQLite ont confirmé zéro violation de clé étrangère et aucune session restante.

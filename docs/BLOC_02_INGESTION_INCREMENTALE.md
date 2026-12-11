# Bloc 2 — Ingestion incrémentale et reprise

## Contexte, audit et objectifs

Au commit `a5508ba`, le backend relisait toutes les pages Wazuh et les accumulait avant analyse. Le registre et le checkpoint existaient, mais le flux HTTP ne les appelait pas. Le bloc 2 vise un traitement progressif, durable et rejouable. La cible est une livraison **au moins une fois dans le périmètre du balayage**, avec effets idempotents dans les cas vérifiés. Aucune garantie exactement une fois ou de couverture des événements arbitrairement tardifs n'est revendiquée.

L'[audit de départ](../reports/block2/audit_initial.md) recense les risques de pagination, concurrence et mémoire. Les exigences EF-01 à EF-05 du [bloc 1](BLOC_01_CORRELATION_PERSISTANTE.md) gardent leur sens.

| Exigence | Critère | Preuve |
|---|---|---|
| EF-06.1 | Premier rattrapage historique par lots bornés et reprise durable après la limite. | Tests de première collecte, de limite et de reprise sur horodatage identique. |
| EF-06.2 | Rejouer sans recomptage, traiter aussi les événements sans règle. | Registre persistant, test de rejeu complet et suite bloc 1. |
| EF-06.3 | Bloquer un avancement si la page échoue ou si une autre exécution a validé le curseur. | Injection d'interruption, réponse invalide, panne HTTP et concurrence. |
| EF-06.4 | Relire les événements tardifs couverts par la fenêtre et rendre visibles les rejets permanents. | Tests de retard couvert, événement hors fenêtre, UTC et alerte invalide. |
| EF-06.5 | Maintenir le comportement de corrélation sur plusieurs appels. | Scénario API trois puis deux événements et cinq sources. |
| ENF-04 | Borner les requêtes et la mémoire du lot, permettre la reprise après redémarrage. | Taille et budget bornés, curseur SQLite et seuil de lecture de candidats. |
| ENF-05 | Préserver les fichiers de production et limiter les informations divulguées. | Garde-fou vérifié, SHA-256 et erreurs publiques génériques. |

## Architecture avant et après

Avant, `POST /api/detections/run` orchestrait la lecture exhaustive, la normalisation, le moteur de règles et plusieurs écritures indépendantes. Après, le routeur gère validation HTTP et fermeture du client. [IngestionService](../backend/app/services/ingestion_service.py) pilote des pages croissantes avec [IndexerClient](../backend/app/services/indexer_client.py). Les moteurs du bloc 1 restent les mêmes. [ingestion_store.py](../backend/app/services/ingestion_store.py) stocke le balayage et vérifie sa révision. [database.py](../backend/app/services/database.py) partage une transaction de page entre les fonctions métier existantes.

### 1. Composants

Indique où résident les décisions de collecte, de détection et d'écriture. EF-06.1 à EF-06.5. Limite : un seul flux Wazuh par base.

~~~mermaid
flowchart LR
    A["Route FastAPI"] --> S["IngestionService"]
    S --> I["IndexerClient"]
    I --> W["Wazuh Indexer"]
    S --> M["Normaliseur, règles, corrélation et score"]
    S --> D["Stockage du balayage et fonctions métier SQLite"]
    D --> B["SQLite"]
~~~

## Stratégie de pagination et de checkpoint

La requête applique `@timestamp ASC`, `_id ASC` et `_index ASC`. Le premier champ départage chronologiquement, le deuxième ordonne les événements à date égale, le troisième détecte les identifiants réutilisés entre index. Le service transmet à OpenSearch le tableau `sort` brut comme `search_after`. Il exige un ordre strict et refuse les réponses partielles, les expirations indiquées par l'Indexer et les curseurs mal formés. La compatibilité du tri a été vérifiée sur le laboratoire courant, sans présumer qu'une autre configuration de l'Indexer autorise le tri sur `_id`. La route historique de consultation conserve sa requête décroissante. Aucun PIT n'a été retenu.

Deux progressions existent :

- **Dernier événement valide confirmé** : `ingestion_checkpoint` conserve le maximum du couple UTC et identifiant confirmé. Un événement rejeté n'avance pas ce couple.
- **Balayage** : `wazuh_ingestion_scan` conserve la borne supérieure fixe, la borne inférieure, la révision et le dernier `search_after`. Après la dernière page, la borne supérieure devient le point de départ du prochain balayage, diminué du recouvrement. Cette progression peut atteindre une borne de scan même en l'absence d'événement. Elle ne se présente pas comme une confirmation métier.

Au premier lancement, la borne inférieure est ouverte. La reprise relit le même intervalle, avec le dernier curseur confirmé. La taille par défaut est 100 et le budget 5 pages. Une page pleine à la limite déclenche `has_more=true`, même si seule une requête vide peut confirmer la fin. Pour une base migrée contenant un checkpoint historique, le premier balayage de la nouvelle stratégie rattrape l'historique accessible et s'appuie sur le registre ainsi que sur les contraintes métier déjà en place.

### 2. Activité

Représente l'enchaînement implémenté dans `IngestionService.run`. EF-06.1 à EF-06.4. La validation de page est la frontière transactionnelle.

~~~mermaid
flowchart TD
    A["Ouvrir ou reprendre le balayage"] --> B["Lire et vérifier une page"]
    B --> C["BEGIN IMMEDIATE, vérifier la révision"]
    C --> D["Réserver, rejeter ou traiter"]
    D --> E["Persister, corréler et confirmer"]
    E --> F["Enregistrer le curseur ou la fin puis COMMIT"]
    F --> G{"Page complète et budget disponible ?"}
    G -->|Oui| B
    G -->|Non| H["Retourner les compteurs"]
~~~

### 3. Premier lancement

Montre l'absence de borne inférieure et l'enregistrement de l'historique par pages. Source : `open_scan` et `run`. EF-06.1. La durée du rattrapage dépend du volume.

~~~mermaid
sequenceDiagram
    participant A as API
    participant S as Service
    participant I as Indexer
    participant D as SQLite
    A->>S: Lancer
    S->>D: Ouvrir balayage sans borne inférieure
    S->>I: Chercher jusqu'à la borne supérieure
    I-->>S: Page croissante
    S->>D: Écrire effets, registre et curseur ensemble
    S-->>A: Compteurs et indication de suite
~~~

### 4. Lancement suivant

Montre le recouvrement après un balayage terminé. Source : `open_scan` et `claim_ingestion_event`. EF-06.2 et EF-06.4. En cas de balayage encore actif, le service reprend ce balayage en priorité.

~~~mermaid
sequenceDiagram
    participant S as Service
    participant D as SQLite
    participant I as Indexer
    S->>D: Lire la dernière borne complète
    S->>I: Lire la fenêtre recouvrante et les nouveaux événements
    I-->>S: Alertes déjà connues et nouvelles
    S->>D: Ignorer les connus, confirmer les nouveaux
~~~

### 5. Reprise après interruption

Montre le rejeu d'une page non validée. Source : `ingestion_transaction` et `advance_scan`. EF-06.3. Les pages antérieures validées restent acquises.

~~~mermaid
sequenceDiagram
    participant S as Service
    participant D as SQLite
    participant I as Indexer
    S->>I: Lire page après curseur durable
    S->>D: Ouvrir la transaction et écrire les effets
    Note over S,D: Interruption avant COMMIT
    D-->>D: Annuler les effets et le déplacement du curseur
    S->>D: Relire le curseur précédent
    S->>I: Rejouer la page
    S->>D: Effets et curseur dans le même COMMIT
~~~

## États, transaction et traitement des erreurs

Les alertes bien formées peuvent produire une détection directe, un candidat durable ou aucune règle. Les trois cas autorisent une confirmation. Si le contenu est inutilisable alors que le curseur fournit une identité stable, le registre conserve un rejet terminal sous `processed` avec un code `invalid_alert`, `missing_identity` ou `missing_correlation_fields`. Le JSON brut invalide n'est pas conservé dans ce rejet. Le compteur d'invalides et le registre rendent l'événement observable. Une page sans identifiant de tri exploitable est refusée entière.

Les réservations, écritures de détection, candidats, consommations, confirmations et déplacement du curseur sont dans une transaction `BEGIN IMMEDIATE`. Les fonctions SQLite réutilisent cette connexion via un contexte limité à la portion synchrone. Le réseau est consulté avant la transaction. Une interruption dans cette dernière annule la page entière, y compris les réservations. Les réservations historiques `processing` qui n'ont pas expiré bloquent la page. Au-delà de 300 s elles peuvent être reprises. Les anciens états `failed` sont réessayés sans modifier leur schéma. Une nouvelle erreur de page est signalée par l'API et ne fabrique pas d'état durable partiel.

### 6. États d'un événement

Source : `claim_ingestion_event`, `complete_ingestion_event` et reprise historique. EF-06.2 et EF-06.3. Le rejet et le succès partagent la valeur SQL `processed` et se distinguent par le code de rejet.

~~~mermaid
stateDiagram-v2
    [*] --> processing: réservation dans la page
    processing --> processed: succès ou rejet terminal explicite
    processing --> [*]: rollback d une nouvelle réservation
    failed --> processing: nouvelle tentative d un état historique
    processing --> processing: reprise d une réservation expirée
    processed --> processed: rejeu ignoré
~~~

### 7. Coordination des checkpoints

Source : `complete_ingestion_event` et `advance_scan`. EF-06.1 et EF-06.3. Les deux écritures ont lieu au même commit de page.

~~~mermaid
flowchart LR
    P["Page validée"] --> E["Événements valides confirmés"]
    E --> C["Maximum UTC et ID métier"]
    P --> S["Position de balayage"]
    S -->|Page pleine| A["search_after durable"]
    S -->|Fin| B["Borne complète du balayage"]
    B --> N["Prochaine borne inférieure avec recouvrement"]
~~~

### 8. Modèle relationnel

Source : `database.py` et migration v2 d'`ingestion_store.py`. EF-06.2 à EF-06.5. Le checkpoint et le balayage sont des singletons, reliés logiquement par la transaction de page. Aucun lien SQL n'existe entre candidat et événement source de détection.

~~~mermaid
erDiagram
    DETECTIONS ||--o{ DETECTION_EVENTS : rattache
    INGESTION_EVENTS ||--o| WAZUH_EVENT_IDENTITY : confirme
    DETECTIONS {
      int id PK
      string fingerprint UK
    }
    DETECTION_EVENTS {
      int id PK
      int detection_id FK
      string source_event_id
    }
    INGESTION_EVENTS {
      string source_event_id PK
      string status
      string error_message
    }
    WAZUH_EVENT_IDENTITY {
      string source_event_id PK,FK
      string index_name
    }
    PENDING_CORRELATION_EVENTS {
      string source_event_id PK
      string status
    }
    INGESTION_CHECKPOINT {
      int id PK
      string last_event_timestamp
      string last_event_id
    }
    WAZUH_INGESTION_SCAN {
      int id PK
      int revision
      string active_upper
      string active_lower
      string completed_upper
      string cursor_json
    }
~~~

### 9. Événements tardifs

Source : requête de recherche incrémentale et `open_scan`. EF-06.4. Un document arrivé après un balayage peut être pris en compte s'il tombe encore dans le recouvrement. La borne inférieure est inclusive. Les documents dont la date Indexer est absente sont inclus dans la recherche avec `missing: _first` et examinés dans le registre.

~~~mermaid
flowchart TD
    A["Alerte découverte au prochain balayage"] --> T{"Date dans le recouvrement ou plus récente ?"}
    T -->|Oui| R{"Identifiant déjà confirmé ?"}
    R -->|Oui| D["Compter le rejeu"]
    R -->|Non| I["Traiter et confirmer"]
    T -->|Non| B["Hors couverture automatique"]
    A -->|Date Indexer absente| V["Examiner ou rejeter avec motif"]
~~~

Un événement daté en dehors de la fenêtre et indexé derrière le curseur peut rester manquant. Toute modification de mapping, d'ordre des documents, de rétention ou d'horloge doit être qualifiée lors d'un nouveau déploiement. Une exigence de couverture au-delà du recouvrement nécessite une stratégie de collecte complémentaire validée. Un nouveau compte, cluster ou périmètre d'index nécessite une base indépendante ou une migration de portée.

### 10. Gestion des erreurs

Source : route `run_detection`, validation Indexer et transaction. EF-06.3 à EF-06.4. Aucun message HTTP ne reprend une valeur de configuration ou le document amont.

~~~mermaid
flowchart TD
    E["Erreur détectée"] --> U{"Origine"}
    U -->|Indexer HTTP, JSON ou page| A["502, garder le dernier curseur confirmé"]
    U -->|Conflit ou limite des candidats| B["409, annuler la page si ouverte"]
    U -->|Migration manquante| C["503, activation explicite requise"]
    U -->|Échec interne| D["500, annuler la page si ouverte"]
    U -->|Donnée rejetable avec identité stable| R["Rejet terminal dans la page"]
~~~

## Idempotence et concurrence

La révision du balayage est contrôlée **après** la collecte, dans la transaction SQLite. Deux clients peuvent obtenir la même page, mais un seul la valide à une révision donnée. Le perdant reçoit 409. SQLite et la comparaison de révision offrent une protection entre processus utilisant la même base locale. Aucun verrou Python ne sert de garantie distribuée.

Les empreintes de détection et identifiants source du bloc 1 restent stables. La liaison `wazuh_event_identity` permet de refuser explicitement un identifiant déjà associé à un autre index. Le premier index observé pour un identifiant historique devient sa référence. Cette hypothèse est adaptée au flux unique étudié. La future intégration multi-source exige une identité composite de bout en bout. La révision et le registre protègent le rejeu d'une page. Les fenêtres peuvent être segmentées par la confirmation de pages successives. Elles conservent les candidats sous le seuil et ne réouvrent pas les candidats déjà consommés.

## Contrat HTTP et configuration

`POST /api/detections/run?size=100&max_pages=5&overlap_seconds=300`

| Paramètre | Valeurs | Défaut |
|---|---|---|
| `size` | 1 à 100 alertes par page | 100 |
| `max_pages` | 1 à 20 requêtes de collecte par appel | 5 |
| `overlap_seconds` | 0 à 86 400 s, appliqué lors de l'ouverture d'un nouveau balayage | 300 |

La réponse conserve les principaux champs du bloc 1. `events_fetched` compte les hits reçus. `events_new` compte les réservations nouvelles ou reprises validées. `events_processed` désigne les valides confirmés et `events_invalid` les rejets terminaux. `events_already_processed` distingue le rejeu de collecte. `duplicates` additionne les rejeux de collecte et les doublons d'écriture de détection. `alerts_analyzed` compte les événements normalisés évalués, y compris ceux dont une règle de corrélation manque de contexte. `pages_fetched` inclut la réponse vide qui confirme la fin, `pages_processed` désigne les pages non vides. `pending_events_available` compte les candidats lus dans les groupes concernés, cumulés sur les pages. `events_errors` vaut zéro dans une réponse de succès : les erreurs bloquantes entraînent un HTTP non-200, sans retour partiel des compteurs. La reprise se fonde sur SQLite. Aucune nouvelle route de statut n'a été ajoutée pour limiter la surface API publiée.

## Activation et migration versionnée

Les nouvelles bases initialisées avec le backend obtiennent le schéma v2. Une base existante sans v2 reçoit 503 pour la route d'ingestion. La migration est additive, transactionnelle, réexécutable et refuse les autres versions SQLite. Elle crée deux tables et renseigne `PRAGMA user_version = 2`. Elle préserve les tables et le checkpoint historiques. La validation l'a exécutée uniquement sur des bases temporaires.

Sur une **base isolée préalablement préparée**, depuis `backend/` dans le .venv :

~~~shell
./.venv/bin/python -m app.services.ingestion_store --database /chemin/autorise/cloudsentinel.db
~~~

Pour un premier essai sur une base isolée, utiliser `size=10&max_pages=2` et examiner `has_more`. La migration du laboratoire a été autorisée à la clôture, après sauvegarde et répétition. La collecte réelle a été limitée à `size=1&max_pages=1`.

## Algorithme de reprise

~~~text
ouvrir ou reprendre le balayage dans SQLite
pour chaque requête autorisée :
    récupérer une page bornée et valider l'ordre du curseur
    ouvrir une transaction d'écriture
    vérifier que la révision n'a pas changé
    réserver les nouveaux événements, confirmer les rejets admissibles
    enregistrer les candidats et détections, traiter les groupes concernés
    confirmer les événements valides
    avancer le curseur ou clôturer le balayage
    valider la transaction
    retourner si la page est la dernière
~~~

## Validation, difficultés et mesures

Sous Ubuntu WSL2, avec le .venv existant, une sonde volontaire a vérifié le garde-fou avant les suites. Le contrôle initial a donné **44 tests réussis en 6,83 s**. Après raccordement, le test de panne Indexer tentait encore l'ouverture du stockage par défaut. La fixture SQLite temporaire a été réutilisée pour tester le véritable parcours jusqu'au 502. La suite ciblée a donné **21 réussites en 4,93 s**, avec zéro accès refusé. La validation complète finale a donné **67 réussites en 7,25 s**, zéro échec, zéro ignoré et zéro connexion interdite durant la suite. Aucun test n'a été désactivé.

Pendant la validation initiale, la base de production avait conservé le SHA-256 `18b6a41bb938c908e67244b967e034b5e279e36cfb9287e9f4f4775acdabde92`. Les quatre points d'interruption simulés couvrent réservation, persistance, confirmation et déplacement du curseur. Les tests vérifient les dates avec fuseau, une collision d'identité, un timeout après une page validée, une réservation active et une révision concurrente.

Le Manager a répondu HTTP 200. Deux recherches réelles Wazuh, dont la seconde avec `search_after`, ont répondu 200. Le client a reçu des curseurs distincts de trois valeurs, le timestamp de tri étant entier. Le nouveau service a traité deux événements sur deux pages dans une base temporaire, avec `has_more=true`, zéro invalide et aucun PIT.

| Scénario synthétique | Requêtes Indexer simulées | Alertes livrées |
|---|---:|---:|
| Premier rattrapage, 1 000 événements | 11 | 1 000 |
| Parcours exhaustif après ajout de cinq événements | 11 | 1 005 |
| Nouveau parcours après rattrapage | 1 | 5 |

Le benchmark utilise un faux Indexer, une base temporaire et une horloge contrôlée. Les événements historiques précèdent largement les 300 secondes de recouvrement. Les 0,0008 s de collecte seule et les 0,0149 s du nouveau traitement complet ne mesurent pas les mêmes opérations. Aucun débit, gain de latence ou usage mémoire en production n'a été établi.

## Sécurité, limites et perspectives

- Les requêtes SQLite restent paramétrées. Les erreurs publiques sont génériques, le rejet ne stocke qu'un code et la réponse de détection garde le format métier existant. L'autorisation API et la vérification TLS restent des priorités du bloc 3.
- Une page vérifiée peut contenir au plus 100 alertes, et un appel au plus 20 requêtes. La lecture de corrélation ne concerne que les groupes touchés, dans une plage élargie autour de leurs candidats. Elle bloque la page au-delà de 1 000 candidats interrogés par groupe. SQLite persiste toujours les candidats et le registre sans purge. Le volume des champs des alertes et la croissance de la base ne sont pas bornés par le nombre de pages.
- Le tri `_id` est validé sur ce laboratoire. Les changements de configuration, la pagination sans PIT, les retards hors fenêtre et la distribution multi-source restent des limites. Les protections de concurrence utilisent une base SQLite commune locale et n'ont pas été testées sur un partage réseau.
- La consultation authentifiée, le chiffrement, la rotation des secrets, les métriques de saturation et la rétention nécessitent une validation propre au bloc 3. La maîtrise des événements en file reste déterminante pour la corrélation.

## Synthèse réutilisable pour le PFA

La question d'ingénierie consiste à réduire la relecture tout en prouvant la continuité de l'état. Une borne de balayage durable sépare la progression technique de la confirmation métier. Une transaction atomique rend conjointement durables les effets et la progression. Le recouvrement absorbe les événements tardifs dans une limite explicite et le registre transforme les retours en opérations idempotentes. Les tests et le pilote Wazuh documentent le comportement observé, sans extrapoler la couverture temporelle ni la performance à grande échelle.

## Clôture opérationnelle du laboratoire

Le 11 décembre 2026, une sauvegarde SQLite cohérente a été créée avant migration. La base était en mode journal DELETE, sans fichier WAL ou SHM. Aucun processus du backend n'a dû être arrêté : la vérification WSL n'a trouvé aucun descripteur ouvert et une ouverture exclusive Windows en lecture a réussi. La restauration sur un fichier isolé, deux exécutions de la migration v2 et les démarrages du backend sur copie ont été vérifiés. Le démarrage d'une base existante v0 conserve cette version.

La migration ajoute les tables de balayage et d'identité Wazuh, la clé étrangère vers le registre et l'index d'unicité de la clé primaire d'identité. Les lignes des cinq tables métier, ainsi que toutes les anciennes définitions SQL, sont identiques avant et immédiatement après migration. Tous les `integrity_check` ont répondu `ok`, et aucun `foreign_key_check` n'a signalé de violation.

| Table | Avant v0 | Après v2 | Après une page réelle |
|---|---:|---:|---:|
| detections | 55 | 55 | 55 |
| detection_events | 55 | 55 | 55 |
| pending_correlation_events | 0 | 0 | 0 |
| ingestion_events | 0 | 0 | 1 |
| ingestion_checkpoint | 1 | 1 | 1 |
| wazuh_ingestion_scan | Absente | 1 | 1 |
| wazuh_event_identity | Absente | 0 | 1 |

La sauvegarde `database/backups/cloudsentinel_pre_v2_20261211T213858010041Z.db` a pour empreinte `6c61e083008349ad5266931fe8b1b79d32c9ad71e4cf5cb1980f154c89ecf740`. Pour restaurer, arrêter les écrivains proprement, préserver la base active et ses fichiers compagnons, créer un nouveau fichier avec l'API SQLite de sauvegarde depuis la sauvegarde ouverte en lecture seule, vérifier son intégrité, ses clés étrangères et ses compteurs, puis promouvoir uniquement la copie validée avec autorisation. La restauration ramène le schéma à la v0. Elle a été éprouvée sur une base isolée, sans remplacement de la base active.

Le SHA-256 réel est passé de `18b6a41bb938c908e67244b967e034b5e279e36cfb9287e9f4f4775acdabde92` à `0dece698596b3e978abf96b192a33dc5bc53d1b90fc4e9cd867868933b561ae9` après migration. Les ajouts au catalogue, le singleton et la version changent légitimement le fichier. La sauvegarde logique peut elle aussi avoir une empreinte binaire distincte malgré l'identité des lignes.

Les six routes GET ont répondu 200 dans FastAPI sous WSL2 avec Wazuh réel. Le POST borné à une page d'un événement a répondu 200 : 1 nouveau traité, 0 déjà traité, 0 rejet, 0 candidat, 0 détection et 0 doublon. Aucun événement n'a été pré-classé comme traité à la migration. Un rejeu FIM historique sur copie n'a créé aucun doublon métier. Le rejeu exact de l'alerte réelle sur une copie post-ingestion a reconnu 1 événement déjà traité et n'a persisté aucune détection.

Le checkpoint métier a avancé au `2026-11-30T00:11:23.110000+00:00`. La révision du balayage est 2 avec un curseur présent et `has_more=true`. La suite historique n'a pas été lancée. La base post-ingestion a conservé son SHA-256 `0de2d4413fa05a4d6bda47ce3837dcba3a235c52f11775216c663b4c8e2771de` avant et après la suite finale. Celle-ci a obtenu **67 réussites en 9,68 s**, zéro échec, zéro ignoré et zéro accès SQLite interdit après la sonde volontaire. La syntaxe de 24 fichiers Python a été validée.

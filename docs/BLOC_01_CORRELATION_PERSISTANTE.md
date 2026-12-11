# Bloc 1 — Corrélation persistante

## Contexte et objectif

CloudSentinel est un projet de fin d’année en ingénierie de la cybersécurité à l’EMSI. Le bloc 1 relie les alertes du laboratoire Wazuh au moteur de détection FastAPI et à SQLite. Son objectif est de reconnaître une série d’échecs de connexion même lorsque ses événements arrivent lors d’appels API distincts, puis de conserver la détection et ses sources.

## Exigences et traçabilité

| ID | Exigence | Implémentation et vérification |
|---|---|---|
| EF-01 | Lire et normaliser les alertes Wazuh, appliquer les règles actives et enregistrer les détections directes. | Route API et moteur de règles. Test API avec une alerte synthétique de suppression d’une valeur du Registre. |
| EF-02 | Conserver les échecs d’authentification candidats entre deux appels. | Table [pending_correlation_events](../backend/app/services/database.py). Le test API conserve trois candidats après le premier appel. |
| EF-03 | Corréler au moins cinq échecs Windows 4625 du même agent et utilisateur dans une fenêtre de 300 secondes incluses. | Corrélateur. Cas de seuil et d’horodatage testés, puis scénario API avec trois événements suivis de deux. |
| EF-04 | Persister la détection et ses événements sources avant de consommer les candidats concernés. | Le scénario sur deux appels vérifie une détection, cinq occurrences et l’absence de candidats encore en attente. |
| EF-05 | Dédupliquer les candidats et les liens d’événements. Un rejeu identique ne doit pas augmenter le compteur. | Contraintes SQLite, tests du service SQLite et test API de rejeu avec vérification du compteur réel. |
| ENF-01 | Comparer les dates de corrélation sur une référence UTC et écarter les dates invalides ou sans fuseau. | Validations du corrélateur et de SQLite. Tests de parsing et de conversion. |
| ENF-02 | Isoler les tests du laboratoire et de la base de production. | Faux Indexer, bases temporaires par test, garde-fou SQLite lors de la validation et comparaison SHA-256. |
| ENF-03 | Assurer la traçabilité des détections et de leurs sources. | Empreinte de détection, identifiants des sources, horodatage de chaque source et contraintes relationnelles. |

## Architecture et fonctionnement

[FastAPI](../backend/app/main.py) initialise le schéma au démarrage. [La route de détection](../backend/app/api/detections.py) lance la collecte à la demande via `POST /api/detections/run`. Le [client Indexer](../backend/app/services/indexer_client.py) parcourt les alertes par pages avec `search_after`, triées par `@timestamp` et `_id` décroissants. La route cumule ces pages avant de les traiter. Le [normaliseur](../backend/app/services/detection_engine/normalizer.py) extrait les champs Wazuh. Le [moteur de règles](../backend/app/services/detection_engine/rule_engine.py) distingue les détections directes du Registre et les candidats de la [règle d’authentification](../detection_engine/rules/authentication_rules.json).

Pour chaque candidat, le [service SQLite](../backend/app/services/database.py) exige un identifiant source, un agent, un utilisateur et une date avec fuseau. Il insère le candidat avec le statut `pending` et conserve l’événement normalisé en JSON. Une clé primaire sur l’identifiant source empêche une seconde insertion. Les erreurs de validation des candidats sont journalisées par la route et le traitement des autres candidats se poursuit.

La route relit tous les candidats encore `pending`. Le [corrélateur](../backend/app/services/detection_engine/correlation_engine.py) retient les événements 4625, les groupe par agent et utilisateur, convertit les dates valides en UTC pour le tri et examine les fenêtres de 300 secondes. Lorsqu’une fenêtre contient au moins cinq événements, il crée une détection `CS-AUTH-001` et passe au-delà de cette fenêtre. Sous le seuil, il avance le début de la fenêtre d’un événement. La détection contient les sources distinctes et leurs horodatages.

Le [calculateur de risque](../backend/app/services/detection_engine/risk_scorer.py) évalue chaque détection. La route utilise actuellement un score d’anomalie nul et une criticité d’actif inconnue. Si la sauvegarde réussit ou confirme un doublon de sources, la route exécute la mise à jour des identifiants correspondants encore en attente. L’état `consumed` est terminal dans le flux implémenté. La ligne et son JSON restent en base et sont exclus des lectures de candidats actifs.

### Activité — Détection et corrélation

```mermaid
flowchart TD
    A["POST /api/detections/run"] --> B["Lire toutes les pages Wazuh Indexer"]
    B --> C["Normaliser les alertes et évaluer les règles"]
    C --> D["Préparer les détections directes avec un identifiant source"]
    C --> E["Valider et insérer les candidats de corrélation"]
    E --> F["Relire tous les candidats pending"]
    F --> G["Grouper les événements 4625 par agent et utilisateur"]
    G --> H["Trier en UTC et appliquer le seuil de 5 sur 300 s"]
    H --> I["Ajouter les détections corrélées produites"]
    D --> J["Réunir les détections directes et corrélées"]
    I --> J
    J --> K{"Reste-t-il une détection avec des sources ?"}
    K -->|Oui| L["Calculer le risque et sauvegarder la détection et ses liens"]
    L --> M{"Sauvegarde confirmée ou sources déjà présentes ?"}
    M -->|Oui| N["Marquer les sources encore pending comme consumed"]
    M -->|Non| K
    N --> K
    K -->|Non| O["Renvoyer les compteurs et les détections"]
```

Le diagramme suit le chemin nominal. Les erreurs HTTP amont renvoient `502`, les autres erreurs non gérées renvoient `500`, et le client Indexer est fermé dans le bloc `finally`.

### Séquence — Scénario testé en deux appels

```mermaid
sequenceDiagram
    participant T as Test HTTP
    participant A as API FastAPI
    participant I as Faux Indexer
    participant S as SQLite temporaire
    participant C as Corrélateur réel

    T->>A: POST /api/detections/run
    A->>I: Parcourir les pages
    I-->>A: 3 alertes 4625
    A->>S: Insérer 3 candidats pending
    A->>S: Charger les candidats pending
    S-->>A: 3 candidats
    A->>C: Corréler les 3 candidats
    C-->>A: Aucune détection
    A-->>T: HTTP 200, 3 candidats en attente

    T->>A: POST /api/detections/run
    A->>I: Parcourir les pages
    I-->>A: 2 nouvelles alertes 4625
    A->>S: Insérer 2 candidats pending
    A->>S: Charger les candidats pending
    S-->>A: 5 candidats
    A->>C: Corréler les 5 candidats
    C-->>A: Une détection CS-AUTH-001
    A->>S: Sauvegarder la détection et ses 5 liens
    S-->>A: Sauvegarde confirmée
    A->>S: Marquer les 5 candidats consumed
    A-->>T: HTTP 200, 1 détection persistée, 5 candidats consommés
```

### États — Candidats persistés

```mermaid
stateDiagram-v2
    [*] --> pending : premier événement valide
    pending --> pending : seuil non atteint ou rejeu ignoré
    pending --> consumed : détection sauvegardée ou doublon confirmé
    consumed --> consumed : rejeu ignoré
```

Un candidat invalide n’entre pas dans ce cycle. La consommation renseigne `consumed_at`. Le code actuel ne prévoit ni expiration ni purge.

### Composants — Chaîne de traitement

```mermaid
flowchart LR
    API["FastAPI · route detections"] --> IDX["IndexerClient"]
    IDX --> W["Wazuh Indexer · wazuh-alerts-*"]
    API --> N["Normaliseur"]
    API --> R["RuleEngine"]
    R --> J["Règles JSON"]
    API --> C["CorrelationEngine"]
    API --> S["RiskScorer"]
    API --> DB["Service SQLite"]
    DB --> F["Base cloudsentinel.db"]
    T["Tests API avec tmp_path"] --> API
    T -. remplace le client Indexer .-> IDX
    T -. redirige le stockage .-> DB
```

## SQLite, déduplication et idempotence

| Table | Structure et contraintes utiles |
|---|---|
| `detections` | Clé `id`, `fingerprint` unique, règle, catégorie, agent, utilisateur, sévérité, risque, bornes temporelles, occurrences, statut, message, MITRE et dates techniques. |
| `detection_events` | Clé `id`. `detection_id` référence la détection avec suppression en cascade. Chaque lien porte `source_event_id` et `event_timestamp`. Le couple `(detection_id, source_event_id)` est unique. |
| `pending_correlation_events` | Clé `source_event_id`. Agent, utilisateur, horodatage, JSON, statut contraint à `pending` ou `consumed`, date de création et date de consommation. Index sur statut, agent, utilisateur et horodatage. |

```mermaid
erDiagram
    DETECTIONS ||--o{ DETECTION_EVENTS : rattache
    DETECTIONS {
        INTEGER id PK
        TEXT fingerprint UK
        TEXT rule_id
        TEXT agent_id
        TEXT username
        INTEGER risk_score
        TEXT first_seen
        TEXT last_seen
        INTEGER occurrence_count
        TEXT status
    }
    DETECTION_EVENTS {
        INTEGER id PK
        INTEGER detection_id FK
        TEXT source_event_id
        TEXT event_timestamp
    }
    PENDING_CORRELATION_EVENTS {
        TEXT source_event_id PK
        TEXT agent_id
        TEXT username
        TEXT event_timestamp
        TEXT payload_json
        TEXT status
        TEXT created_at
        TEXT consumed_at
    }
```

Le schéma montre les champs structurants. Le rapprochement entre candidats et liens de sources s’effectue par identifiant dans le code. SQLite ne déclare aucune clé étrangère entre ces deux tables. Les tables `ingestion_events` et `ingestion_checkpoint` existent également. Elles ne participent pas au parcours de cette route.

- **Candidat.** `INSERT OR IGNORE` conserve une seule ligne par identifiant source, y compris après consommation.
- **Détection.** L’empreinte directe combine règle, agent et identifiant source. L’empreinte de corrélation est le SHA-256 de la règle, de l’agent, de l’utilisateur et du premier identifiant source distinct de la fenêtre. Le corrélateur utilise la date du premier événement en l’absence d’identifiant source. Les candidats persistés valides disposent d’un identifiant.
- **Lien et compteur.** Dans une même transaction, `save_detection()` retrouve ou crée la détection, ajoute les liens via `INSERT OR IGNORE` et incrémente `occurrence_count` uniquement pour les nouveaux liens. Si aucun lien n’est ajouté, le résultat est `duplicate_events`. Un événement source peut appartenir à plusieurs détections distinctes.
- **Consommation.** La mise à jour des candidats intervient dans une transaction distincte après la confirmation de persistance. Le rejeu identique est couvert. La sécurité face aux appels concurrents ou aux interruptions entre transactions reste à vérifier.

## Problèmes rencontrés et solutions

| Problème | Correction et preuve |
|---|---|
| Les échecs pouvaient être répartis sur plusieurs appels API. | Les candidats admissibles sont persistés dans SQLite et relus à chaque exécution. Le scénario de trois puis deux alertes vérifie la continuité. |
| Un horodatage invalide ou sans fuseau empêchait une comparaison fiable. | Le corrélateur valide les dates et compare des objets UTC. Les dates invalides sont écartées et les tests couvrent la conversion. |
| Le rejeu risquait de recompter les mêmes événements. | Empreinte unique, clé source unique dans la file et contrainte d’unicité des liens. Le test API de rejeu confirme un seul enregistrement et une seule occurrence. |
| Deux tests API neutralisaient le démarrage SQLite et simulaient la sauvegarde, mais la lecture réelle des candidats visait encore la production. Le garde-fou a bloqué cette lecture et la route a renvoyé HTTP 500. | La fixture `temporary_api_database` redirige `DATABASE_DIR` et `DATABASE_PATH` avant le démarrage de `TestClient`. FastAPI initialise le vrai schéma dans `tmp_path`. Les deux tests utilisent désormais le moteur et le stockage réels. Seul l’Indexer est simulé. |

## Validation mesurée

Les résultats ci-dessous proviennent de la validation technique déjà exécutée sous WSL2 Ubuntu, depuis `/mnt/d/CloudSentinel/backend`, avec le `.venv` existant. Un module de garde temporaire extérieur au dépôt bloquait les connexions SQLite vers des fichiers hors de l’espace temporaire. Les caches pytest et les fichiers `.pyc` étaient désactivés pendant l’exécution.

| Exécution | Réussis | Échoués | Ignorés | Durée | Connexions SQLite refusées |
|---|---:|---:|---:|---:|---:|
| `test_run_detection_with_fake_indexer` | 1 | 0 | 0 | 4,67 s | 0 |
| `test_run_detection_idempotency_response` | 1 | 0 | 0 | 5,39 s | 0 |
| `./.venv/bin/python -m pytest -q` | 44 | 0 | 0 | 9,38 s | 0 |

Les 44 tests couvrent la normalisation (4), les règles (5), la corrélation (7), le risque et l’anomalie (8), SQLite (15) et l’API (5). Les compteurs agrégés sont ceux de cette exécution. Le test de corrélation sur deux appels utilise de vraies opérations SQLite et des alertes synthétiques. Il ne constitue pas un essai de bout en bout avec le Wazuh du laboratoire.

L’empreinte SHA-256 de `database/cloudsentinel.db` était identique avant et après les tests. Elle a également été retrouvée lors de la clôture documentaire.

| Relevé | Empreinte SHA-256 |
|---|---|
| Avant | `18b6a41bb938c908e67244b967e034b5e279e36cfb9287e9f4f4775acdabde92` |
| Après | `18b6a41bb938c908e67244b967e034b5e279e36cfb9287e9f4f4775acdabde92` |

Le contrôle atteste l’identité du fichier aux deux instants mesurés. L’audit antérieur avait également obtenu `ok` à `PRAGMA quick_check` et zéro violation de clé étrangère en lecture seule.

## Limites et perspectives

- La route collecte de nouveau toutes les pages et les cumule en mémoire à chaque lancement. Le raccordement du checkpoint d’ingestion et un traitement progressivement borné restent à concevoir.
- La politique `5 événements / 300 secondes` et le regroupement sont définis dans le corrélateur. Le JSON exprime la même politique, mais ses valeurs ne pilotent pas directement le corrélateur.
- La consommation et la sauvegarde sont distinctes. Un mécanisme atomique ou une stratégie explicite de reprise, ainsi que des tests de concurrence, restent à étudier.
- La file des candidats conserve les lignes et leur JSON après consommation. Une durée de rétention et une minimisation des champs stockés restent à définir.
- La validation fonctionnelle du moteur se limite aux règles présentes et aux scénarios exécutés. Une validation de bout en bout avec Wazuh, le contrôle d’accès à l’API et la vérification TLS des clients relèvent de travaux ultérieurs.

# Bloc 5 — Détection avancée et score de risque

Le MAD existant est réutilisé dans le moteur d'évaluation Cloud. Les règles Wazuh et leur score historique 1.1 restent dans leur moteur d'origine. Le pipeline historique ne construisait pas de référence comportementale et appelait le score avec sa valeur d'anomalie par défaut. Le nouveau score est versionné `2.0-cloud`.

```mermaid
flowchart LR
    A[CloudTrail normalisé] --> B[Signatures de changement sensible]
    A --> C[Fenêtre identité et périmètre]
    D[Référence contrôlée par administrateur] --> C
    C --> M[Médiane et MAD]
    A --> X[Inventaire et posture antérieurs]
    W[Détection Wazuh persistante] --> I[Association d'identité approuvée]
    B --> R[Score explicable]
    M --> R
    I --> R
    X --> R
    R --> P[Évaluation SQLite v5]
```

## Référence et détection

Chaque fenêtre couvre cinq minutes UTC et regroupe les événements d'un même principal et périmètre (provenance, compte et région). L'administrateur atteste avoir relu 8 à 60 fenêtres distinctes, closes, non vides, et alignées. Les fenêtres contenant une action sensible reconnue ou dépassant 1 000 événements sont refusées. La référence conserve ses paramètres et les identifiants des événements retenus. Les événements reçus ensuite imposent un recalcul explicite de la référence et, au besoin, de l'évaluation. La dernière référence éligible finit avant la fenêtre évaluée ou à son début.

Les variables sont le volume et le nombre d'échecs. La cardinalité des ressources est ajoutée si toutes les ressources sont identifiées dans chaque fenêtre de calibration. Si cette caractéristique manque à l'évaluation, le MAD ne l'utilise pas. Le seuil du z-score modifié est 3,5. Avec un MAD nul, un écart au niveau de référence est signalé et le score est plafonné à 1. Les états sans estimation comprennent une identité absente, une fenêtre ouverte, une référence disjointe indisponible et la limite de volume. Un événement non détecté conserve un score nul au sens SQLite NULL. Une petite référence est sensible aux horaires, à la dérive et aux labels erronés.

## Signatures et corrélation

| ID | Événement requis | Interprétation |
|---|---|---|
| CS-CLOUD-ACT-001 | S3 PutBucketPolicy réussi | Politique de bucket modifiée |
| CS-CLOUD-ACT-002 | IAM AttachRolePolicy réussi | Politique attachée à un rôle |
| CS-CLOUD-ACT-003 | IAM PutRolePolicy réussi | Politique intégrée modifiée |
| CS-MULTI-001 | Action ci-dessus et CS-AUTH-001 dans les cinq minutes précédentes | Séquence liée par une relation d'identité déclarée et contrôlée |

La relation associe exactement le périmètre et le principal Cloud à l'agent et à l'utilisateur Wazuh. L'approbation administrative est traçable. L'égalité de nom seule et la proximité temporelle seule ne suffisent pas. Le périmètre Cloud déclaré synthétique est exclu de la corrélation Wazuh. Une attribution `authorized_export` requiert en exploitation une filière d'exports vérifiée. Les tests utilisent des identités fictives, y compris dans le scénario qui simule cette branche. Une action sensible, même corrélée, peut être légitime. Les règles n'attribuent pas de technique MITRE faute de preuve suffisante.

L'actif et sa posture correspondent au périmètre et à l'ARN exact. Les observations ultérieures à l'activité sont exclues. La criticité peut être déclarée via un tag `criticality`, estimée haute via un environnement `prod` ou `production`, ou être inconnue. L'évaluation enregistre les identifiants des observations, des résultats de posture, des événements et de la détection Wazuh. Elle maintient une ligne par événement, actualisée lors d'un rejeu explicite.

## Formule et administration

Le score vaut `min(100, base + 15 × anomalie signalée + max(criticité, posture) + corrélation)`. La formule 1.1 fournit la base de 66,5 pour une signature et de 45 pour une anomalie seule. Les facteurs critiques déclarés peuvent ajouter jusqu'à 8 points, et un environnement estimé jusqu'à 3. La posture apporte jusqu'à 8 points selon le constat négatif le plus sévère, et la relation Wazuh ajoute 10 points. Le maximum du couple posture/criticité évite le cumul de deux signaux de contexte. Exemple vérifié, une modification de politique S3 avec un actif déclaré critique et une corrélation reçoit 84,5. Le score représente une priorité de revue sans calibration probabiliste. La récence intervient dans les fenêtres de corrélation et d'évaluation. Le volume intervient dans le MAD.

| API sous /api/detections/advanced | Permission |
|---|---|
| GET catalog, assessments, baselines | cloud_read |
| POST evaluate | cloud_write |
| POST baselines, bindings | cloud_calibrate, administrateur |

V5 dépend de v4 et s'applique explicitement avec `python -m app.services.advanced_schema --database /chemin/copie.db`. La migration est additive. Effectuer les vérifications et la sauvegarde cohérente décrites dans le bloc 4 avant toute activation. L'évaluation répond 503 tant que le schéma v5 est indisponible.

## Protocole expérimental

Depuis backend/ et le venv WSL existant, exécuter `PYTHONPATH=. ./.venv/bin/python -B tests/cloud_evaluation.py`. Huit fenêtres servent à la calibration et six situations distinctes, avec labels posés avant la comparaison, servent à l'évaluation. Comparer signature, MAD et règle « signature ou MAD ». Le script calcule VP, FP, FN, VN, précision, rappel, F1 et médiane sur cent répétitions du calcul en mémoire. L'échantillon est pédagogique et permet d'observer un changement légitime, un pic légitime et une anomalie non observable. La mesure en mémoire exclut HTTP et SQLite.

## Persistance et traçabilité

```mermaid
erDiagram
    CLOUD_EVENTS ||--o| CLOUD_ASSESSMENTS : "est évalué"
    CLOUD_BASELINES o|--o{ CLOUD_ASSESSMENTS : "sert de référence"
    CLOUD_IDENTITY_BINDINGS {
        string scope PK
        string principal PK
        string agent
        string username
        string verified_at
        int actor_id
    }
```

| Exigence | Vérification |
|---|---|
| Séparer référence et évaluation | test_calibration_anomaly_and_idempotence |
| Exiger une relation Wazuh explicite et historiser les facteurs | test_explicit_wazuh_binding_and_context |
| Protéger la calibration et identifier le démarrage à froid | test_calibration_permissions_and_explicit_cold_start |
| Maîtriser la progression de schéma | test_v5_requires_v4 et migration de la copie cohérente |
| Comparer règles et MAD sur les mêmes cas | cloud_evaluation.py et rapport experimental_results.md |

## Activation du 12 décembre 2026

La base de laboratoire est en version v5. Les contrôles SQLite et la comparaison des dix tables historiques passent après chaque transition. Le checkpoint Wazuh et le curseur actif restent identiques. La base opérationnelle n'a reçu aucune fixture Cloud. Le backend relancé en loopback répond 200 aux vérifications liveness et readiness, et 401 aux routes Cloud et avancées interrogées sans session.

La suite complète sous WSL2 a réussi 102 tests en 36,69 s avec sonde SQLite et empreinte avant/après identique. Le cas 74,5 → 84,5 est reproduit dans cette suite. L'expérience additionnelle, sur 24 fenêtres de référence et 48 fenêtres disjointes, donne un F1 de 0,511 pour la combinaison, contre 0,400 pour les signatures et 0,343 pour le MAD. La combinaison détecte 12 cas sur 18, avec 17 faux positifs. Ces résultats synthétiques décrivent le compromis entre rappel et précision dans les scénarios définis.

La preuve administrateur confirme HTTP 200 pour les trois routes avancées de lecture. Le catalogue retourne trois signatures et les listes d'évaluations et de baselines sont vides. La session opaque est stockée sous forme d'empreinte. La déconnexion HTTP 204 est confirmée par un refus HTTP 401 lors du rejeu du jeton et par l'absence de session résiduelle dans SQLite.

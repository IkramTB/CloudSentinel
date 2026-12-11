# Bloc 4 — Supervision Cloud et posture

L'inventaire représente des observations d'actifs, les résultats CSPM évaluent des configurations et CloudTrail décrit des activités historiques. Les imports exigent une provenance déclarée. La mention `authorized_export` constitue une déclaration de l'opérateur. L'application ne vérifie pas la signature du fichier ni l'authenticité du compte.

```mermaid
flowchart LR
    A[Export inventaire AWS] --> N[Normalisation]
    B[LocalStack loopback] --> N
    C[CloudTrail JSON] --> N
    D[Prowler JSON ASFF] --> N
    N --> S[Transaction SQLite v4]
    S --> E[API Cloud et RBAC]
    W[Wazuh] --> H[Pipeline et checkpoint existants]
```

| Fonction | Source et condition | Limite |
|---|---|---|
| Inventaire IAM | Utilisateurs, groupes, rôles, politiques gérées locales | Évaluation des privilèges effectifs et MFA à compléter |
| Inventaire S3 | Buckets, politique publique, blocage public, chiffrement, versionnement, journalisation selon réponse | Le scope importé ne prouve pas la région effective du bucket |
| Inventaire EC2 | Instances, état, groupes et règles d'entrée | Chemin réseau effectif hors périmètre |
| CloudTrail | Événements JSON, identités, résultat et ARN unique lorsqu'il est disponible | Import par lots, pas de polling CloudTrail ou CloudWatch |
| Prowler | JSON ASFF avec identifiant produit Prowler, contrôle, ressource, région, référentiels et suivi | Les résultats sont ceux déclarés par le rapport |
| Wazuh | Registre de source et pipeline existant | Stockage et checkpoint propres à Wazuh |

Les contrôles CS-CSPM-S3-01 et CS-CSPM-S3-02 vérifient respectivement la politique publique et les quatre options de blocage au niveau bucket. Les contrôles CS-CSPM-EC2-01 et CS-CSPM-EC2-02 vérifient une autorisation SSH/RDP depuis un CIDR universel IPv4 ou IPv6. L'absence de données engendre UNKNOWN. Les contrôles donnent des signaux de posture et des remédiations. Une autorisation de configuration ne démontre pas une exposition effective ni une exploitation. Aucun identifiant MITRE n'est attribué.

La version 4 ajoute un journal d'exécutions, un inventaire courant, ses changements et les observations de posture et de télémétrie. L'identité stable sépare source, provenance, compte et région. Une observation CloudTrail rejouée avec le même contenu normalisé est ignorée et un contenu différent pour la même identité annule la transaction. Les rapports rejoués à l'identique ne dupliquent pas leurs constatations. Le résumé retient le dernier état par contrôle, source, périmètre et ressource, et écarte les éléments archivés. Une absence dans un lot partiel ne supprime aucun actif.

| API sous /api/cloud | Permission | Usage |
|---|---|---|
| GET sources, assets, assets/{id}, findings, posture/summary, events, collectors/status | cloud_read | Catalogue, historique, historique CSPM, activité et exécutions |
| POST imports/inventory, imports/cloudtrail, imports/prowler, collect/localstack | cloud_write | Import borné ou collecte locale |

Les rôles administrateur et analyste possèdent ces deux permissions. Le rôle observateur en est dépourvu. Une collecte ne peut viser que le compte d'émulation et le port 4566 sur 127.0.0.1. Les routes de diagnostic et l'accès Wazuh du bloc 3 restent régis par leurs permissions.

## Migration et restauration

Appliquer explicitement `python -m app.services.cloud_schema --database /chemin/copie.db` à une copie v3 pendant la validation. En activation, planifier un arrêt des écritures, créer une sauvegarde cohérente SQLite, vérifier SHA-256 et l'intégrité, tester la migration hors production, puis activer après autorisation. La restauration utilise cette sauvegarde cohérente après arrêt des écritures. Une deuxième application v4 est sans effet sur une base v4. Les API Cloud renvoient 503 en v3, et les données Wazuh historiques sont conservées.

## Preuves et limites

La présence de LocalStack et le diagnostic Prowler 5.44.0 ont été observés. Le conteneur LocalStack est resté à l'arrêt avec une configuration d'activation dont l'indépendance d'un service externe n'a pas pu être établie. Les scénarios exploités par les tests sont synthétiques. Aucun audit Prowler de ressources ni inventaire réel n'a été exécuté.

## Modélisation

```mermaid
sequenceDiagram
    participant O as Opérateur
    participant A as API Cloud
    participant N as Normalisation
    participant S as SQLite
    O->>A: Import CloudTrail et session
    A->>S: Vérifier la session et auditer
    A->>N: Extraire la projection
    N-->>A: Lots avec périmètre
    A->>S: Transaction et contrôle des identifiants
    S-->>A: Compteurs ou conflit
    A-->>O: Résultat de l'import
```

```mermaid
flowchart TD
    A[Requête] --> B{Permission et schéma}
    B -->|Refus| C[Réponse HTTP et audit]
    B -->|Autorisation| D[Normaliser le lot]
    D --> E{Identité et contenu cohérents}
    E -->|Oui| F[Confirmer la transaction]
    E -->|Conflit| G[Annuler la transaction]
```

```mermaid
flowchart LR
    subgraph Windows
        D[(Base SQLite du projet)]
        subgraph Docker
            W[Services Wazuh]
            L[LocalStack, état arrêté constaté]
        end
        subgraph Ubuntu WSL2
            A[FastAPI et venv]
        end
        A --> D
        A -->|TLS existant| W
        A -.->|Adaptateur local optionnel| L
    end
```

```mermaid
erDiagram
    CLOUD_RUNS ||--o{ CLOUD_EVENTS : importe
    CLOUD_RUNS ||--o{ CLOUD_FINDINGS : constate
    CLOUD_RUNS ||--o{ CLOUD_ASSET_OBSERVATIONS : enregistre
    CLOUD_ASSETS ||--o{ CLOUD_ASSET_OBSERVATIONS : historise
```

| Exigence | Implémentation et vérification |
|---|---|
| Rejeu sans duplication et isolation des conflits | cloud_store.py et test_cloudtrail_replay_and_atomic_conflict |
| Historisation et posture actuelle | cloud_store.py et test_inventory_history_and_posture |
| Contrôle des imports CSPM | normalization.py et test_prowler_replay_and_archive |
| Autorisation serveur | permissions.py et test_cloud_rbac_and_v3_degradation |
| Confinement du collecteur | localstack.py et test_localstack_destination_escapes_are_rejected |
| Conservation des données historiques | cloud_schema.py et vérification sur copie cohérente |

La contribution du bloc au PFA est une chaîne qui sépare la collecte, la projection normalisée et l'observation persistante, avec traçabilité du périmètre et contrôle d'accès. L'évaluation reproductible couvre les chemins d'import. Le démarrage et la compatibilité des services émulés demandent une validation distincte du laboratoire.

## Activation du 12 décembre 2026

SQLite v4 a été activée puis suivie de v5 après sauvegarde et répétition sur copie. Le venv WSL a reçu boto3 1.42.0 et ses dépendances figées dans `backend/requirements.txt`. `pip check` passe. La construction des clients IAM, S3 et EC2 et leur endpoint loopback ont été vérifiés. LocalStack Pro 2026.9.1 reste arrêté. Le diagnostic Prowler 5.44.0 confirme JSON ASFF. La qualification Cloud réelle reste en attente.

La copie v5 a reçu deux actifs synthétiques et produit un résumé de posture avec 2 PASS, 1 FAIL et 2 UNKNOWN. Les relectures CloudTrail et ASFF n'ont créé aucun doublon. L'état intermédiaire isolé du bloc 4 a réussi 97 tests en 24,51 s.

Sur le backend activé, les six routes Cloud de lecture sondées avec la session administrateur ont répondu HTTP 200. Le registre expose cinq sources. L'inventaire, la posture et la télémétrie Cloud restent vides en base réelle. La collecte réelle LocalStack et l'audit Prowler restent à qualifier.

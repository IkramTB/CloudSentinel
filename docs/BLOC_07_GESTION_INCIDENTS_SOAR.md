# Bloc 7 — Gestion des incidents et réponse simulée

Le dossier d'incident relie des constats persistés via leurs identifiants. Les détections Wazuh et les évaluations Cloud conservent leurs scores propres. L'opérateur justifie le regroupement. Une création documentée avec request_key se rejoue pour le même compte et les mêmes paramètres. Un contenu différent reçoit 409. Les détections ne créent pas automatiquement d'incident.

L'identifiant public est opaque. L'administrateur peut consulter tous les dossiers et attribuer un dossier à un analyste actif. L'analyste accède aux dossiers qu'il a créés ou qui lui sont attribués. Un identifiant valide mais inaccessible produit 404. Un observateur n'accède pas à ces routes. L'attribution et la clôture ou réouverture demandent le rôle administrateur. La mutation requiert la version lue et une justification pour les changements d'état, l'attribution et les ajouts de preuves. Containment représente une décision documentée par l'utilisateur. Les notes append-only différencient observation, hypothèse, recommandation, conclusion et correction.

```mermaid
stateDiagram-v2
    [*] --> OPEN
    OPEN --> TRIAGED
    OPEN --> FALSE_POSITIVE
    TRIAGED --> IN_PROGRESS
    TRIAGED --> FALSE_POSITIVE
    IN_PROGRESS --> CONTAINED
    IN_PROGRESS --> RESOLVED
    IN_PROGRESS --> FALSE_POSITIVE
    CONTAINED --> IN_PROGRESS
    CONTAINED --> RESOLVED
    RESOLVED --> CLOSED
    RESOLVED --> IN_PROGRESS
    CLOSED --> OPEN
    FALSE_POSITIVE --> OPEN
```

```mermaid
flowchart LR
    Analyste --> API[API Incidents]
    Administrateur --> API
    API --> Auth[RBAC et contrôle par dossier]
    Auth --> Stock[(SQLite v6)]
    Auth --> M[Moteur déclaratif]
    M --> C[Catalogue en lecture seule]
    M --> Stock
```

```mermaid
erDiagram
    INCIDENTS ||--o{ INCIDENT_DETECTIONS : associe
    DETECTIONS ||--o{ INCIDENT_DETECTIONS : reference
    INCIDENTS ||--o{ INCIDENT_CLOUD_ASSESSMENTS : associe
    CLOUD_ASSESSMENTS ||--o{ INCIDENT_CLOUD_ASSESSMENTS : reference
    INCIDENTS ||--o{ INCIDENT_NOTES : contient
    INCIDENTS ||--o{ INCIDENT_TIMELINE : journalise
    INCIDENTS ||--o{ RESPONSE_APPROVALS : demande
    RESPONSE_APPROVALS ||--o| PLAYBOOK_RUNS : simule
```

```mermaid
sequenceDiagram
    participant A as Analyste
    participant P as API Incidents
    participant S as SQLite
    A->>P: Créer avec références et clé optionnelle
    P->>S: Verrou d'écriture, vérifier la clé et les références
    S-->>P: Identifiant et état de rejeu
    P-->>A: Incident créé
    A->>P: Lire dossier et chronologie
    P->>S: Contrôler visibilité et lire preuves bornées
    P-->>A: Dossier, preuves et historique
```

```mermaid
sequenceDiagram
    participant A as Analyste
    participant P as API
    participant R as Administrateur distinct
    A->>P: Demander le playbook pour une version
    P->>P: Figer périmètre, version et références
    R->>P: Approuver ou refuser avec motif
    A->>P: Simuler si approuvé
    P->>P: Vérifier version, validité et preuves
    P-->>A: Recommandations et zéro action externe
```

```mermaid
flowchart TD
    S[Sélection] --> C{Preuves compatibles}
    C -->|Oui| D[Demande immuable]
    C -->|Non| X[Refus]
    D --> A{Décision indépendante}
    A -->|Refus| X
    A -->|Approbation| V{Version et délai valides}
    V -->|Non| X
    V -->|Oui| R[Simulation locale unique]
```

## Playbooks et approbations

| Playbook | Condition |
|---|---|
| Échecs d'authentification | Règle CS-AUTH-001 liée |
| Registre Windows | Règle CS-FIM-001 ou CS-FIM-002 liée |
| Groupe de sécurité | Constat EC2 FAIL parmi les preuves d'une évaluation Cloud liée |
| S3 | Constat S3 FAIL parmi les preuves d'une évaluation Cloud liée |
| IAM | Signature AttachRolePolicy ou PutRolePolicy d'une évaluation liée |

Le catalogue Python instancie des schémas Pydantic figés. Les propositions décrivent précisément les étapes, la justification et les références observées. L'empreinte des preuves, la version de l'incident et celle du playbook sont vérifiées à la simulation. Une mutation annule les propositions en attente ou approuvées. Le délai est d'une heure. Les demandes expirées sont signalées à la lecture et non exécutables. Une simulation est unique pour une approbation et contient seulement des recommandations. Une deuxième personne habilitée est nécessaire pour les demandes sensibles. Les essais utilisent des comptes fictifs.

Le journal conserve acteur, timestamp, demande et éléments de modification et appartient à la transaction. L'administrateur du système ayant accès au fichier SQLite peut le modifier. SQLite ne fournit pas ici une preuve d'inaltérabilité cryptographique. Les références aux détections et évaluations sont protégées par clés étrangères. La rétention existante traite les sessions expirées, l'audit technique et les candidats de corrélation consommés. Elle ne supprime pas les tables de preuves référencées.

## Migration et exploitation

La v6 s'applique explicitement sur une copie v5 `python -m app.services.incident_schema --database /chemin/copie.db`. Les routes d'incident ont besoin de v6 et répondent 503 avant activation. Le 12 décembre 2026, le laboratoire a été migré après arrêt gracieux, restauration de la sauvegarde v5 sur une copie, deux applications de la migration et scénario d'investigation avec comptes temporaires sur cette copie. Les 18 tables historiques ont été comparées ligne par ligne après activation. En cas d'anomalie maintenir la copie et les journaux et restaurer seulement après accord.

| Exigence | Preuve |
|---|---|
| Investigation, simulation, attribution, export et indicateurs | test_e2e |
| Contrôle des accès et invalidation après modification | test_invalidated_approval_and_unknown_detection |
| Idempotence concurrente | test_concurrent_idempotent_creation |
| Rejet, expiration et réouverture | test_reject_expiry_and_reopening |
| Migration incompatible | test_migration_rejects_v4_and_preserves_schema |

La preuve administrateur sur le laboratoire v6 confirme HTTP 200 pour la liste et les indicateurs d'incidents, ainsi que le catalogue des cinq playbooks. Les consultations des approbations et simulations pour un incident inexistant répondent 404. Le scénario d'approbation positive et de simulation reste qualifié sur copie, sans action externe. La déconnexion réelle a répondu 204 et le rejeu du jeton 401.

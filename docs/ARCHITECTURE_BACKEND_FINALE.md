# Architecture finale du backend

Le backend local utilise SQLite v7 depuis le 12 décembre 2026. La migration ajoute l'index de recherche par règle et date. Les données historiques ont été comparées après restauration sur copie et à l'activation.

```mermaid
flowchart LR
    U[Utilisateur SOC] --> H[FastAPI et RBAC]
    W[Wazuh Manager et Indexer] -->|TLS strict| I[Ingestion incrémentale]
    L[Simulateur AWS loopback] --> C[Collecteur boto3]
    A[Exports CloudTrail et ASFF] --> C
    I --> D[Normalisation, règles et corrélation]
    C --> P[Inventaire et posture]
    D --> S[(SQLite)]
    P --> S
    H --> S
    H --> E[Incidents et approbations]
    E --> S
    E --> R[Simulation locale]
```

```mermaid
sequenceDiagram
    participant O as Opérateur
    participant A as API
    participant S as SQLite
    O->>A: Login sur connexion locale
    A->>S: Vérifier scrypt, écrire empreinte de session
    A-->>O: Bearer opaque
    O->>A: Consultation SOC avec Bearer
    A->>S: Contrôler session, rôle et données
    A-->>O: Agrégats bornés
    O->>A: Déconnexion
    A->>S: Supprimer la session
```

Les modèles relationnels et séquences détaillées restent dans les documents de chaque bloc. Voir la corrélation persistante (bloc 1), l'ingestion paginée et le checkpoint (bloc 2), la sécurité (bloc 3), la collecte et les observations (bloc 4), le MAD et la corrélation explicite (bloc 5), les vues SOC (bloc 6), le modèle d'incident et l'approbation (bloc 7). Le frontend n'est pas livré.

```mermaid
flowchart TD
    F[Fenêtre et contexte] --> S[Signatures d'activité sensible]
    F --> M[MAD si référence exploitable]
    F --> C[Corrélation si identité explicitement liée]
    S --> R[Score explicable 2.0-cloud]
    M --> R
    C --> R
    R --> A[(Évaluation et preuves)]
```

Pour les diagrammes détaillés, voir [corrélation persistante](BLOC_01_CORRELATION_PERSISTANTE.md), [ingestion](BLOC_02_INGESTION_INCREMENTALE.md), [sécurisation](BLOC_03_SECURISATION_BACKEND.md), [collecte](BLOC_04_SUPERVISION_CLOUD.md), [détection avancée](BLOC_05_DETECTION_AVANCEE.md), [supervision SOC](BLOC_06_SUPERVISION_SOC.md) et [cycle d'incident](BLOC_07_GESTION_INCIDENTS_SOAR.md).

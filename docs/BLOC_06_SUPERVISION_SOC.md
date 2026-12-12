# Bloc 6 — Supervision SOC

Les vues interrogent les observations persistées par les blocs précédents. Les indicateurs Wazuh agrégés sont consultables par tous les rôles authentifiés. Les données Cloud, listes détaillées et exports exigent le rôle analyste ou administrateur.

| Indicateur | Définition |
|---|---|
| Détections Wazuh | Nombre de lignes persistées, par sévérité et par règle |
| Récentes | Dernière observation dans les dernières 24 heures |
| Chronologie | Dernière observation, par intervalle [début, fin), UTC, avec intervalles vides |
| Score historique | Agrégats du score conservé sans version persistée |
| Score Cloud | Agrégats distincts des évaluations déclenchées 2.0-cloud |
| MITRE | Techniques déclarées dans les détections, agrégées par règle |
| Conformité | PASS / (PASS + FAIL) dans la dernière posture, null en l'absence d'évaluation |

Les bandes de risque sont [0,40), [40,70), [70,85) et [85,100]. Les scores expriment une priorité. Le catalogue des sources et les dernières exécutions distinguent enregistrement et activité. Chaque intervalle vide indique une absence de données persistées. Le dashboard n'ordonne aucune ingestion. La readiness Wazuh utilise son cache de lecture. Le code ne fabrique ni tacticité MITRE ni couverture exhaustive.

| Routes GET sous /api | Permissions |
|---|---|
| dashboard/overview, timeline, risk, mitre | Authentifié, périmètre Wazuh pour observateur |
| dashboard/posture, sources, assets | Analyste ou administrateur |
| detections/search, detections/{id} | Analyste ou administrateur |
| reports/detections, reports/cloud/{assets,findings} | Analyste ou administrateur, audit |

Les listes acceptent limit 1–100, offset 0–10000. Le tri accepte recent ou risk pour les détections et utilise id comme départage. Les périodes 24h, 7d et 30d couvrent au plus 31 jours pour une période personnalisée. Les paramètres start et end exigent un fuseau. Les filtres détaillés sont décrits dans les contrats frontend. Les exports JSON portent version, filtres et date. Les exports CSV neutralisent les préfixes tableur et limitent les données au nombre de lignes demandé.

```mermaid
flowchart LR
    A[Frontend] --> R[API SOC]
    R --> P[RBAC]
    P --> S[Service de lecture]
    S --> D[(SQLite)]
    R --> E[Export audité]
```

```mermaid
sequenceDiagram
    participant F as Frontend
    participant A as API SOC
    participant S as SQLite
    F->>A: Synthèse, recherche ou export
    A->>A: Contrôler session, permission et paramètres
    A->>S: Lire KPI ou sélectionner la page
    S-->>A: Résultats
    opt Export
        A->>S: Auditer la génération
        A->>A: Sérialiser JSON ou CSV
    end
    A-->>F: Données et limites
```

| Exigence | Référence |
|---|---|
| Temps UTC et intervalles vides | test_overview_and_timeline |
| Visibilité restreinte et CSV | test_filters_export_and_permissions |
| Scores versionnés et preuve historique | test_overview_and_timeline |

Le scénario sur copie et la preuve administrateur sur le laboratoire confirment 55 détections historiques de sévérité moyenne, T1112, cinq sources enregistrées et 24 tranches horaires sur la période de 24 heures. Les lectures SOC et les deux exports bornés ont répondu 200. La posture reste indéterminée avec zéro contrôle évalué.

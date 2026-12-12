# Matrice de traçabilité transversale

La preuve d'activation v7 et de conservation des données figure dans `reports/block8/evidence/activation_20261212T173832524032Z.json`. La vérification interactive des routes privées est suivie séparément dans le même dossier.

| Exigence | Module et route | Permission | Preuve ou test | Limite |
|---|---|---|---|---|
| Authentification | accounts et /api/auth | Session selon opération | test_security, preuve administrateur bloc 7 | Secrets protégés au niveau hôte |
| Ingestion incrémentale | ingestion_service et /api/detections/run | ingest | test_ingestion_service | Aucun rejeu réel durant le bloc 8 |
| Détection et persistance | detection_engine et database | read / ingest | tests moteur et SQLite | Score historique préservé |
| Collecte/indicateurs CSPM | collector et /api/cloud | cloud_read ou cloud_write | tests Cloud et rapport simulateur | Couverture par API simulée |
| Baseline, corrélation, score | advanced_detection | lecture/évaluation Cloud | test_cloud_advanced, expériences hors production | Contextualisation expérimentale |
| Analyse Wazuh | soc_analytics et /api/dashboard/mitre/timeline | read | test_mitre_temporal_has_empty_intervals_and_filters | Top 20 sur observations |
| MTTA/MTTR | /api/dashboard/incidents/metrics | cloud_read et visibilité dossier | test_incident_metrics_exclude_false_positives_from_mttr | Populations définies et durées null si non mesurables |
| Approvals et simulation | incident_response | opérateur / administrateur distinct | test_incidents | Simulation uniquement |
| Recherche et index | analytics_schema, /api/detections/search | cloud_read | test_index_migration_preserves_existing_routes, benchmark | Activation réelle v7 en attente |
| Exploitation | Guide et audit final | Exploitant | SHA, tests et OpenAPI hors ligne | Frontend à développer |

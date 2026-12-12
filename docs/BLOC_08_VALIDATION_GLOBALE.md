# Bloc 8 — Qualification et validation globale

CloudSentinel centralise la télémétrie Wazuh, la posture Cloud et la gestion d'incident dans un backend FastAPI. L'enjeu de qualification est de démontrer les chaînes séparément et de conserver les garanties de protection de la base réelle, de provenance et de sécurité.

## Contribution

- Qualification AWS confinée au loopback, avec provenance distincte pour Moto et LocalStack.
- Chronologie MITRE UTC, posture regroupée, durées MTTA et MTTR, séries et indicateurs de traitement d'incidents. Pour MTTR, seuls les dossiers résolus ou clos et sans réouverture sont éligibles.
- Export de l'OpenAPI et des dépendances RBAC hors ligne.
- Expériences de détection indépendantes avec labels synthétiques définis à l'avance et réglage MAD sur validation.
- Mesures locales sur 1 000 à 100 000 détections et migration d'index v7 préparée sur copie.

## Méthode et résultats scientifiques

L'union signatures/MAD historique atteint un F1 de 0,615 sur les 168 fenêtres du nouveau test. La règle contextuelle expérimentale atteint 0,909 avec des autorisations de maintenance générées. Ce résultat dépend de ce contexte synthétique. La politique opérationnelle et le score 2.0-cloud restent inchangés. Les matrices de confusion, courbes reconstructibles à partir du CSV et erreurs par scénario sont dans reports/block8/evidence.

## Critères de clôture

| Domaine | État et preuve |
|---|---|
| Backend, auth, session, RBAC et TLS | Validés par suites WSL et sondes du laboratoire v6 |
| Ingestion incrémentale, corrélation persistante, rejeu | Validés par suites historiques sur copies |
| Inventaire et CSPM | Moto validé en loopback : 7 actifs IAM, S3 et EC2, 7 PASS, 1 FAIL et 2 UNKNOWN ; collecte S3 partielle |
| Prowler | Import ASFF testé, audit sur ressources bloqué par l'absence de topologie réseau qualifiée |
| CloudTrail et CloudWatch | Import CloudTrail validé sur fixture distincte, LookupEvents Moto renvoie 500 ; une métrique CloudWatch simulée a été publiée et listée |
| Évaluation et scoring | Score explicable conservé ; résultat contextuel expérimental |
| SOC MITRE, recherche et reporting | Nouvelles séries, filtres et export validés ; coût des agrégats à grand volume à traiter |
| Incidents, playbooks et approbations | Validés sur copies ; simulations exclusivement locales |
| SQLite et non-régression | v7 activée après restauration sur copie et comparaison des 25 tables historiques |
| Sécurité | Contrôles défensifs locaux vérifiés ; audit exhaustif des CVE restant |
| Performance | Campagne courte 1k–100k et 1–20 ; capacité durable non établie |
| Déploiement et frontend | Guide et contrats prêts pour revue ; interface et activation éventuelle de v7 soumises à validation |

Les tableaux de classification et de capacité sont réutilisables dans le PFA. Pour le modèle et les interactions, voir ARCHITECTURE_BACKEND_FINALE.md et les diagrammes des blocs 1 à 7. Le rapport LaTeX est indépendant de cette livraison.

## Synthèse pour le PFA

La difficulté est de rapprocher des signaux hétérogènes sans attribuer à tort une identité ou une intention. Le registre d'ingestion assure la persistance et le rejeu sans doublon. Le modèle sépare constat, détection, décision d'investigation et remédiation simulée. Les API contrôlent l'accès sur le serveur et SQLite préserve les références. Sur le plan algorithmique, la médiane et le MAD donnent un score d'écart explicable, tandis que les règles déterministes gardent la trace des activités sensibles. La politique contextuelle est conservée comme résultat expérimental.

Les tableaux pour la soutenance se trouvent dans `reports/block8/evidence/classification.csv` et `reports/block8/evidence/http_load.csv`. La comparaison de recherche cible le tri chronologique avec filtre de règle. À 100 000 lignes, la médiane TestClient passe de 68,628 à 19,040 ms avec l'index candidat. Les agrégations à grande échelle, l'intégrité ancrée du journal et la qualification du contexte métier sont des perspectives séparées. Les mesures décrivent un laboratoire et des scénarios synthétiques, avec les limites de couverture exposées dans les audits.

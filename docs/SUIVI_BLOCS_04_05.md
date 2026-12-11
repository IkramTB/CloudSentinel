# Suivi des blocs 4 et 5

| Étape | Résultat |
|---|---|
| Audit initial | WSL, Wazuh et base SQLite v3 observés. 90 tests réussis en 21,59 s. |
| Bloc 4 | Inventaire, normalisation, posture, CloudTrail, ASFF, garde-fou réseau et migrations. 97 tests réussis en 26,48 s avant le bloc 5. |
| Bloc 5 | Baseline MAD, relation d'identité contrôlée, signatures, contexte d'actif et score explicable. 102 tests réussis en 30,08 s. |
| Vérifications | Aucune connexion SQLite interdite pendant les suites. SHA-256 stable. Copie v3→v4→v5 intègre et dix tables historiques identiques. |
| Évaluation | Six situations synthétiques. F1 combiné 0,571 et médiane 0,07638 ms pour le calcul de six fenêtres en mémoire. |
| Limites et autorisations | LocalStack arrêté, activation autonome non attestée, SDK boto3 absent, Prowler diagnostiqué hors réseau. Revue requise avant activation du laboratoire, migrations de production et Git. |

Les listes de fichiers et instantanés du bloc 4 se trouvent sous reports/block4. Les mesures et le périmètre du bloc 5 se trouvent sous reports/block5. Les documents BLOC_04_SUPERVISION_CLOUD.md et BLOC_05_DETECTION_AVANCEE.md décrivent les API et le modèle. Les blocs 6 et 7 restent hors périmètre de cette livraison.

## Activation du 12 décembre 2026

- Boto3 1.42.0 et cinq dépendances installées et figées. Aucun paquet préexistant mis à niveau. `pip check` passe.
- Base réelle v5 après sauvegarde SQLite v3 restaurée sur copie et vérification des dix tables historiques. Checkpoint et curseur conservés. Backend local, readiness 200 et TLS strict Wazuh vérifié.
- Bloc 4 reconstruit : 97 réussis en 24,51 s. État final : 102 réussis en 36,69 s et SHA SQLite identique avant/après les tests. Le premier essai isolé avait omis les règles historiques à la racine. La reconstruction corrigée a inclus ces règles.
- LocalStack Pro reste arrêté et la qualification Cloud réelle est en attente. Les imports, le rejeu et le scoring ont été validés sur la copie migrée. L'expérience étendue porte sur 48 fenêtres d'évaluation synthétiques.
- Validation administrateur obtenue. Connexion et lectures protégées HTTP 200. Déconnexion HTTP 204, jeton révoqué confirmé par HTTP 401. Aucun enregistrement de session résiduel.

# Suivi du bloc 2

## Phases terminées

- A et B : audit, suite de référence et conception par double progression.
- C à F : acquisition croissante bornée, orchestration, persistance atomique, migration v2 explicite et 23 nouveaux tests. 44 tests initiaux conservés ou adaptés sans retirer leur vérification métier.
- G : deux recherches Wazuh réelles avec continuation, traitées dans une base temporaire.
- H à M : benchmark synthétique, audit, documentation, 10 diagrammes, preuves et vérification Git. Le rapport LaTeX n'a pas été modifié.

## Décisions et difficultés

- Un balayage fixe et son curseur sont distincts du maximum d'événements valides. La révision et la transaction SQLite coordonnent les appels simultanés.
- Les anciennes bases nécessitent une migration v2 additive autorisée. Le laboratoire a été migré lors de la clôture, après sauvegarde et répétition sur copie. La suite initiale citée ci-dessous précède cette activation.
- Un test existant de panne Indexer a nécessité la fixture SQLite temporaire, car la nouvelle route lit la progression avant le premier appel réseau. La vérification HTTP 502 et la fermeture restent testées.
- Base avant/après identique. Suite initiale : 44 en 6,83 s. Suite finale : 67 en 7,25 s. Zéro tentative d'accès interdit pendant la suite finale.
- Les diagrammes ont été revus textuellement. Le moteur de rendu Mermaid en ligne de commande n'a pas été trouvé.

## Fichiers à proposer pour le commit

- backend/app/api/detections.py
- backend/app/services/database.py
- backend/app/services/indexer_client.py
- backend/app/services/ingestion_service.py
- backend/app/services/ingestion_store.py
- backend/tests/test_api_detections.py
- backend/tests/test_ingestion_service.py
- docs/BLOC_02_INGESTION_INCREMENTALE.md
- docs/SUIVI_BLOC_02.md

Message proposé : `feat(ingestion): ajouter la collecte incrémentale et la reprise par checkpoint`.

Les rapports et preuves restent dans reports/block2. La clôture autorise les neuf fichiers listés pour le commit local après contrôle de l'index. Aucun travail du bloc 3 n'a commencé.

## Clôture opérationnelle

- Migration réelle v0 vers v2, sauvegarde et restauration isolée vérifiées. Conservation exacte des données métier à la migration.
- Six GET à 200 et un POST réel d'une seule alerte à 200. Rejeu exact sur copie idempotent. Aucun rattrapage massif.
- Validation finale : 67 tests réussis en 9,68 s, aucun accès SQLite interdit après la sonde et empreinte réelle stable pendant les tests.

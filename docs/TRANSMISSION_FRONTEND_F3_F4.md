# Transmission technique — suite de CloudSentinel

État au 14 décembre 2026. F1 et F2 constituent le socle validé. Ce document décrit des préparatifs. Aucune route F3 ou F4 n’est livrée et aucun développement supplémentaire n’est autorisé par la clôture.

## Reprise locale

1. Lire AGENTS.md, le [suivi](SUIVI_FRONTEND_F1_F2.md), l’[architecture](ARCHITECTURE_FRONTEND.md), le [design system](DESIGN_SYSTEM_CLOUDSENTINEL.md) et les [contrats](CONTRATS_FRONTEND_CLOUDSENTINEL.md).
2. Vérifier Git, les ports et les sondes publiques. Ne pas redémarrer un service déjà actif. Installer ou modifier une dépendance uniquement après accord. Le runtime Windows local, les bases et les captures ne sont pas livrés par Git.
3. Vérifier les réponses FastAPI et les permissions réelles avant de prévoir des écrans. Présenter le plan et attendre la demande de lancement du bloc. Ajouter les modèles dans dashboard/src/services/contracts.ts. Utiliser le client de services/api.ts et des clés de cache qui distinguent filtres et périmètres. Réutiliser la purge au changement de session.
4. Appliquer les contrôles de navigation et de route dans App.tsx. Un rôle sans droit ne doit déclencher aucune requête réservée. Contrôler aussi le refus direct par FastAPI sur base de test. Ne jamais exposer de secret au navigateur ou à une capture.

## F3 envisagé — ressources et posture Cloud

- Confirmer les vues, les limites de pagination, la provenance, le périmètre et les droits par endpoint. Distinguer le catalogue des sources, la disponibilité, la date de collecte et les données effectivement observées.
- Les actifs et les observations CSPM sont des unités différentes. Isoler les simulations des autres sources. Présenter les UNKNOWN séparément. Le taux utilise PASS / (PASS + FAIL) et reste indéterminé si le dénominateur est nul.
- Prévoir des tests de changement de périmètre, absence de données, refus et erreurs partielles. Ne pas lancer de collecte réelle depuis les essais.

## F4 envisagé — incidents et réponse

- Confirmer les droits de lecture et de mutation pour chaque action. Vérifier le cycle des statuts, le contrôle de concurrence et les règles d’approbation avant de prévoir une commande.
- Préserver la séparation demandeur/approbateur, ne pas rejouer une mutation en échec automatiquement et relire la ressource après conflit. Distinguer délais nuls et mesures sans population éligible.
- Limiter les essais à des instances isolées, sans action réelle sur un agent. Vérifier les refus, la révocation en cours de parcours et la visibilité selon les rôles.

## Critères de passage

Rejouer les suites existantes et les tests spécifiques du bloc. Comparer les cinq résolutions du suivi. Vérifier la navigation clavier, la réduction des animations, la lisibilité des erreurs et la purge des données. Conserver les captures datées hors Git, consigner les résultats exécutés, vérifier la base avant et après et présenter les différences. Ne pas étendre les droits, modifier le backend ou publier sans autorisation.

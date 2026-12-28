# Suivi du bloc 3

## Phases terminées

- Audit préalable depuis `0996bbc` et 67 tests de référence. Modèle STRIDE, analyse OWASP et critères de traçabilité consignés.
- Authentification, rôles et protection des routes. Choix : scrypt standard, jetons opaques à empreinte SHA-256 et révocation en SQLite, sans dépendance installée.
- TLS strict, politique d'exception de laboratoire, secret d'application inutile avec une session opaque, fichier d'exemple, quotas, CORS restrictif, erreurs filtrées, audit et journal HTTP.
- Rétention transactionnelle par lot, dry-run et activation explicite. Readiness et synthèse d'ingestion protégée.
- Migration v3 préparée, répétée deux fois sur une copie cohérente du laboratoire. Le démarrage v2 n'a pas promu le schéma. Le compte de test n'existe que sur la copie.
- Validation finale : 90 tests en 21,85 s, 0 refus SQLite durant la suite, 0 échec, 0 ignoré. Syntaxe valide sur 32 fichiers. Suites dédiées : 23 sécurité en 16,34 s, 2 migration en 4,18 s, 67 de non-régression en 9,73 s. Sonde avant chaque suite et empreinte réelle stable.
- Documentation technique et académique, revue OWASP, analyse STRIDE, 14 diagrammes Mermaid sources et preuves dans reports/block3/.

## Périmètre Git proposé

Les fichiers modifiés sont `.gitignore`, les trois routeurs métier, la configuration, le point d'entrée, les clients Wazuh, les deux ponts de version SQLite et le montage des tests API. Les nouveaux fichiers concernent la configuration d'exemple, les routes de sécurité, les primitives de sécurité, les permissions, le middleware, les comptes, les opérations, la migration, les tests et les deux documents. La liste **exacte** se trouve dans `reports/block3/git_summary.txt`. Les bases, sauvegardes, `.env` réel, rapport PFA et preuves locales restent hors proposition.

Message proposé : `feat(security): sécuriser l’API, les sessions et les accès Wazuh`.

## Conditions restantes

- Obtenir l'autorisation explicite pour la migration v3 du laboratoire, après nouvelle sauvegarde et audit préalable. Initialiser le premier administrateur seulement après autorisation.
- Résoudre le nom de l’Indexer et configurer sa CA. Pour le Manager, vérifier la provenance de l'ancre publique dédiée et utiliser un nom conforme à son SAN. Corriger la configuration réelle seulement sur autorisation. La readiness stricte est 503 avec les paramètres locaux actuels.
- Ne pas exposer l'API publique avant déploiement HTTPS et revue des proxys et quotas. Aucun commit, push, purge réelle ou début du bloc 4.

## Activation partielle du 11 décembre 2026

- Sauvegarde SQLite v2 cohérente, restauration éprouvée, migration v3 répétée sur copie puis appliquée au laboratoire. Les lignes métier, le checkpoint et le balayage de révision 2 ont été conservés.
- Manager configuré en TLS strict sur localhost avec son seul certificat public, comparé au fichier public du conteneur. Authentification, statut et agents vérifiés. Indexer strict validé en requête de diagnostic avec CA et SAN. La résolution normale du nom par Ubuntu reste bloquante.
- Six paramètres TLS modifiés. Sauvegarde .env hors Git avec accès Windows restreint. Aucune autre variable n'a changé.
- Sur la base réelle, le backend local a donné santé 200, readiness 503, Swagger/OpenAPI 404 et routes privées 401 en accès anonyme. Les rôles ont été exercés sur une copie temporaire.
- Le dry-run et les routes Manager authentifiées ont réussi sur une copie. Les alertes et la readiness restent bloquées par la résolution Indexer dans le backend. Suite finale après migration : 90 réussis en 24,17 s, zéro accès interdit et SHA-256 réel stable.
- Les anciennes conditions de migration sont levées. Restent l'initialisation interactive du compte réel, la résolution de wazuh.indexer, la readiness, la validation authentifiée, le dry-run réel et l'ingestion bornée. Le commit et le bloc 4 restent en attente.

## Reprise après le bootstrap manuel

- Compte réel `admin` vérifié en lecture : actif, rôle `admin`, format `scrypt-v1` confirmé sans lire l'empreinte. SQLite v3 intègre, révision du balayage 2 et checkpoint conservés.
- Le port Indexer local et son certificat vérifié par la CA correspondent au nom `wazuh.indexer`. Le résolveur Ubuntu ne trouve pas encore ce nom. Aucun conflit dans le fichier hosts ; l'ajout exige un sudo interactif. WSL peut régénérer le fichier au redémarrage.
- Script sécurisé de validation préparé sous `reports/block3/evidence/`. L'utilisateur doit exécuter la commande système limitée puis le script interactif pour la readiness, le dry-run et l'unique page réelle sous réserve des contrôles.
- Suite relancée : 90 réussis en 21,81 s et aucune connexion SQLite interdite. SHA-256 identique avant et après. Le lot Git autorisé reste exactement de 22 fichiers et n'a pas été indexé.


## Validation opérationnelle finale

- Résolution de `wazuh.indexer` vers la boucle locale Ubuntu, TLS strict réussi sur les deux services Wazuh, liveness et readiness confirmées à 200.
- Connexion réelle et routes protégées à 200. Accès anonyme 401, OpenAPI 404, déconnexion 204 et jeton révoqué refusé.
- Dry-run sans suppression et sans élément admissible. Une page réelle confirmée, un événement, aucune détection. Rejeu sur copie : un événement déjà traité et zéro nouvelle détection.
- Révision SQLite 3 et checkpoint `2026-11-30T00:11:23.120000+00:00`, avec les 55 détections et 55 liens conservés. L'entrée hosts peut être régénérée au redémarrage de WSL.
- Périmètre Git : les 22 fichiers approuvés uniquement. Aucun changement du rapport PFA, aucune purge, aucun push ni début du bloc 4.


Suite finale post-ingestion : 90 réussis en 29,60 s, aucun accès SQLite interdit. Syntaxe Python contrôlée, intégrité SQLite vérifiée et SHA-256 réel stable pendant les tests.

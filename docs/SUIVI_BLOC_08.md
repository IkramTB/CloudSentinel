# Suivi du bloc 8

SQLite v7 est active depuis le 12 décembre 2026. La sauvegarde v6 a été restaurée et la migration répétée sur copie. Les 25 tables historiques sont préservées. La preuve administrateur et la révocation du jeton conditionnent le commit final.

La preuve administrateur et la révocation sont validées, avec zéro session résiduelle. Les trois conteneurs Wazuh existants ont redémarré le 12 décembre 2026 après un échec antérieur de montages Docker Desktop. Le Manager et l'Indexer répondent en TLS strict. Le Dashboard répond 302 en HTTPS vérifié. La liveness et la readiness répondent 200.

Le bloc 8 qualifie un simulateur loopback dans un venv dédié, ajoute les indicateurs SOC sans migration et compare des variantes de détection hors production. Les contraintes sont une base réelle en lecture seule, les tests protégés, la conservation des scores et la séparation des preuves synthétiques et opérationnelles.

Référence : 110 tests en 54,53 s. SHA-256 avant/après : f451a3d452033fa26c8271617e1e9b31300cb167c4286a4da5abf1dc01fa0744. LocalStack reste arrêté. L'audit Prowler exige une voie réseau prouvée sans accès public.

Les séries MITRE, ventilations CSPM et métriques d'incidents sont implémentées. La campagne HTTP courte a atteint 100 000 lignes synthétiques, 20 requêtes concurrentes et zéro erreur. L'index v7 a été testé sur copie uniquement. Les deux expériences historiques sont reproduites, et le moteur existant reste la politique opérationnelle. Les contrats hors ligne recensent 69 opérations sur 65 chemins.

La suite finale conservée compte 115 tests réussis, zéro échec et zéro ignoré. Le contrôle de reprise retrouve la même empreinte SQLite et le périmètre Git préparé. Moto 5.2.2, boto3 1.42.0 et botocore 1.41.6 sont présents dans le venv dédié. Le relevé complet se trouve dans reports/block8/evidence/moto-freeze.txt. Le module moto.server est utilisé car le lanceur moto_server est absent.

Qualification Moto terminée. IAM, S3 et EC2 ont fourni sept actifs via le vrai pipeline de collecte de l'application. Le scénario a vérifié le rejeu, l'historique et la posture sur base temporaire. Le chiffrement S3 est partiellement observable, CloudTrail LookupEvents renvoie 500 et une métrique CloudWatch simulée est disponible. Le scénario IAM synthétique distinct a abouti à un export d'incident et zéro action externe. Prowler reste à qualifier sur ressources.

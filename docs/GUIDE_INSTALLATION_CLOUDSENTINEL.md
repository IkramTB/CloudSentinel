# Installation et exploitation du laboratoire

Prévoir Windows 11, Ubuntu WSL2, Docker Desktop avec moteur Linux, Python 3.12 et le projet monté sous /mnt/d/CloudSentinel. Vérifier les trois services Wazuh et la résolution de wazuh.indexer avant le backend. Le Manager et l'Indexer doivent présenter un certificat vérifiable pour leur nom d'hôte. Conserver les CA et la configuration d'authentification dans les emplacements privés du laboratoire. Le fichier backend/.env et les sauvegardes ne doivent pas intégrer Git.

## Backend sur une nouvelle copie de laboratoire

1. Dans backend, créer un venv dédié si nécessaire avec python3 -m venv .venv. Installer les versions de requirements.txt après autorisation d'installation. Vérifier avec ./.venv/bin/python -m pip check.
2. Configurer les URL HTTPS du Manager et de l'Indexer, leur compte de lecture et leurs CA à partir des paramètres de app/core/config.py. Préserver le profil production et TLS strict. Procéder à un contrôle des ports de loopback.
3. Initialiser la base de la copie via le démarrage du backend ou via app.services.database.initialize_database. Pour une base historique, appliquer uniquement la chaîne prévue par sa version et vérifier chaque étape. Les migrations explicites cloud_schema, advanced_schema, incident_schema et analytics_schema suivent l'ordre v3 → v4 → v5 → v6 → v7. Passer --database avec le chemin de la copie. Le laboratoire a activé v7 le 12 décembre 2026 après restauration et contrôle sur copie.
4. Créer le premier administrateur sur la copie avec la procédure interactive autorisée du bloc 3. Ne jamais entrer les mots de passe dans une commande, un journal ou une preuve. Vérifier /health/live et /health/ready.
5. Lancer ./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000. Tester à partir de WSL avec ./.venv/bin/python -m pytest -q et le garde-fou décrit dans les preuves.
6. Pour les contrats, exporter app.openapi() hors ligne. En production locale, les endpoints de documentation restent désactivés. Swagger de développement s'active seulement dans le profil développement sur un serveur isolé.

## Sauvegarde et reprise

Suspendre les écritures, identifier le processus propriétaire, réaliser une sauvegarde SQLite via l'API backup, puis calculer une empreinte et vérifier integrity_check et foreign_key_check. Tester une restauration isolée et comparer le contenu métier, les compteurs, comptes, checkpoint et balayage avant promotion. Protéger les sauvegardes et paramètres au niveau du système. Aucun script du bloc 8 ne restaure ou ne migre la base réelle.

## Cloud simulé et Prowler

Moto Server 5.2.2 est prévu dans un venv séparé. Installer depuis PyPI officiel `moto[server]==5.2.2` et `boto3==1.42.0` uniquement si autorisé. Le laboratoire utilise 127.0.0.1:4566, une région de test et des identifiants fictifs. Ne lancer qu'un simulateur sur ce port. L'adaptateur qualifie le type de serveur par une lecture de son endpoint spécifique. La qualification et l'expérimentation se font sur une base temporaire. L'image Prowler existante peut être diagnostiquée hors réseau. Pour auditer des ressources simulées, un chemin réseau isolé des endpoints AWS publics est un prérequis. L'importateur JSON ASFF accepte les rapports versionnés et contrôlés.

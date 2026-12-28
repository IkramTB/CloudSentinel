# CloudSentinel — Recette fonctionnelle et soutenance

**26 décembre 2026 · Windows 11, Ubuntu 24.04 sous WSL2, Docker Desktop · master à 6d12373**

**Décision** — Recette concluante sur les parcours adaptés, sous réserve des limites indiquées. La démo doit rester locale et isolée. Le taux de conformité ne mesure pas la détection des menaces. Les captures et bases de recette sont privées.

## 1. État des services

| Composant | Avant | Après | Portée de la vérification |
|---|---|---|---|
| WSL2 et Docker | Ubuntu-24.04 et docker-desktop en cours, trois conteneurs Wazuh Up | Trois conteneurs toujours Up | Aucun démarrage, redéploiement ou changement de configuration |
| Manager et agent | Manager 55000 en écoute, WazuhSvc Running, CloudSentinel-Windows 001 Active | Running et Active | Service Windows et agent_control côté Manager |
| Indexer et Filebeat | 9200 en écoute, TLS 1.2 et test de sortie OK | TLS 1.2 et sortie OK | Filebeat test output et lecture Indexer. Le test de sortie seul ne prouve pas le transfert d’un événement donné |
| Wazuh Dashboard | HTTPS 443, 302 | 302 | Certificat vérifié avec la CA du laboratoire. Redirection, pas de session administrateur |
| FastAPI | 8001, live et ready 200 | 200 et 200 | ready consulte la base et les clients Manager et Indexer, avec cache court |
| Swagger | /docs et /openapi.json 200 | 200 et 200 | Accès HTTP en développement |
| React principal | 127.0.0.1:5173 et localhost:5173 HTTP 200, proxy /health/ready 200 | 200 et proxy 200 | Interface principale sondée sans authentification |
| Moto | 4566, /moto-api/ 200 | 200 | IAM et EC2 lisibles, S3 partiel |
| Playwright | 15173 et 18081 libres | Libres | Vite isolé et FastAPI WSL lancés par la suite uniquement |
| SQLite | Schéma 7, intégrité OK | Intégrité OK | Mode ro et query_only, base principale et fichiers behavior, cspm et ti |

Le processus Node 15920 a démarré le 25/12 à 20 h 06, avant la sonde précédente. Vite écoute uniquement sur 127.0.0.1. Le test IPv6 sur ::1 n’a pas abouti. La sonde IPv4 précédente de 1,5 s avait également expiré. Aucune preuve ne permet de l’attribuer à IPv6 ou à un arrêt du serveur. Utiliser explicitement [le frontend IPv4](http://127.0.0.1:5173/) et vérifier [la disponibilité par le proxy](http://127.0.0.1:5173/health/ready) avec un délai suffisant avant de décider d’un démarrage.

## 2. Protocole et preuves

Le navigateur Chrome piloté par Playwright passe par Vite 15173, puis FastAPI 18081. Le profil utilise le mécanisme de sauvegarde SQLite du dépôt depuis la base principale ouverte en lecture seule. Les comptes éphémères, imports, décisions et journaux sont créés dans des copies distinctes. Les copies contiennent des données sensibles et doivent rester hors Git et hors projection. Le courriel et la remédiation Moto sont désactivés dans ces processus. Aucune purge, aucune actualisation de flux CTI et aucune nouvelle exposition S3 demandées.

- Les originaux de la configuration et des scripts ont été sauvegardés avec comparaison SHA-256 sous [original](../reports/finalisation-recette-2612/original/). Les variantes de travail sont dans dashboard/.artifacts/recette-2612 et ses variantes -2, -3 et -4, puis -5. La variante -2 est intermédiaire. Le serveur isolé conserve ses copies sur D. Le script applicatif et les tests du dépôt sont inchangés.
- Des hypothèses figées rendaient la recette historique incompatible avec les données actuelles. La lecture préalable donne 1 945 détections, 28 actifs dont 4 IAM, 4 S3, 20 EC2, 32 PASS, 23 FAIL et 2 UNKNOWN. Les variantes vérifient le total SOC, le rendu arrondi 58,2 %, les tailles des premières pages limitées à dix et neuf playbooks. Elles exigent le statut partiel S3 au lieu de masquer le défaut. La prévisualisation de la rétention est conservée, l’exécution de la purge est exclue.
- **Premier passage** du profil f5_f6 adapté, 12 réussites, 2 échecs et 3 non exécutés en 4,2 min. F3 trouvait une option cachée « Indéterminé » avant la jauge. F5 ne trouvait pas le compte lab-review sur la première page. Ces deux problèmes concernent les scripts de recette. Les erreurs initiales sont conservées localement dans pw-1.
- **Deuxième passage**, 3 réussites en 2,0 min. Rejeu F3 avec la jauge visible et sélection de lab-soc-8 par identité, portfolio F6 avec une détection d’authentification existante dans la copie, puis parcours supplémentaire Indexer, IOC, audit Moto et journal. Aucun remplacement d’une observation historique pour le portfolio.
- **Troisième passage**, 3 réussites et un échec en 2,3 min. Le répertoire paginé a permis de retrouver le compte créé. La vérification du message de purge restait présente alors que son exécution avait été exclue. Accès directs analyste et observateur, changement du mot de passe et révocation validés.
- **Quatrième passage**, administration réussie en 40,8 s après remplacement de cette attente par la confirmation de prévisualisation et le contrôle de l’absence de retention.applied.
- **Bilan sans doublons** — 17 parcours distincts du profil adapté f5_f6 validés au fil des passages, un portfolio F6 et un parcours supplémentaire, soit 19 scénarios distincts réussis sur quatre lancements. Ces résultats ne certifient pas une exécution inchangée des scripts historiques. Le test de style de remplissage automatique utilise Chrome et Edge. La navigation complète s’effectue sous Chrome.
- **Backend ciblé**, 50 tests passés en 53,05 s sous WSL, SQLite temporaire, capture en mémoire. Ingestion, corrélation, TI, parcours d’authentification et IOC, indisponibilité SMTP simulée, audit et remédiation sur doubles. Les [197 tests backend et 85 tests frontend, TypeScript et build](RAPPORT_VALIDATION_TECHNIQUE.md) relèvent de la finalisation précédente.

## 3. Mesures et contrôles

| Parcours | Source | Résultat | Nature de la mesure |
|---|---|---|---|
| Authentification et SOC | React et FastAPI sur copie | Trois rôles, refus d’identifiants invalides, accès directs et révocation contrôlés | 3 014 ms de l’entrée dans le parcours de connexion à la vérification du SOC sur le quatrième passage. Mesure navigateur unique |
| Analyse | Données historiques de la copie | Navigation SOC, graphiques, détections, détail, MITRE, mobile et tablette | Temps de détection non mesuré |
| Ingestion | Indexer réel du laboratoire, une page de 25 | HTTP 200, 19 nouveaux événements traités, 0 invalide, 0 erreur, 3 détections CS-FIM-002 à 48,5/100 | 435 ms entre envoi Playwright de la requête API et réponse. Ni délai événement–alerte ni débit soutenu |
| Persistance | Copie cs-ui-k45mw57i | 12 613 à 12 632 événements inscrits, 1 945 à 1 948 détections. Journal ingestion.success | Relecture SQLite séparée |
| Corrélation | 4625 synthétiques via FakeIndexer | Cinq événements, un incident après deux appels et indisponibilité SMTP simulée. Quatre événements sous le seuil dans le test de corrélation | Tests isolés, temps propre non mesuré |
| TI | Indicateurs locaux de la copie après ingestion | 39 indicateurs retournés et registre React visible, événement ti.read. Aucun verdict de malveillance déduit | Pas de requête de réputation externe |
| Collecte Cloud | Moto local | IAM ok, S3 partial, EC2 ok, aucun changement d’actif remonté par les trois collectes | Parcours F3 complet avec imports et MAD en 52,1 s |
| Imports | CloudTrail et Prowler synthétiques | 9 événements et 1 constat à la première importation, 0 ajout au rejeu | Deux imports par format |
| Évaluation | Événement PutBucketPolicy synthétique | Référence de huit fenêtres contrôlée, détection enregistrée, score 66,5 | Une signature est possible. Ne pas attribuer ce résultat à MAD seul |
| Audit CSPM | Lot Moto courant | 24 PASS, 17 FAIL, 2 UNKNOWN. 24/41 = 58,54 %, 43 constats et aucune nouvelle non-conformité. Historique relu | 34 452 ms du clic à la lecture du résultat, audit partiel |
| Incident et SOAR | Dossier FIM sur copie | Conflit de version, refus de l’autoapprobation, approbation distincte, simulation, refus de rejeu et export JSON | Parcours navigateur |
| Portfolio F6 | Cinq dossiers de recette | auth-failures, windows-registry, security-group, bucket-exposure et iam-change. Cinq exécutions relues, décideurs distincts et zéro action externe | Simulations seulement |
| Administration | Comptes locaux de test | Création, conflit, changement de rôle, désactivation, révocation, audit, prévisualisation et exports CSV/JSON validés | Aucune purge |

**Portée du CSPM.** La valeur globale initiale de 58,18 % représente 32/55 résultats connus sur 57 constats. L’audit ponctuel à 58,54 % couvre le lot Moto retourné pendant cette recette. Les populations diffèrent. L’erreur get_bucket_encryption_unavailable demeure visible. La lecture du 26/12 lors de la finalisation avait trouvé une configuration de chiffrement introuvable. Impossible de conclure que les objets sont en clair.

**Trois playbooks du cahier des charges.** La lecture de la base principale confirme CS-AUTH-001 n° 1932, cinq occurrences et score 79,5. Le parcours auth-failures est aussi simulé en F6. Le workflow ioc-review est rejoué par test API sur indicateur synthétique. La remédiation s3-lab-remediation est une preuve Moto historique, SUCCEEDED, deux actions, incident clos. Les tests de panne utilisent des doubles. Aucun nouvel appel de remédiation. Voir [le dossier SOAR](../reports/soar/VALIDATION_TROIS_PLAYBOOKS.md).

## 4. Captures authentiques

Les [31 PNG et leurs empreintes](../reports/finalisation-recette-2612/captures.csv) proviennent de la recette Playwright. Le registre TI est masqué sur sa capture. Les autres vues doivent être relues avant projection ou partage. Les exemples de panne et de refus sont intentionnels.

[Connexion](../reports/finalisation-recette-2612/run1/cloture_pfa/e2e/f5_f6/captures/fig_ui01_login.png) · [SOC](../reports/finalisation-recette-2612/run1/cloture_pfa/e2e/f5_f6/captures/fig_ui02_soc_overview.png) · [MITRE](../reports/finalisation-recette-2612/run1/cloture_pfa/e2e/f5_f6/captures/fig_ui06_mitre_attack.png) · [Posture initiale](../reports/finalisation-recette-2612/run1/cloture_pfa/e2e/operations/captures/fig_f3_08_cloud_posture.png) · [Audit Moto](../reports/finalisation-recette-2612/run2/audit.png) · [TI](../reports/finalisation-recette-2612/run2/ti.png) · [Simulation FIM](../reports/finalisation-recette-2612/run1/cloture_pfa/e2e/operations/captures/fig_f4_11_soar_simulation.png) · [Journal](../reports/finalisation-recette-2612/run2/journal.png)

## 5. Mise en route et arrêt

Consulter le [guide existant](GUIDE_DEMARRAGE_GLOBAL.md) pour les prérequis. Les commandes ci-dessous sont destinées à l’opérateur. Les services déjà disponibles n’ont pas été relancés pendant cette recette.

1. Dans PowerShell à la racine D:\CloudSentinel, relever les espaces libres, les processus en écoute, l’agent et les trois conteneurs. Alerte sous 30 Gio sur D, arrêt de la validation sous 20 Gio. Conserver la marge de sécurité sur C. Ne pas redémarrer un service qui répond.
2. En cas d’arrêt, ouvrir Docker Desktop et contrôler la pile existante. Avec autorisation seulement, utiliser la procédure de démarrage du guide, sans création ni reconstruction. Sous WSL, vérifier les noms TLS et les sondes. Si le backend est absent et son démarrage autorisé, le lanceur existant depuis backend est `bash start-local.sh --development`. Il peut démarrer des conteneurs Wazuh déjà créés. Ne pas l’utiliser pour une simple sonde.
3. Pour React principal si 5173 est libre, dans dashboard sous PowerShell, mettre `$env:Path="$PWD\.tools\node;$env:Path"`, puis `$env:CS_API_PORT='8001'` et `npm.cmd run dev`. Ouvrir 127.0.0.1, sans connecter le jury à la base principale. Si Moto est absent, utiliser les captures de l’audit au lieu de recréer les ressources.
4. **Démonstration isolée**. Le mécanisme [demo/lab.py](../dashboard/demo/lab.py) crée un schéma séparé et importe les observations Moto par lecture seule. Le test local --check a confirmé trois comptes, une détection synthétique FIM, 28 actifs, 102 observations historiques, deux incidents, deux approbations et une simulation. L’ancien jeu de huit actifs du guide de décembre n’est plus représentatif. Le mode interactif requiert trois secrets distincts saisis hors projection. Il n’a pas été lancé avec les identifiants de l’utilisateur.
5. Pour conserver les fichiers temporaires sur D, utiliser la copie locale check-demo.py validée, qui conserve le dossier créé au lieu de l’effacer. Depuis Ubuntu, après vérification des ports libres et de l’espace, exécuter le bloc ci-dessous. Pour le serveur de démonstration, répéter la dernière commande sans --check dans un terminal interactif. Le profil interdit l’ingestion, les collectes et l’audit actifs. Présenter les preuves associées au lieu d’affaiblir ces restrictions.

```bash
cd /mnt/d/CloudSentinel/dashboard
export TMPDIR=/mnt/d/CloudSentinel/reports/finalisation-recette-2612
export PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false
export SOAR_EMAIL=0 CLOUDSENTINEL_SOAR_MOTO=0
../backend/.venv/bin/python -B "$TMPDIR/check-demo.py" --check
```

Dans un second terminal PowerShell à la racine du projet, utiliser les outils installés et la commande du dépôt. Le script vérifie /demo-health avant le lancement.

```powershell
$env:TEMP='D:\CloudSentinel\reports\finalisation-recette-2612'
$env:TMP=$env:TEMP
$env:npm_config_cache="$env:TEMP\npm"
$env:npm_config_offline='true'
pwsh.exe -File dashboard/demo/start.ps1 -Mode ui
```

Ouvrir [la démo](http://127.0.0.1:15174/) et vérifier son bandeau. Utiliser deux profils de navigateur séparés pour l’analyste et l’administrateur. À la fin, se déconnecter, puis Ctrl+C uniquement dans les deux terminaux dédiés. Vérifier que 15174 et 18181 sont libres. Ne pas arrêter les processus préexistants. Playwright utilise d’autres ports et arrête ses propres processus en fin de campagne.

## 6. Déroulé chronométré de 15 minutes

| Temps | Geste ou support | Ce que le jury doit pouvoir vérifier |
|---|---|---|
| 00:00–01:30 | Montrer le diagramme de flux et le bandeau isolé | Agent Windows → Manager → Filebeat → Indexer → FastAPI → SQLite → React. Moto fournit l’inventaire Cloud séparément |
| 01:30–03:00 | Montrer WazuhSvc puis la ligne de l’agent 001 dans agent_control -l | Agent réel du laboratoire actif. Aucune action sur une machine externe |
| 03:00–04:30 | Exécuter le rejeu borné ci-dessous. Expliquer la création de cinq événements 4625 dans FakeIndexer | Génération synthétique en mémoire. Aucun échec de connexion réel provoqué |
| 04:30–06:00 | Expliquer le seuil, le second passage, puis la lecture réelle distincte du lot Indexer | Le rejeu vérifie la déduplication. Le lot réel a produit trois détections FIM et ne provient pas du rejeu |
| 06:00–08:00 | Ouvrir le SOC de démonstration, puis la détection FIM et le dossier en attente | Jeu de démonstration synthétique distinct. Montrer preuve, investigation, priorité et chronologie. Utiliser les captures pour la TI |
| 08:00–10:00 | Montrer les actifs, le filtre FAIL et la capture audit.png | Différencier les 43 contrôles Moto audités des 57 constats globaux. Expliquer UNKNOWN |
| 10:00–13:30 | Montrer une approbation distincte et une simulation windows-registry dans la démo, puis comparer les trois playbooks du cahier des charges | auth-failures et ioc-review sont simulés. S3 est une remédiation Moto historique. Ne jamais relancer la correction |
| 13:30–15:00 | Présenter les mesures, les limitations et la matrice | Aucun taux d’efficacité en production revendiqué. Garder les captures en secours si un service est indisponible |

Rejeu contrôlé dans un autre terminal WSL. Créer un espace inédit, sans réutiliser un basetemp précédent. Cette commande cible le test exécuté avec succès dans la suite de 50 cas. Elle ne crée pas d’événement sur le poste Windows. En cas d’indisponibilité, présenter le résultat conservé et annoncer qu’il s’agit d’une preuve historique.

```bash
cd /mnt/d/CloudSentinel/backend
work=$(mktemp -d /mnt/d/CloudSentinel/reports/finalisation-demo-XXXXXXXX) || exit 1
TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest \
  -p no:cacheprovider --capture=sys --show-capture=no --basetemp="$work/tests" -q \
  tests/test_soar.py::test_ingestion_endpoint_and_smtp_outage
```

## 7. Huit livrables

| Livrable | État | Preuve ou action restante |
|---|---|---|
| 1. Cahier des charges et état de l’art | À relire | Valider la bibliographie et la portée avec l’encadrant |
| 2. Dossier d’architecture | Partiel | Flux décrits, rapprochement final UML et déploiement à faire |
| 3. IaC et Git | Validé sur Moto lors de la finalisation | [Ansible](VALIDATION_IAC_ANSIBLE.md), sept ressources principales. Aucun redéploiement |
| 4. Supervision | Opérationnelle dans le périmètre testé | Agent, Filebeat, Indexer, API, React, ingestion isolée. Pas de test d’une nouvelle alerte Windows de bout en bout |
| 5. Quinze règles | Validation antérieure documentée | [Matrice MITRE](MATRICE_MITRE_CLOUD.md), couverture non exhaustive |
| 6. Rapport de tests | Disponible | [Campagnes](RAPPORT_VALIDATION_TECHNIQUE.md) et section 3, aucune latence complète mesurée |
| 7. Trois playbooks | Validés selon leur périmètre | Simulations et preuve S3 historique distinguées |
| 8. Rapport, présentation et démonstration | Partiel | Répéter avec les présentateurs, relire les captures, finaliser le mémoire et les diapositives |

Aucune infrastructure AWS réelle, aucun Kubernetes ou RDS, aucun déploiement de production. Le débit de détection, la sensibilité et les faux positifs en production ne sont pas évalués. Les anciens scripts Playwright conservent leurs assertions historiques et l’action de purge. Ne pas les exécuter directement sur les données de démonstration. Pour un futur rejeu complet, créer de nouveaux chemins privés, revérifier l’inventaire et les quotas, puis reprendre les variantes isolées. Les copies contiennent des données d’authentification dérivées et ne doivent pas être publiées.

## 8. Clôture et stockage

| Volume | Avant en Gio | Après contrôles en Gio | Variation libre observée |
|---|---:|---:|---:|
| C | 15,268 | 15,255 | −13,3 Mio |
| D | 32,766 | 32,689 | −78,8 Mio |

Mesures shutil.disk_usage arrondies avant rédaction finale. Les variations incluent les autres processus. Le répertoire de recette représentait 70 586 550 octets après la fermeture des navigateurs, les variantes 317 961 octets. Les dossiers temporaires de navigation sont gérés par Playwright. Aucun nettoyage manuel des preuves ni des copies. Les six copies SQLite conservées passent le contrôle d’intégrité. Le nombre de lignes sur la base principale est resté identique entre les relevés pour les détections (1 945), actifs (28), observations (102), incidents (7), exécutions (3), événements d’ingestion (12 613) et journal (381). Cette comparaison ne constitue pas une vérification bit à bit. Un ancien événement ti.DROP.started était déjà présent avant les contrôles et n’a pas été dupliqué.

**Git.** Les six commits locaux vérifiés sont 454dac8, 3179125, be0cfee, ddfd7d2, cdc3d2d et 6d12373. Index vide. Les trois changements historiques demeurent dans dashboard/tests/office.ts (+34), docs/BLOC_03_SECURISATION_BACKEND.md (+10) et reports/cloture_pfa/BILAN_FINAL.md (+11). Ce rapport est nouveau et non indexé. Les preuves locales et variantes de recette sont ignorées par Git. Aucun commit, push, changement Docker, installation ou redémarrage de la pile principale.

**Avant la soutenance.** Répéter une fois le démarrage interactif des deux terminaux de démo avec les présentateurs. Le contrôle --check et la navigation Playwright sur les ports de recette sont validés séparément. Garder les preuves locales disponibles sans distribuer les bases, profils ou traces de test.

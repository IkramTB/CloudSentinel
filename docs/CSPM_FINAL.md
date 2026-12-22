# CloudSentinel · audit continu de posture Cloud

## Architecture

```mermaid
flowchart LR
 A[Administrateur] -->|Session et permissions| B[FastAPI]
 T[Planificateur 15 s] --> L[Verrou local SQLite]
 B --> L
 L --> C[Collecteur Moto loopback]
 C --> IAM[IAM]
 C --> S[S3]
 C --> E[EC2 et EBS]
 IAM --> N[Normalisation et contrôles]
 S --> N
 E --> N
 N --> D[Transaction SQLite]
 D --> H[Historique et inventaire]
 D --> I[Incident critique et chronologie]
 I --> R[Notifications et playbooks simulés]
 H --> V[SOC et Cloud Posture]
 R --> V
```

Le moteur réutilise les collecteurs et tables Cloud, les sessions, la chronologie SOAR et les notifications internes. L’audit complet vise uniquement Moto sur 127.0.0.1:4566, compte de laboratoire 000000000000, région us-east-1. Vérification de l’identité du simulateur avant collecte, identifiants de test explicites, proxy désactivé et destination contrôlée avant envoi. Aucun appel AWS réel. Les commandes de modification des ressources n’existent que dans le scénario de validation qui démarre sa propre instance Moto éphémère. Un port déjà utilisé bloque ce scénario.

## Couverture et interprétation

| Contrôles | Éléments vérifiés | Limite |
|---|---|---|
| CS-CSPM-IAM-01 et 02 | MFA utilisateur et clé active de plus de 90 jours | Pas d’inférence d’un accès console. Aucune valeur de clé conservée |
| CS-CSPM-IAM-03 | Politique locale dont une déclaration Allow inconditionnelle vise simultanément toutes les actions et ressources | Analyse de la version par défaut, sans calcul des permissions effectives, SCP, frontières ni politiques inline |
| CS-CSPM-S3-01 et 02 | Politique classée publique et quatre protections Public Access Block | Portée bucket, sans décision sur les protections de compte |
| CS-CSPM-S3-03 à 05 | Chiffrement reconnu, versionnement et journalisation d’accès | Une réponse manquante ne prouve pas l’absence de chiffrement |
| CS-CSPM-EC2-01 et 02 | SSH ou RDP autorisé depuis un réseau IPv4 ou IPv6 /0, TCP ou tous protocoles | Une règle permissive ne prouve pas que la machine est joignable |
| CS-CSPM-EC2-03 et 04 | Chiffrement EBS et IPv4 publique d’instance | Les routes et ACL ne sont pas évaluées intégralement |

Les groupes et rôles IAM restent inventoriés. Les règles réseau sont comparées par empreinte. Le contrôle vise les ports d’administration, sans scan actif. Les imports antérieurs restent consultables. Le profil de laboratoire étend les contrôles S3, y compris lorsque les preuves manquent.

PASS indique la satisfaction du contrôle précis. FAIL indique une non-conformité observée. UNKNOWN couvre une preuve manquante ou inexploitable. Une collecte impossible au niveau service ne crée pas d’actifs fictifs. Un score sur collecte partielle ne concerne que les observations disponibles. Conformité = 100 × PASS / (PASS + FAIL), indéterminée si le dénominateur est nul. Le panneau Moto montre le résultat de chaque passage. Le tableau global conserve la dernière observation connue par périmètre, ressource et contrôle. Une absence dans un lot borné ne constitue pas une suppression.

## Activité

```mermaid
flowchart TD
 A{Manuel ou échéance ?} --> B{Administrateur actif ?}
 B -->|Non| X[Refus et suspension du plan non autorisé]
 B -->|Oui| C{Verrou disponible ?}
 C -->|Non| Y[Conflit ou nouvelle vérification à la prochaine boucle]
 C -->|Oui| D[Collecter les trois services]
 D --> E[Classer PASS, FAIL, UNKNOWN et signaler les erreurs]
 E --> F[Comparer les états connus et les configurations]
 F --> G{Nouvel échec critique ?}
 G -->|Oui| H[Créer le dossier et lier la preuve]
 G -->|Non| J[Conserver la synthèse]
 H --> J
 J --> K[Valider la transaction, auditer et libérer]
```

Le premier FAIL connu ou un retour au FAIL après PASS ouvre un dossier pour les contrôles EC2-01, EC2-02, S3-01 et IAM-03. La priorité critique du dossier exprime une politique de revue, distincte de la sévérité brute du constat. Un état UNKNOWN ne réarme pas le déclencheur. Le dossier est ouvert au nom de l’administrateur ayant lancé ou planifié l’audit, avec la référence de preuve, le contrôle, la ressource et le périmètre. Aucun dossier ne confirme une attaque. Le retour à PASS ne clôt pas automatiquement l’investigation.

## Séquence de réponse

```mermaid
sequenceDiagram
 participant A as Administrateur
 participant C as Audit CSPM
 participant M as Moto
 participant D as SQLite
 participant S as SOAR
 A->>C: Déclenchement ou configuration
 C->>M: Lecture IAM, S3, EC2
 M-->>C: Preuves et indisponibilités
 C->>D: Comparaison et écriture des changements
 opt Nouveau FAIL critique
 C->>S: Création dans la même transaction
 S->>D: Chronologie et référence du constat
 end
 D-->>A: Résultats, historique et notification
 A->>S: Triage puis proposition
 S->>S: Décision d’un administrateur distinct
 S->>D: Vérifier version et preuve courante
 S-->>A: Simulation ou refus si preuve invalide
```

Les playbooks security-group et bucket-exposure sont réutilisés. iam-posture vise les politiques sans restriction. La proposition et la simulation exigent une preuve compatible, avec contrôle de version et approbation distincte. Aucun changement Cloud réel. Si la preuve initiale est remplacée, le dossier exige une nouvelle revue.

## Exploitation

- GET /api/cloud/audits pour administrateurs et analystes. POST /api/cloud/audits/run pour un administrateur, soumis au quota d’ingestion. POST /api/cloud/audits/schedule avec un entier minutes de 5 à 1 440 ou 0 pour désactiver.
- Plan désactivé par défaut. Le processus FastAPI doit fonctionner. La boucle vérifie les échéances toutes les 15 secondes, revalide le rôle et l’activité du compte avant collecte et écriture, puis calcule la prochaine échéance après la fin du passage périodique. Pas de rafale de rattrapage.
- Le verrou auxiliaire cloudsentinel.cspm.sqlite3 protège les passages et la collecte Moto unitaire. La planification et les 60 synthèses tournantes sont créées à la première écriture. Les actifs inchangés et statuts identiques ne sont pas réinsérés par l’audit. Les preuves historiques existantes et les changements effectifs sont conservés. Le plafond des synthèses ne plafonne pas la taille totale de SQLite.
- Les collectes unitaires et les imports restent des observations individuelles. Utiliser le bouton Auditer Moto de Cloud Posture pour le workflow de création automatique. Les opérations d’audit complet et les changements de plan sont journalisés. Le panneau d’audit est actualisé toutes les 30 secondes.
- Limite de dix éléments par famille demandée, 25 ressources par lot de service et 50 entrées par groupe. Les erreurs de lecture et troncatures signalées donnent un état partiel ou indisponible. La disponibilité actuelle ne se déduit pas d’une ancienne observation.

## Expérimentation

[Mesures des trois audits](../reports/cspm/metrics-1797968773059.json) · [Bureau](../reports/cspm/Posture-1797968773059.png) · [Mobile](../reports/cspm/Mobile-1797968773059.png) · [Inventaire](../reports/cspm/Inventory-1797968773059.png) · [Notification SOAR](../reports/cspm/Incidents-1797968773059.png)

| Passage Moto | PASS | FAIL | UNKNOWN | Taux | Nouveaux échecs | Incidents créés |
|---|---:|---:|---:|---:|---:|---:|
| Référence, SSH restreint | 9 | 1 | 1 | 90 % | 1 | 0 |
| SSH ouvert dans le simulateur et ajout d’un utilisateur sans MFA | 9 | 3 | 1 | 75 % | 2 | 1 |
| Répétition sans changement | 9 | 3 | 1 | 75 % | 0 | 0 |

Six ressources finales, une notification non lue. Le contrôle SSH passe de PASS à FAIL. La journalisation S3 est déjà en échec au départ. La classification de la politique S3 reste inconnue. Le contrôle MFA concerne un nouvel actif. Le dénominateur évolue donc de 10 à 12. Aucun résultat AWS de production n’est revendiqué.

Le labo a utilisé le serveur Moto 5.2.2 installé dans reports/block8/lab/.moto-venv. Le chargement à froid sur le disque monté a nécessité un préchauffage en lecture, avec délai étendu uniquement pour la préparation du laboratoire. Les captures ont été réalisées dans Chrome sur SQLite temporaire. Le bandeau de disponibilité SOC ne mesure pas l’état de Moto. La planification est désactivée sur les captures. L’échéance est avancée dans un test isolé pour valider le passage périodique sans attendre plusieurs minutes. Aucun essai de longue durée.

Depuis backend sous WSL :

```bash
export TMPDIR=/mnt/d/CloudSentinel/reports/cspm
.venv/bin/python -B -m pytest -q tests/test_posture_audit.py tests/test_cloud.py tests/test_cloud_advanced.py tests/test_incidents.py tests/test_soar.py
.venv/bin/python -B validate_cspm.py
```

Pour une démonstration interactive, depuis dashboard sous WSL avec le port 4566 libre :

```bash
TMPDIR=/mnt/d/CloudSentinel/reports/cspm PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false ../backend/.venv/bin/python -B demo/lab.py --cspm
```

Entrer les secrets de laboratoire demandés. Le serveur Moto temporaire est arrêté avant la consultation. Depuis dashboard sous PowerShell avec le Node du projet dans PATH :

```powershell
npm.cmd test -- tests/posture-audit.test.tsx tests/operations.test.tsx
npm.cmd run build
$env:CS_API_PORT='18181'
npm.cmd run dev -- --port 15174
```

Ouvrir http://127.0.0.1:15174, se connecter comme demo-admin et consulter Cloud Posture, le second audit, Cloud Assets puis Incidents Overview. Le mode de démonstration interdit les nouveaux audits et les changements de plan. Arrêter les deux terminaux avec Ctrl+C.

Tests ciblés réussis : 29 backend, 18 frontend, TypeScript et build. Les tests couvrent le refus concurrent, l’expiration des droits, les permissions insuffisantes, les transitions, la régression, le rollback et le refus de simulation sur preuve devenue inconnue.

## Vérification de sécurité préalable

Le 22 décembre 2026, deux événements login.success apparaissent à 20 h 26 min 08 s et 20 h 35 min 38 s locales. Au premier contrôle, quatre sessions actives du seul compte administrateur et aucune autre opération auditée depuis 20 h 26. Le dernier accès et l’expiration à 30 minutes sont cohérents avec le code de connexion. La table d’audit ne fournit pas d’adresse cliente pour attribuer ces opérations. FastAPI écoutait en boucle locale sous WSL. Ces éléments sont compatibles avec des mises à jour de session et ne prouvent ni l’origine des connexions ni une intrusion. Lecture seule, quick_check OK, 55 détections et zéro incident dans la base principale. Le SHA-256 du fichier principal est identique avant et après les essais CSPM. Aucune révocation ou restauration effectuée.

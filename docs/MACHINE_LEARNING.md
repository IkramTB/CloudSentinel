# CloudSentinel · détection comportementale IF-v1

## Architecture et périmètre

```mermaid
flowchart LR
  I[Indexer Wazuh] -->|Lecture TLS| P[POST administrateur audité]
  H[Archive Wazuh locale] -->|Rejeu isolé| A
  P --> A[Déduplication et fenêtres UTC]
  A --> T[70 % des heures actives]
  A --> V[Heures suivantes]
  T --> F[RobustScaler et Isolation Forest]
  F --> S[Score et seuil]
  V --> S
  S --> B[(SQLite ML dédiée)]
  B --> G[GET analyste ou admin]
  G --> R[React Behavioral Analytics]
```

Le moteur complète les règles et la méthode MAD. Aucun incident, blocage ou verdict d’attaque automatique. GET /api/detections/advanced/ml renvoie le dernier lot ou null dans run. POST au même chemin lit les 10 000 dernières alertes au maximum via le client Indexer existant. Les droits cloud_read et cloud_calibrate restent inchangés. Audit ml.started et ml.finished, lien par request_id, verrou par processus. Les réponses partielles de l’Indexer sont rejetées. Le mode démo refuse le POST.

Les lots sont conservés dans cloudsentinel.behavior.sqlite3 à côté de la base configurée. Chaque ligne contient les paramètres, la version, les bornes, les scores de validation, les facteurs, les empreintes des identifiants par fenêtre et le condensat du lot. Pas de nom de compte ni de modèle exécutable sauvegardé. Accès disque à restreindre comme pour la base principale. Prévoir une politique de rétention avant exploitation continue.

## Protocole

Déduplication par agent et identifiant Wazuh. Exclusion des entrées invalides, de l’heure UTC en cours et de la première heure si le lot est tronqué. Une ligne par agent et heure active. Le graphe suit les observations successives sans interpolation des heures absentes. Les sept variables sont le volume, les échecs Windows 4625, le nombre de comptes, le maximum par compte, la diversité des règles, le niveau maximal et le maximum par minute. Le compte cible est prioritaire sur le compte sujet. Les alertes ne mesurent pas toutes les requêtes API. Aucun débit API n’est extrapolé.

Les 70 % premières heures distinctes, arrondies vers le bas, servent seules à ajuster médianes, écarts interquartiles, forêt et seuil. Les agents d’une même heure restent ensemble. Minimum de dix heures et référence non constante. Les 200 arbres isolent les observations par partitions aléatoires. Un trajet court indique une observation atypique. Graine 42, échantillonnage automatique, score égal à l’opposé de score_samples. Le seuil est le maximum entre 0,5 et le quantile empirique 95 % d’entraînement. Risque modéré strictement au-dessus, élevé au-delà du seuil majoré de 0,05. Ces niveaux sont des conventions de triage. Les trois plus grands écarts normalisés non nuls sur variables non constantes décrivent le contexte sans attribution causale.

## Résultats du rejeu

[Mesures brutes agrégées](../reports/ml/metrics.json) · [Bureau](../reports/ml/Rejeu-ML.png) · [Mobile](../reports/ml/Rejeu-ML-mobile.png)

8 618 alertes historiques depuis le 30 novembre 2026, 101 fenêtres d’apprentissage et 48 de validation à partir du 14 décembre 2026 à 13 h UTC. Seuil 0,589432. Quatre fenêtres dépassent ce seuil, soit 8,33 % de la validation. L’absence d’étiquettes interdit d’estimer précision, rappel ou faux positifs. La référence médiane construite obtient 0,3455.

| Sonde synthétique indépendante, échecs 4625 sur une minute et un compte | Score | Signalement |
|---|---:|---|
| 10 | 0,5246 | Non |
| 50 | 0,6622 | Oui |
| 100 | 0,6885 | Oui |
| 500 | 0,7798 | Oui |

Ces quatre vecteurs, une règle de niveau 5 chacun, sont évalués à part et ne figurent ni dans les 8 618 alertes ni dans les captures. Ils ne mesurent pas un taux de détection en production. Les bornes de l’archive peuvent être incomplètes. La référence peut contenir des anomalies et regroupe plusieurs profils. Perspectives proposées : validation glissante, revue humaine étiquetée, segmentation par rôle d’agent, suivi de dérive et télémétrie API dédiée.

## Reproduction sans Docker

Depuis backend sous WSL avec le venv du projet et scikit-learn 1.8.0, exécuter les deux commandes suivantes.

```bash
.venv/bin/python -m pytest -q tests/test_behavior_ml.py
.venv/bin/python validate_ml.py ../reports/validation_technique_20261220_0014/sauvegarde/wazuh-partiel.tar.gz
```

Depuis dashboard sous WSL, lancer le laboratoire temporaire. Saisir trois secrets de démonstration distincts à l’invite. L’archive locale de confiance est lue sans extraction. Arrêter par Ctrl+C.

```bash
TMPDIR=/mnt/d/CloudSentinel/reports/ml PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false ../backend/.venv/bin/python -B demo/lab.py --ml
```

Depuis dashboard sous PowerShell avec Node du projet dans PATH, lancer le frontend isolé.

```powershell
$env:CS_API_PORT='18181'
npm.cmd run dev -- --port 15174
```

Ouvrir http://127.0.0.1:15174, se connecter avec demo-admin ou demo-analyst et choisir Behavioral Analytics dans Cloud. Le bandeau de disponibilité concerne les services externes. La campagne valide le rejeu et la lecture FastAPI. La connexion directe à l’Indexer a échoué avec ConnectError. Le POST a été testé sur une source contrôlée. Le calcul est relancé à la demande, sans apprentissage continu.

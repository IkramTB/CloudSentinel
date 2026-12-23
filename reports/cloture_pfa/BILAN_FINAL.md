# CloudSentinel | Recette académique du 23 décembre 2026

## Cahier des charges actualisé et matrice de validation

Ce bilan complète le cahier initial et prévaut sur les décomptes des documents de conception. La plateforme doit centraliser les événements Windows, les qualifier sans conclure automatiquement à une attaque, expliquer les priorités et soumettre toute réponse sensible à validation. Les résultats ci-dessous proviennent de campagnes distinctes. Ne pas additionner leurs populations.

| Objectif et critère | Expérience et résultat | Preuve |
|---|---|---|
| SOC • retrouver les sources d’une détection | Rejeu isolé de 112 événements Windows 4625 historiques. 55 sources retrouvées dans 6 détections CS-AUTH-001, T1110. Référence pseudonymisée du 13 décembre à 19 h 02 min 02,573 s UTC vérifiée dans React | trace.json, trace-react.json, trace-detection |
| ML • classer des fenêtres futures | 8 618 événements historiques, 101 fenêtres d’entraînement puis 48 de validation. Isolation Forest signale 4 fenêtres sur 48 (8,33 %). Trois sondes synthétiques sur quatre signalées. Sans vérité terrain exhaustive, aucune précision clinique ou opérationnelle déductible | ml/metrics.json, Rejeu-ML |
| TI • extraire et contextualiser | 9 796 associations historiques pour 4 873 IOC distincts dont 4 872 empreintes et une IP. Aucun domaine. Tous non évalués lors du rejeu. Aucun IOC lié à la détection suivie. Consultation HTTPS indépendante de Spamhaus DROP réussie, 1 769 préfixes, sans transmettre d’IOC. AbuseIPDB testé par simulation | ti/metrics.json, TI |
| SOAR • dédupliquer et notifier | Six incidents ouverts sur le rejeu. Deuxième passage, zéro création et six doublons. Consultation du dossier et des notifications administrateur dans React. Approbation, refus et simulation en laboratoire. Huit playbooks disponibles, parcours historique dédié à cinq. Aucun confinement réel | trace-incident, Playbooks, Simulation, tests |
| CSPM • suivre une dérive | Campagne Moto antérieure, six ressources. PASS/FAIL/UNKNOWN de 9/1/1 à 9/3/1 puis stable. PASS/(PASS+FAIL) de 90 % à 75 %. Incident critique et notification, sans répétition. Échéances, concurrence et refus testés en environnement simulé | cspm/metrics-1797968773059.json, Posture, Inventory |
| Accès • isoler les rôles | Sessions, révocation, restrictions administrateur, analyste et observateur, navigation directe, rechargement, affichage adaptatif et récupération après erreur injectée. Chrome sur 5173 avec requêtes API redirigées vers 18081 pour protéger la base principale | TESTS.txt, fig_ui08, fig_ui10 |

## Limites scientifiques et opérationnelles

Le lot de 100 produit des groupes de 5, 6, 6, 5, 27 et 6 événements. Avec 80, les deux derniers deviennent 7 et 26. Même ensemble de 55 sources vérifié. Une campagne antérieure comptait cinq groupes dont un de 33. La pagination influence les frontières de corrélation. Fixer la taille des lots pour comparer des campagnes et étudier ultérieurement la continuité entre pages. Aucun changement de règle. Le rejeu ne mesure ni le délai de collecte ni la disponibilité en direct.

FastAPI sur 8001 répond 200 pour /health/live et /docs, 503 pour /health/ready. Indexer inaccessible pendant la recette. Service Windows Wazuh démarré sans preuve actuelle de connexion au Manager. La figure Wazuh est historique. Pas de validation en direct du flux CTI, de connexion AWS réelle, d’envoi SMTP réel ni d’action de blocage. Réserver la qualification opérationnelle à un essai ultérieur avec Indexer disponible et événement frais suivi de bout en bout.

## Intégrité et méthode

SQLite principale v7 en lecture seule pour le contrôle, integrity_check ok, aucune violation de clé étrangère. 55 détections, 8 ressources et 10 observations dans la base en place. Empreinte SHA-256 identique avant et après les essais, 8470C7B4850A42E5F61FCEE38E6F4A8EC79BD6E7BDAC6AAB5DB33492B8A23F9A. Les tests et le rejeu utilisent des bases isolées. Aucun redémarrage Docker.

Le premier lancement Pytest a rencontré une erreur de capture de fichiers sous WSL. Seule la campagne complète avec --capture=sys est comptée. Le bilan JUnit exclut les reprises. Les 24 ajouts Python concernent ML (3), TI (10), SOAR (6), CSPM (5). Les 8 ajouts Vitest suivent le même ordre (1, 3, 2, 2). La couverture Playwright a été adaptée sans compter les vérifications internes comme des tests supplémentaires. TypeScript et build Vite réussis. npm audit sans alerte, pip check cohérent et 76 versions Python interrogées sur PyPI sans avis actif identifié à la date du contrôle. Ce filtrage ne garantit pas l’absence de vulnérabilité.

## Démarrage et arrêt de la démonstration isolée

Depuis le dépôt complet, conserver la surveillance active, les ports 18181 et 15174 libres et les archives locales hors du dossier de transmission. Dans Ubuntu WSL, avec les dépendances existantes et le schéma local v7, saisir des secrets temporaires distincts à la demande.

```bash
cd /mnt/d/CloudSentinel/dashboard
TMPDIR=/mnt/d/CloudSentinel/reports/cloture_pfa PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false ../backend/.venv/bin/python -B demo/lab.py --ml --ti --soar
```

Dans PowerShell, ouvrir le frontend sur http://127.0.0.1:15174 avec demo-admin après démarrage de l’API locale.

```powershell
Set-Location D:\CloudSentinel\dashboard
$env:Path="$PWD\.tools\node;$env:Path"
$env:CS_API_PORT='18181'
npm.cmd run dev -- --host 127.0.0.1 --port 15174 --strictPort
```

Se déconnecter puis Ctrl+C dans Vite et dans le laboratoire. La base temporaire est éphémère. Utiliser les captures Moto pour la dérive CSPM. Ne pas lancer de collecte AWS réelle. Arrêter avant 20 Gio libres ou à la première erreur d’E/S.

## Soutenance de 15 minutes

- 0–2 min • objectifs, architecture, séparation des rôles et état réel des services.
- 2–5 min • SOC, détection 4625, référence source et technique T1110 dans les figures du rejeu.
- 5–8 min • fenêtres ML et IOC. Distinguer anomalie, réputation inconnue et attaque avérée.
- 8–11 min • incident, notification, approbation et historique de simulation.
- 11–13 min • dérive Moto, calcul du score et traitement des inconnues.
- 13–15 min • tests, effet de pagination, limites et perspectives de validation en direct.

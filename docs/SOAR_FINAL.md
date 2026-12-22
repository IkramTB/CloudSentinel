# CloudSentinel · orchestration et réponse

## Décision et périmètre

Le SOAR complète le dossier d’incident existant. Après une ingestion réussie par POST /api/detections/run, le serveur soumet les identifiants dont la persistance est confirmée. Le créateur est le compte à l’origine de l’ingestion. Un administrateur peut lancer POST /api/soar/review pour rattraper des détections ouvertes. La revue est limitée aux 2 000 plus récentes par appel et partage le quota de l’ingestion.

Seules les détections ouvertes avec événements sources, priorité ≥ 70 et au moins un playbook compatible peuvent déclencher une création. La priorité est plafonnée à 100. Le score du moteur de règles est conservé séparément.

| Signal | Contribution | Condition |
|---|---:|---|
| Règle | Score persisté | Détection avec preuve |
| ML | +10 | Dernier lot Indexer, même agent et même heure UTC qu’un événement lié, score strictement supérieur au seuil du lot |
| TI | +20 | Au moins un indicateur classé malveillant relié à la détection par identifiant Indexer |
| TI | +5 | Indicateur suspect sans verdict malveillant |
| TI inconnue, non évaluée ou cache expiré | 0 | Aucune réputation valide |

Un seul bonus par famille. Priorité haute de 70 à moins de 90, critique à partir de 90. Seuils opérationnels du projet, sans interprétation probabiliste. La proximité ML est contextuelle. Aucun signal isolé ne confirme une attaque. Une classification TI exige une vérification humaine avant toute recommandation de confinement.

La vérification du lien incident-détection, la création, la liaison et la chronologie sont dans une transaction BEGIN IMMEDIATE. Un lien préexistant, même manuel ou clôturé, empêche la réouverture automatique. Le dossier conserve son instantané de création, dont la règle, les bonus, les empreintes des preuves, les playbooks et le nombre d’événements. Les identifiants sources sont accessibles via la détection. Une réévaluation ne réécrit pas l’analyse d’un dossier déjà lié. Les nouvelles données nécessitent alors une revue humaine. Une erreur après ingestion est journalisée sans annuler la collecte.

## Activité

```mermaid
flowchart TD
 A[Détection persistée] --> B[Résoudre preuves Wazuh, ML et TI]
 B --> C{Preuves, playbook et score ≥ 70 ?}
 C -->|Non| D[Conserver pour revue]
 C -->|Oui| E{Détection déjà liée ?}
 E -->|Oui| F[Conserver le dossier]
 E -->|Non| G[OPEN et chronologie]
 G --> H[Notifier les administrateurs]
 H --> I{Triage humain}
 I -->|Faux positif| J[Décision administrative documentée]
 I -->|Investigation| K[TRIAGED puis proposition]
 K --> L{Administrateur distinct}
 L -->|Refus| M[REJECTED]
 L -->|Accord| N[APPROVED]
 N --> O{Version, preuves et délai valides ?}
 O -->|Non| P[Refuser la simulation]
 O -->|Oui| Q[Simulation explicite et journal]
 Q --> R[Suivi humain et résolution]
```

## Séquence de réponse

```mermaid
sequenceDiagram
 participant U as Opérateur
 participant S as FastAPI
 participant B as SQLite
 participant A as Administrateur distinct
 U->>S: Ingestion
 S->>B: Persister les détections et consulter le contexte
 S->>B: Créer le dossier et tracer la décision si éligible
 A->>S: Lire la boîte de réception
 S-->>A: Gravité, statut, justification et non lus
 U->>S: Trier et proposer un playbook
 S->>B: Figer la version et le condensat des preuves
 A->>S: Approuver ou refuser avec motif
 S->>B: Journaliser la décision
 U->>S: Demander une simulation
 alt Accord valide et preuves identiques
 S->>B: Conserver les recommandations, zéro action externe
 else Refus, expiration ou modification
 S-->>U: Simulation refusée
 end
```

## Playbooks et contrôles

| Playbook | Preuve requise | Réponse proposée |
|---|---|---|
| auth-failures | CS-AUTH-001 | Examiner les échecs corrélés et faire vérifier le compte |
| windows-registry | CS-FIM-001 ou CS-FIM-002 | Confronter le changement aux opérations autorisées |
| ioc-review | Instantané SOAR avec verdict malveillant | Confirmer la source, prévenir le SOC, simuler confinement temporaire et levée |
| ml-review | Instantané SOAR avec anomalie liée | Comparer aux habitudes et aux changements planifiés |
| security-group | Évaluation Cloud liée à un constat EC2 FAIL compatible | Préparer une restriction |
| bucket-exposure | Évaluation Cloud liée à un constat S3 FAIL compatible | Vérifier la politique et recommander une remédiation |
| iam-change | Signature IAM liée | Vérifier la légitimité et les droits |

Les playbooks Cloud existants s’appliquent aux dossiers ayant une évaluation Cloud liée. Un constat CSPM isolé ne crée pas automatiquement de dossier. TRIAGED, IN_PROGRESS ou CONTAINED sont requis pour proposer une réponse. L’approbation est réservée à un administrateur différent du demandeur, expire après une heure et reste liée à la version du dossier. Après approbation, une demande explicite de simulation contrôle à nouveau le périmètre et la version. Aucun exécuteur de blocage réel. Le journal de réponse indique zéro action externe. Les données TI et ML de contexte sont figées, leur validité actuelle doit être revue par l’analyste.

## Notifications

GET /api/soar/inbox expose aux seuls administrateurs dix dossiers par page, non lus en premier. Les incidents manuels sont également visibles. La cloche et Incidents Overview utilisent un rafraîchissement de 60 secondes. POST /api/soar/inbox/{id} reçoit un booléen seen. La première modification crée la table additive soar_reads. Sa clé associe administrateur et incident. La lecture est indépendante pour chaque administrateur. Un changement de statut actualise la fiche sans réinitialiser la lecture.

Les e-mails automatiques sont désactivés par défaut. Pour un relais autorisé, définir côté serveur SOAR_EMAIL=1, SMTP_HOST, SMTP_PORT (465 par défaut), SMTP_FROM, SMTP_ADMIN et, si requis, SMTP_USER et SMTP_PASSWORD hors Git. TLS implicite avec vérification des certificats. Un message par lot de nouveaux incidents automatiques, limité aux références, gravités et états. Livraison synchrone sans file de reprise. Les échecs sont audités et n’annulent pas les dossiers. Aucun envoi réel pendant les essais.

## Reproduction et résultats

Depuis dashboard sous WSL, lancer la démonstration temporaire avec l’archive Wazuh existante et les trois secrets propres au laboratoire.

```bash
TMPDIR=/mnt/d/CloudSentinel/reports/soar PYTHONPATH=../backend CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=false ../backend/.venv/bin/python -B demo/lab.py --soar
```

Depuis dashboard sous PowerShell avec le Node du projet dans PATH :

```powershell
$env:CS_API_PORT='18181'
npm.cmd run dev -- --port 15174
```

Ouvrir http://127.0.0.1:15174 et se connecter comme demo-admin. Dans Incidents Overview, consulter les priorités et marquer une notification lue. Inspecter les preuves CS-AUTH-001. Dans Simulations, choisir le dossier explicitement synthétique de registre. Arrêter les deux terminaux avec Ctrl+C.

- [Mesures historiques](../reports/soar/metrics.json) : 112 événements Windows 4625, pseudonymisation des comptes et identifiants locaux de rejeu. Six détections, six créations, 55 événements distincts liés. Deuxième passage de triage sur les six détections, zéro nouvelle création. Les autres événements ne sont pas comptés comme attaques. Le rejeu ne fournit pas d’étiquettes de vérité terrain.
- [Bureau](../reports/soar/SOAR.png) et [mobile](../reports/soar/SOAR-mobile.png) : six dossiers issus du rejeu et deux dossiers synthétiques préexistants. Le mobile montre la lecture d’une notification. Le bandeau de service correspond au laboratoire isolé.
- [Catalogue](../reports/soar/Playbooks.png) et [simulation du registre](../reports/soar/Simulation.png) : sept playbooks et réponse synthétique consignée, sans modification de machine.
- Contrôles synthétiques séparés : base 45, anomalie +10, TI malveillante +20, priorité 75. Vérification d’une approbation TI, d’un refus ML, de la séparation des rôles, de la concurrence, de l’expiration et des transitions. Cinq échecs contrôlés via la route d’ingestion donnent un seul dossier malgré un second appel et une panne SMTP simulée.

Commandes ciblées, depuis backend puis dashboard :

```bash
.venv/bin/python -B -m pytest -q tests/test_soar.py tests/test_incidents.py tests/test_ingestion_service.py
```

```powershell
npm.cmd test -- tests/soar.test.tsx tests/operations.test.tsx
npm.cmd run build
```

35 tests backend distincts réussis en deux exécutions, 18 frontend, TypeScript et build réussis. Vérification Chrome sur ordinateur et mobile. Aucune validation SMTP réelle ou en direct sur l’Indexer. Les essais ont utilisé des bases temporaires. Le fichier SQLite actif a changé avant les essais, à 20 h 26 min 08 s le 22 décembre 2026, heure locale correspondant à login.success. L’origine de la connexion n’est pas établie. Le contrôle ultérieur en lecture seule retrouve 55 détections, zéro incident et zéro simulation sur la base principale.

# Audit initial et périmètre de finalisation · 26 décembre 2026

## État initial

Dépôt D:/CloudSentinel, master, 16a6f9a. AGENTS.md lu. Le premier git status a précédé la lecture complète des contraintes jointes et la mesure d’espace. Il a pu rafraîchir les métadonnées de l’index. Aucun changement de contenu ni indexation volontaire à cette étape. 23 fichiers suivis modifiés, aucun fichier indexé, nombreuses preuves et sauvegardes non suivies. Les différences initiales comprenaient des fonctions déjà développées pour les règles Cloud, la réponse, l’authentification et le tableau de bord. Elles sont distinguées ci-dessous des fichiers édités pendant la mission.

df sous WSL indiquait 93 % et 88 % occupés. shutil.disk_usage donnait 15,32136 Gio libres sur C et 32,85144 Gio sur D. Seuils stricts de 15 et 30 Gio. Contrôles Windows entre opérations. Temporaires, bases isolées et sortie Vite dans reports/finalisation-2612/. Aucun conteneur créé, service redémarré, paquet installé ou déploiement lancé.

Sous WSL, écoute TCP constatée sur 8001, 4566, 443, 9200 et 55000. Moto identifié sur loopback. Connexion IPv4 Windows à 5173 non établie pendant la sonde de 1,5 s. L’écoute seule ne certifie pas la disponibilité applicative. La recette interactive du dashboard reste à confirmer.

## Constats et décisions

1. Le catalogue expose dix signatures directes et cinq règles contextuelles. Quatre seuils temporels sont limités au principal, périmètre, source, service et action sur 300 secondes, opérations réussies uniquement. ACT-015 examine les paramètres réseau. Les résultats synthétiques ne constituent pas une mesure de production.
2. Le détail SOC ne reconstruit les facteurs historiques de CS-AUTH-001 que si le calcul retrouve le score enregistré. Le frontend les distingue des facteurs stockés. La revue ciblée réserve l’opération à l’administrateur et désactive le courriel pour ce chemin.
3. L’exécution dédiée vérifie l’approbation indépendante, le rôle actif, l’échéance, la version et l’empreinte de la preuve. La dernière observation S3 doit correspondre au FAIL Moto initial. La cible et l’état préalable sont revérifiés avant action. Une intention RUNNING persistée bloque un nouvel essai. Une exception externe produit UNCERTAIN. Un arrêt brutal peut laisser RUNNING et exige une revue manuelle. Aucun essai de panne réelle ni de reprise sur le bucket corrigé.
4. Les contrats React distinguent simulation, RUNNING, SUCCEEDED et UNCERTAIN. Un succès exige la vérification, deux actions et une preuve finale. Le refus du rejeu repose aussi sur la base. Les nouveaux tests de rendu utilisent des réponses HTTP simulées.
5. Les titres négatifs fixes viennent de collectors/inventory.py. Cloud.tsx affichait payload.title comme justification. La correction se limite à l’affichage des douze contrôles par identifiant et statut. Les titres bruts restent identifiés dans les détails. Le filtre, les identifiants, les calculs, les observations SQLite et les empreintes de remédiation sont inchangés.
6. Le collecteur transforme plusieurs erreurs SDK en get_bucket_encryption_unavailable. Lecture directe via le client S3 limité à Moto, trois buckets préfixés cloudsentinel-lab- parmi les dix premiers. Deux réponses lisibles et un HTTP 404 ServerSideEncryptionConfigurationNotFoundError. Moto signale une configuration de chiffrement par défaut introuvable pour un bucket. Cela n’établit ni l’état de chiffrement des objets, ni la cause de chaque erreur historique. Le classement UNKNOWN est conservé.
7. Les anciens tests de remédiation lançaient une collecte et une inspection Moto. La suite intégrée utilise un inventaire en mémoire et des doubles d’inspection et d’exécution. Le test SMTP vérifie le contexte TLS et l’audit sans serveur, certificat ou courriel réel. Les cas de fréquence utilisent des horodatages relatifs. Le script de démarrage est conservé en LF pour Bash.

## Inventaire exact

**Créés pour la mission** — .gitattributes, backend/tests/test_all_cloud_rules.py, backend/tests/test_context_isolation.py, backend/tests/test_auth_workflow.py, backend/tests/test_ioc_workflow.py, backend/tests/test_remediation.py, backend/tests/test_smtp_contract.py, dashboard/src/services/postureLabels.ts, dashboard/tests/validation-pfa.test.tsx, docs/AUDIT_FINALISATION_20261226.md, docs/RAPPORT_VALIDATION_TECHNIQUE.md et reports/soar/VALIDATION_TROIS_PLAYBOOKS.md.

**Fichiers préexistants édités** — backend/validate_local.py (ligne vide finale uniquement), .gitignore, dashboard/src/pages/Cloud.tsx, docs/MATRICE_MITRE_CLOUD.md et docs/MATRICE_TRACABILITE_COMPLETE.md. Les deux matrices étaient initialement non suivies.

**Sauvegardes vérifiées par SHA-256** dans reports/finalisation-2612/ avant édition, y compris les versions intermédiaires des nouveaux tests et rapports.

- backend__validate_local.py.bak
- docs__AUDIT_FINALISATION_20261226.md.bak
- .gitignore.bak
- dashboard__src__pages__Cloud.tsx.bak
- docs__MATRICE_MITRE_CLOUD.md.bak
- docs__MATRICE_TRACABILITE_COMPLETE.md.bak
- backend__tests__test_ioc_workflow.py.bak
- dashboard__tests__validation-pfa.test.tsx.bak
- docs__RAPPORT_VALIDATION_TECHNIQUE.md.bak
- reports__soar__VALIDATION_TROIS_PLAYBOOKS.md.bak

**Périmètre Git par thème** — les autres chemins de cette liste correspondent au travail antérieur examiné et conservé tel quel.

### feat(cloud): consolider les quinze règles et leur isolation

- backend/app/api/advanced.py
- backend/app/services/advanced_detection.py
- backend/app/services/collectors/normalization.py
- backend/tests/test_all_cloud_rules.py
- backend/tests/test_context_isolation.py

### fix(auth): normaliser les identifiants et vérifier les rôles

- backend/app/api/security.py
- backend/tests/test_security.py
- dashboard/src/services/api.ts
- dashboard/tests/auth.test.tsx

### feat(soar): encadrer la réponse Moto et valider les parcours SOC

- backend/app/api/incidents.py
- backend/app/services/collectors/localstack.py
- backend/app/services/detection_engine/correlation_engine.py
- backend/app/services/incident_response.py
- backend/app/services/incidents.py
- backend/app/services/playbooks.py
- backend/app/services/soar.py
- backend/app/services/soc.py
- backend/app/services/remediation_response.py
- backend/app/services/s3_remediation.py
- backend/tests/test_soar.py
- backend/tests/test_ioc_workflow.py
- backend/tests/test_auth_workflow.py
- backend/tests/test_remediation.py
- backend/tests/test_smtp_contract.py

### fix(frontend): distinguer les états SOAR et les justifications CSPM

- dashboard/src/pages/Cloud.tsx
- dashboard/src/pages/Detections.tsx
- dashboard/src/pages/Response.tsx
- dashboard/src/services/cases.ts
- dashboard/src/services/contracts.ts
- dashboard/src/services/postureLabels.ts
- dashboard/tests/validation-pfa.test.tsx

### test(lab): versionner les outils locaux et leurs tests isolés

- .gitattributes
- backend/start-local.sh
- backend/start_local.py
- backend/validate_local.py
- backend/cspm_lab.py
- backend/tests/test_local_tools.py
- backend/tests/test_cspm_lab.py

### docs(pfa): tracer les validations et protéger les preuves locales

- .gitignore
- docs/MATRICE_MITRE_CLOUD.md
- docs/MATRICE_TRACABILITE_COMPLETE.md
- docs/RAPPORT_VALIDATION_TECHNIQUE.md
- reports/soar/VALIDATION_TROIS_PLAYBOOKS.md
- docs/AUDIT_FINALISATION_20261226.md

### Éléments laissés en place hors de cette sélection

dashboard/tests/office.ts (Playwright non rejoué), docs/BLOC_03_SECURISATION_BACKEND.md et reports/cloture_pfa/BILAN_FINAL.md demeurent des changements historiques locaux. backend/check_cspm_lab.py suppose neuf actifs et des compteurs figés, donc ne sert pas de critère de recette actuel. Aucune archive, clé, base, capture, sauvegarde ou preuve JSON brute ajoutée. La revue des secrets porte sur les chemins sélectionnés, sans audit exhaustif de l’historique.

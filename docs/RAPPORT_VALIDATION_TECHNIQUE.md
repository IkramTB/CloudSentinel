# Validation technique CloudSentinel · 26 décembre 2026

## Périmètre et provenance

Windows 11 héberge React/TypeScript. Sous WSL2, FastAPI relie SQLite, Wazuh et le simulateur AWS Moto. Les tests API emploient TestClient et des bases temporaires. Les preuves citées sont relatives à reports/ et restent locales sauf indication contraire. Le bilan de clôture du 23 décembre décrit un état antérieur.

## Scénarios observés

Les temps sont en ms. E désigne le champ evaluation_ms du relevé de l’appel d’évaluation, sans instrumentation séparée du moteur. P désigne pipeline_ms sur le scénario. La latence événement–alerte est **non mesurée** partout. Le score est sur 100. Les preuves A, B, C et D sont les fichiers RESULTAT-ACT-004, RESULTAT-ACT-009, RESULTAT-CAMPAGNE et RESULTAT-MAD de simulations-cloud/ datés du 26 décembre, identifiés par leur préfixe.

|ID|Description|Source|Provenance|MITRE|Attendu|Obtenu|Risque|Temps|Nature|Négatif|Persistance|Preuve|Statut|
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
|ACT-004|CreateUser|CloudTrail|synthétique|T1136.003|signature|004|66,5|65,222 / 154,472|E / P|AccessDenied en test|oui|A|validé|
|ACT-009|ListUsers|CloudTrail|synthétique|T1087.004|5 appels|009 au 5e|66,5|61,159 / 434,451|E final / P|4 premiers silencieux|oui|B|validé|
|ACT-011|GetObject|CloudTrail|synthétique|T1530|10 lectures|011 au 10e|66,5|88,206|E final|9 premières silencieuses|oui|C|validé|
|ACT-012|StopLogging|CloudTrail|synthétique|T1685.002|signature|012|66,5|61,921|E|AccessDenied en test|oui|C|validé|
|ACT-015|Ouverture réseau|CloudTrail|synthétique|T1686.001|signature|015|66,5|73,937|E|CIDR restreint en test|oui|C|validé|
|MAD|Écart de comportement|CloudTrail|synthétique|sans attribution|anomalie|détectée sans signature directe|60|72,025 / 65,796|requêtes anomalie / normale|normale silencieuse|évaluation et référence|D|validé|
|CS-AUTH-001|5 échecs|Windows/Wazuh|locale déclarée|T1110|corrélation|#1932|79,5|non mesurée|aucune|non documenté|incident déclaré|[SOAR](../reports/soar/VALIDATION_TROIS_PLAYBOOKS.md)|historique|

Les cinq scénarios Cloud ont déclenché la règle attendue (5/5). Les 13 observations sous seuil de B et C ont produit 0 déclenchement sur 13. Elles appartiennent aux mêmes séquences et ne constituent pas un échantillon indépendant de trafic bénin. MAD reste séparé (1 positif détecté, 0 alerte sur 1 témoin). Aucun taux de production déductible. Après HTTP 429, C indique une reprise avec récupération des évaluations, 12 identifiants source distincts pour 12 lignes, sans doublon dans le relevé. Durée totale de reprise non mesurée. Les opérations Moto éventuelles ne rendent pas les journaux AWS natifs.

Les dix identifiants distincts de la [matrice](MATRICE_MITRE_CLOUD.md) ont été confrontés aux fiches MITRE liées et [T1110](https://attack.mitre.org/techniques/T1110/) à Brute Force. Pour ACT-009, [Account Discovery – Cloud Account](https://attack.mitre.org/techniques/T1087/004/) est l’intitulé précis. Les rapprochements restent indicatifs, particulièrement PutBucketPolicy qui ne démontre aucun transfert et ListRoles qui ne prouve pas une énumération de groupes. Couverture non exhaustive.

## Autres preuves

- TI et ML, fichiers ti/metrics.json et ml/metrics.json datés du 22/12 sur disque. 8 618 événements, 4 873 indicateurs distincts tous non évalués. Aucun verdict malveillant déduit. Rejeu Wazuh et tests synthétiques ML avec 3 scores signalés sur 4 contre 0 sur 1 référence médiane. Aucune précision statistique estimée.
- [Trois parcours SOAR](../reports/soar/VALIDATION_TROIS_PLAYBOOKS.md). SMTP/TLS local documenté par smtp-lab-sQEi3a/test_smtp_delivery.py et notification-recue.eml du 26/12. Réception historique, session TLS non rejouée.
- [IaC](VALIDATION_IAC_ANSIBLE.md) au commit 16a6f9a. Les récapitulatifs de validation-ansible-NNe8bm indiquent changed=1 puis 0, failed=0 deux fois. Sept ressources Moto, dont VPC et sous-réseau sans validation de leur inventaire spécifique. Le fichier collecte-cspm-20261226_185703.json donne 32 PASS, 23 FAIL et 2 UNKNOWN, soit 32/55 = 58,18 % sur 57 constats. Les 28 actifs sont une valeur historique déclarée. L’audit S3 antérieur à 51,85 % est un autre instantané. Aucun déploiement AWS réel, Kubernetes ou RDS, aucune validation de production.

## Recette complémentaire

Pour ces parcours, le temps d’exécution d’un test inclut ses fixtures. Les durées de campagne sont données séparément. Un tiret indique un champ sans objet, notamment lorsqu’aucun score de risque n’est produit.

|ID|Description|Source|Provenance|MITRE|Attendu|Obtenu|Risque|Temps|Nature|Négatif|Persistance|Preuve|Statut|
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
|SOAR-A|auth-failures|4625|synthétique|T1110|5 échecs et simulation|CLOSED, 0 action|79,5|13,14 s|Pytest ciblé|4 échecs, 403, 409|rapport SQLite|test_auth_workflow.py|rejoué|
|SOAR-B|s3-lab-remediation|CSPM|Moto|—|supprimer la politique et bloquer l’accès public|SUCCEEDED, 2 actions|—|non mesurée|—|rejeu 409 sur doubles|historique FAIL puis PASS|soar/validation-remediation-cspm.json|historique|
|SOAR-C|ioc-review|FIM et TI|synthétique|—|double contrôle|SIMULATED, 0 action|—|9,47 s|Pytest ciblé|403 et 409|journal et rapport|test_ioc_workflow.py|rejoué|
|SMTP|notification|SOAR|locale|—|réception TLS|message archivé|—|non mesurée|—|second examen sans nouvel envoi prévu|EML|smtp-lab-sQEi3a/|historique|
|TI|inventaire|indicateurs|relevé local|—|dédoublonner|4 873 distincts|—|non mesurée|—|non documenté|JSON|ti/metrics.json|verdicts non évalués|
|ML|anomalies|rejeu Wazuh|local et synthétique|—|comparer les scores|3 signalés sur 4|—|non mesurée|—|référence 0/1|JSON|ml/metrics.json|exploratoire|
|CSPM|conformité|inventaire|Moto|—|séparer les inconnus|58,18 %|—|non mesurée|—|2 UNKNOWN exclus|JSON|validation-ansible-NNe8bm/|partiel|
|IaC|idempotence|Ansible|Moto|—|aucun changement au rejeu|changed=0|—|non mesurée|—|second passage|récapitulatifs|idempotence.txt|historique|

La lecture du 26/12 a renvoyé deux configurations de chiffrement et une réponse 404 ServerSideEncryptionConfigurationNotFoundError sur les trois buckets de laboratoire examinés. Le message agrégé get_bucket_encryption_unavailable ne distingue pas toutes les erreurs du SDK. Le contrôle reste UNKNOWN en l’absence d’algorithme reconnu. Aucun état du stockage objet n’est déduit de cette seule réponse.

## Tests du code courant

- Backend sous WSL, environnement backend/.venv, python -B -m pytest -p no:cacheprovider --capture=sys avec TMPDIR et basetemp unique sur D. Premier essai global avec capture par défaut avant ajout du rejeu Windows, 75 succès, un échec puis 241 erreurs de cycle Pytest, FileNotFoundError lors de la capture. Il ne s’agit pas de 241 scénarios distincts. Les trois tests CSPM isolés ont ensuite réussi avec capture en mémoire. La cause système précise reste indéterminée.
- Suite finale de 197 tests réussis en 276,92 s avec capture en mémoire (code de sortie 0). Les 42 cas Cloud, remédiation et SMTP groupés ont également réussi en 76,69 s. Les cinq tests de test_local_tools.py ont été revérifiés en 1,83 s.
- 44 nouveaux cas backend. test_all_cloud_rules.py couvre 20 variantes directes, 8 de fréquence, 4 réseau et le catalogue. test_context_isolation.py isole principal, compte, région, hors fenêtre, échec et futur. test_remediation.py simule succès et incertitude avec verrou concurrent et refus de répétition. test_smtp_contract.py contrôle TLS sans transport réel. Les deux tests de parcours complètent ces 42 cas. Les contrôles ciblés ne s’ajoutent pas au total global.
- Frontend Windows avec Node du projet. Dans validation-pfa.test.tsx, 12/12 en 7,57 s après correction d’un sélecteur ambigu entre filtre et cellule. Huit rendus CSPM et quatre parcours visuels SOAR, dont preuve finale absente si résultat incertain, refus de répétition et séparation des administrateurs. Suite Vitest complète 85/85 dans 12 fichiers en 16,54 s. TypeScript sans émission réussi, build Vite 8.4.2 réussi en 2,47 s hors vérification TypeScript. Sortie isolée dans reports/finalisation-2612/production/. Aucun test Playwright réel rejoué.
- Les tests historiques sous reports/ qui nécessitent un serveur SMTP et un certificat ou une cible Moto configurée ne font pas partie de la suite standard. Ne pas les relancer sur les ressources de démonstration.

## Traçabilité et conclusion

Les résultats couvrent un laboratoire et des scénarios contrôlés. Les quinze règles et les trois parcours répondent au périmètre expérimental décrit. Les données ne permettent pas de conclure sur le rappel, la précision ni la latence en production. Voir les [huit livrables](MATRICE_TRACABILITE_COMPLETE.md) et l’[audit initial](AUDIT_FINALISATION_20261226.md).

### Empreintes des relevés locaux

Les heures de modification sur disque servent de repères documentaires. Elles ne mesurent aucune latence. Les empreintes SHA-256 suivantes permettent de comparer les fichiers conservés localement.

|Fichier sous reports/|Modification locale|SHA-256|
|---|---|---|
|simulations-cloud/RESULTAT-ACT-004-bae97f7d582e400384aad7af5a08db48.json|2026-12-26 15:42:04|2FC3D019299FD65E797E8B612F66660FA18870C8C383F554D427F01340D2BC64|
|simulations-cloud/RESULTAT-ACT-009-2950b8c865054e14bbed784c97e9156c.json|2026-12-26 15:47:19|6DBA699F382B48AC02B5EC2AD4938117814A37A01BFCCA99A8445405C9FDCDDB|
|simulations-cloud/RESULTAT-CAMPAGNE-e2043d653ef64e4ca6027d4928c20ed0.json|2026-12-26 15:52:13|2B00222AFE2F41EE4CAF2FDE096BCAC7697C8F7AA4B693E9E7301F3FF4437CF4|
|simulations-cloud/RESULTAT-MAD-a7d39c0181c946128632e1b879c3ed28.json|2026-12-26 15:56:39|296CE8C902C7C03DDDFC0EC4C8B1C62DC081202EF44CE3C4A574B5E49EFEFF22|
|soar/remediation-174afc1ea13847f696d3a42baddf913a.json|2026-12-26 17:48:20|10655D99A0B07FDE9A8BFA2C6468923BEDAF5BE9409905BE93FCB68D3E1C1A58|
|soar/validation-remediation-cspm.json|2026-12-26 17:50:27|7D0B2269FDCF0455073E5095A119889D198102DAA2DABEA10AEC6CB6252C1CA7|
|validation-ansible-NNe8bm/collecte-cspm-20261226_185703.json|2026-12-26 18:57:03|1ED5B6E7A168708B79B40511CBE961C96D8316769A66546FAC595658C64690E5|
|ml/metrics.json|2026-12-22 20:12:19|36FA954B4AF2C431990B8C6EF6A702A7814CEDF0807A0A56FE0032D07D8C124A|
|ti/metrics.json|2026-12-22 20:23:45|AE1AB6826F27168CA0DDD446F80B32C4A8E7A4331D8A9FCE64786B405D256658|

## Reproduction et stockage

Sous WSL, depuis backend/, choisir un chemin inédit sur D pour chaque campagne. Vérifier les seuils d’espace avant de lancer la commande. La création du répertoire de travail échoue s’il existe déjà.

```bash
work=$(mktemp -d /mnt/d/CloudSentinel/reports/finalisation-XXXXXXXX) || exit 1
TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest -p no:cacheprovider --capture=sys --show-capture=no --basetemp="$work/tests" -q tests
```

Sous Windows, depuis dashboard/, utiliser .tools/node en tête du PATH, TEMP, TMP et le cache npm sur D. Exécuter npm.cmd run typecheck puis npm.cmd test. Utiliser un dossier neuf sur D avec npm.cmd run build -- --outDir pour préserver dist.

Avant le commit documentaire, environ 15,297 Gio libres sur C et 32,766 Gio sur D contre 15,321 et 32,851 Gio au départ. Les variations globales incluent l’activité concurrente du système. Aucun nettoyage effectué. Les commits de code sont 454dac8 (Cloud), 3179125 (authentification), be0cfee (SOAR), ddfd7d2 (interface), cdc3d2d (outils). Le commit documentaire est identifiable par son titre « docs(pfa): tracer les validations et protéger les preuves locales ».

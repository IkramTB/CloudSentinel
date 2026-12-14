# F3 et F4 — suivi de réalisation

## Audit et plan du 14 décembre 2026

Référence master a962b6b après f46e249. Aucun changement suivi initial. 8,18 Go libres constatés sur D. API locale sur 8001, sondes 200. SQLite v7 lue en mode ro, 55 détections, 8 actifs, 10 observations, 3 exécutions et aucun incident. Catalogue déclaratif de cinq playbooks. OpenAPI hors ligne, 65 chemins et 69 opérations. Référence historique des tests backend 115, puis 123 dans la validation ultérieure, sans relance dans cette mission. Journaux de clôture F1/F2 consultés, 32 Vitest et 8 scénarios Playwright.

1. Isoler les modules par rôle et partager les composants, les contrats Zod, la gestion des mutations et l’invalidation.
2. F3 — tableau de bord logique, inventaire et historique, posture, sources, collecte Moto locale, imports bornés et analyse comportementale.
3. F4 — synthèse, dossiers et investigation, versions, propositions, décision distincte, simulation et export JSON.
4. Tester sur copie privée et ports 15173 et 18081. Comparer les empreintes réelles et les vues aux cinq formats. Conserver les preuves hors des campagnes précédentes.
5. Documenter les contrats, limites, matrices, schémas et captures. Attendre validation avant tout commit.
## Mise en œuvre

Les matrices de routes et d’habilitations sont dans [Architecture frontend](ARCHITECTURE_FRONTEND.md). Les vues chargées à la demande réutilisent la session en mémoire, la navigation, les cartes et graphiques SOC. Operations centralise les formulaires, confirmations, preuves, états et tableaux. Les contrats Zod cloud, imports et cases complètent le client commun. Les requêtes F3/F4 sont réactualisées au montage pour tenir compte des modifications par un second opérateur. Un verrou local bloque les doubles validations pendant la requête. Après une réponse incertaine, vérifier l’historique avant de recommencer.

- F3 — inventaire, versions et posture. Le taux exclut UNKNOWN et reste indéterminé sans contrôle évalué. Les agrégats locaux ont une borne de 1 000 éléments. Moto est local, avec un délai client de 75 secondes pour la collecte. Les imports CloudTrail et Prowler ASFF utilisent un lot de 1 à 25 éléments et un plafond de 16 384 octets. L’évaluation utilise des fenêtres UTC closes et une référence approuvée.
- F4 — création depuis une détection, dossier versionné, preuves, attribution, notes, chronologie et transitions. Les demandes et simulations se consultent par dossier. Le contrôle d’autorisation définitif appartient au serveur. L’export JSON reste soumis aux limites de collection du contrat et doit être conservé localement.
- Les schémas SVG et PNG se trouvent sous reports/frontend/f3_f4/schemas. Les exports décrivent la navigation et les contrôles applicatifs, sans modifier les UML du projet.

## Reproduction

Dans dashboard, utiliser le Node local existant. Exécuter npm run typecheck, npm run build, npm run test et npm run test:e2e. Pour les figures, définir CS_LAYOUT à f3_f4 et laisser CS_QUICK absent. Vérifier la disponibilité de Moto local et la liberté des ports de test. Archiver les preuves précédentes avant toute nouvelle campagne utilisant les mêmes noms. Le harnais copie la base en lecture seule vers un répertoire privé WSL, redirige les chemins avant le démarrage de FastAPI et crée des comptes temporaires. Ne jamais utiliser le proxy de développement pour ces écritures.
## Recette du 14 décembre 2026

Campagne finale de 21 h 01 à 21 h 05, heure de Paris. TypeScript et build réussis. Vitest 47/47 dont 15 nouveaux cas. Playwright 12/12 en 3,9 minutes dont les huit scénarios historiques. Les journaux final.txt, test.txt, typecheck.txt et build.txt sous reports/frontend/f3_f4 font foi. Les fichiers pilot suivent les essais intermédiaires. Le délai Moto, la lecture du corps des réponses par Playwright et les données mises en cache entre deux opérateurs ont été corrigés avant la campagne complète.

| Contrôle | Observation |
|---|---|
| IAM, S3, EC2 | 2, 2 et 4 actifs, historique consulté. Trois collectes Moto réussies, zéro changement chacune |
| CSPM | 5 PASS sur 8 évalués, 3 FAIL, 2 UNKNOWN. 62,5 %. Périmètre sans résultat évalué indéterminé |
| Imports et MAD | JSON invalide bloqué. 9 événements et 1 constat ajoutés, zéro au deuxième passage. Référence approuvée sur huit fenêtres et évaluation rattachée |
| Investigation | Création depuis CS-FIM-001, affectation, refus OPEN vers CLOSED, passage à TRIAGED, notes et refus concurrent 409 |
| Contrôle SOAR | Cinq playbooks. Auto-approbation 403, simulation sans accord 409, analyste demandeur et administrateur distinct, zéro action externe, rejeu 409, téléchargement JSON |
| Accès | Trois rôles, révocation, refus de quatre URL directes pour l’observateur sans requête protégée. Messages 401, 403, 409, 422, 429 et 503 testés unitairement. Tous ces codes n’ont pas été provoqués en direct |
| Interface | 15 vues sur 1920 × 1080, 1536 × 864, 1366 × 768, 820 × 1180 et 390 × 844. Aucun débordement horizontal du document. Défilement interne des tableaux larges. Comparaison visuelle par échantillonnage avec SOC et le détail F2 |
| Lisibilité | Contraste calculé de 6,89 pour #5eead4 sur #154940 et de 11,41 pour #b7ceca sur #0d1213. Focus partagé. Clavier testé à la connexion. Pas d’audit exhaustif d’accessibilité |
| Intégrité | SHA-256 du fichier database/cloudsentinel.db identique aux deux bornes, 2AB5812CF440A257DBE36F443DC8C729207B8DF90EB650A63A7B4C1915B06A6E. Aucune signature ciblée de secret dans dist. Ports 18081 et 15173 libérés |
| Services | FastAPI live et ready 200, Vite 5173 accessible. Trois conteneurs Wazuh en service, agent Windows démarré et deux entrées actives côté manager. Aucune ingestion déclenchée |

Les 27 figures et leurs légendes sont dans [l’index](../reports/frontend/f3_f4/captures/INDEX_CAPTURES.md). Les 75 variantes sont dans responsive. INTEGRITE_PNG.csv donne les dimensions et empreintes des 107 PNG, schémas inclus.

### Limites et suite

La vue Cloud est logique. LocalStack n’a pas été requalifié. La collecte directe CloudTrail et l’audit Prowler en environnement réel demanderaient une validation séparée côté intégration. Seuls les imports sont démontrés. Aucune politique contextuelle expérimentale activée. Aucun connecteur de réponse externe. Les durées sans effectif restent indéterminées. L’exercice FIM ne démontre pas tous les parcours de chacun des cinq playbooks. Les refus explicites par l’administrateur, modifications de fiche et associations complémentaires ne sont pas tous rejoués de bout en bout.

Périmètre proposé après validation humaine uniquement — dashboard/src, modifications du harnais et tests operations sous dashboard/tests, trois documents techniques et éventuellement les cinq sources SVG revues. Garder les preuves locales, comptes, copies, caches et binaires hors index. Aucun développement F5/F6.

## Recette de clôture du 14 décembre 2026

Références f46e249 et a962b6b. La campagne de clôture remplace les résultats de couverture ci-dessus. TypeScript et build réussis, 48/48 Vitest et 12/12 Playwright en 3,3 minutes. Les 47 tests unitaires et les 12 parcours antérieurs sont conservés. Les 75 contrôles responsive ont réussi. Contrôles supplémentaires des noms accessibles des champs visibles dans les 27 états, de Tab et Maj+Tab sur le champ JSON et de son contour de focus. Les autres contrôles clavier ne constituent pas un audit WCAG intégral. Les indicateurs locaux non calculables sur une sélection partielle sont signalés. Les données de posture et d’incidents restent issues des agrégats serveur.

### Vérification individuelle des playbooks

TestClient FastAPI sur copie privée indépendante, six dossiers par playbook. Deux comptes administrateurs distincts pour vérifier le refus d’auto-approbation indépendamment du rôle. Les tests navigateur couvrent aussi la demande par un analyste, la décision administrative et les refus observateur.

| Playbook | Preuve de recette | Simulation | Journal | Actions externes |
|---|---|---|---|---|
| auth-failures | Règle CS-AUTH-001 synthétique | 200 | 1 | 0 |
| windows-registry | Règle CS-FIM-001 | 200 | 1 | 0 |
| security-group | Évaluation synthétique liée à un constat EC2 FAIL | 200 | 1 | 0 |
| bucket-exposure | Évaluation synthétique liée à un constat S3 FAIL | 200 | 1 | 0 |
| iam-change | Signature synthétique CS-CLOUD-ACT-002 | 200 | 1 | 0 |

Pour chacun, refus de proposition à l’état OPEN et sur version obsolète (409), sans preuve compatible (422), auto-approbation (403), simulation avant accord, après rejet, après expiration, après modification du dossier ou du score d’une preuve et après consommation (409). Chaque succès restitue les étapes du catalogue, une seule entrée de résultat et une trace approval.simulated. Aucune exécution lors des refus. L’expiration est provoquée sur copie en antidatant l’échéance. Les tests portent sur le contrat de simulation. Ils ne valident ni une ingestion en production, ni tous les sélecteurs alternatifs, ni les cinq parcours complets par navigateur.

### Intégrité et disponibilité

Le SHA-256 du fichier réel a changé entre 21 h 12 min 33 s et 21 h 16 min 05 s. Les seules entrées supplémentaires dans l’audit réel lors de la comparaison avec la copie Playwright sont logout (204, 21 h 13 min 12 s) et login.success (200, 21 h 13 min 26 s). Cette dernière correspond au last_login et à l’heure de modification du fichier. L’origine de la session reste inconnue. Le proxy de test 15173 cible 18081 et les comptes de test sont absents de la base principale.

Les 22 tables métier étaient identiques à la copie Playwright avant les écritures de recette Cloud. Leurs empreintes logiques sont ensuite identiques entre le contrôle intermédiaire et la fin. Un seul compte réel, une session, 55 détections dont la détection de test historique, 8 actifs, 10 observations, 3 collectes, zéro événement Cloud, évaluation, incident, approbation ou simulation. Aucune trace de contamination par la campagne. La stabilité binaire du fichier réel sur toute la période ne peut pas être affirmée. Empreinte stable durant le test indépendant des playbooks. Aucune restauration.

FastAPI live et ready et Vite répondent 200. Trois conteneurs Wazuh en service, agent Windows démarré, deux entrées actives au manager. Ports de recette libérés. Les 107 PNG de la précédente campagne ont conservé leurs empreintes. Les preuves et journaux restent dans reports/frontend/cloture_f3_f4. Voir la [transmission](TRANSMISSION_FRONTEND_F5_F6.md).

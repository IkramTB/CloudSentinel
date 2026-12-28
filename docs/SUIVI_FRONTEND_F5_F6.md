# Réalisation F5 et F6 — 14 décembre 2026

## Audit initial

Branche master, backend f46e249, fondations a962b6b et supervision 6084abd. Aucun changement suivi initial. Espace libre D environ 8 Go. Lecture des instructions, des neuf documents de référence, du schéma OpenAPI hors ligne, des routes et permissions FastAPI, du client, des composants, des pages et du harnais existant.

La base principale database/cloudsentinel.db est au schéma 7 avec 55 détections, 8 actifs, 10 observations, 3 collectes, un compte, aucun incident, approbation, événement Cloud ou résultat SOAR. Références historiques 115 tests backend puis campagnes ultérieures, 48 Vitest, 12 Playwright, 75 contrôles F3/F4. Ne pas confondre avec les résultats de cette campagne.

## Plan

1. Réutiliser Page, Stats, Grid, Facts, Result et le client typé. Restreindre les routes par rôle et conserver l’autorité serveur.
2. Comptes, profil, audit, rétention explicite, santé et exports réels. Aucune écriture de recette sur la base principale.
3. Rejouer les parcours complets et les refus sur copies séparées, contrôler les empreintes, documenter les preuves, limites et guides.
4. Réserver tout commit à une validation ultérieure.

## Bilan vérifié le 15 décembre 2026

F5 apporte dix routes avec contrôle de rôle. Le profil et la sécurité sont communs. Les comptes, le journal, la matrice et la rétention sont réservés aux administrateurs. Les opérateurs accèdent aux exports et à la santé. Les comptes se filtrent par page. La synthèse indique sa borne. Les sessions restent en mémoire. Voir la [matrice des 69 opérations](MATRICE_TRACABILITE_COMPLETE.md).

### Tests et preuves sous reports/frontend/f5_f6

| Contrôle | Résultat | Fichier |
|---|---|---|
| Première copie Python | 106 succès, 17 échecs liés aux règles absentes | pytest.txt |
| Diagnostic et relance des échecs | 17 sur 17 | DIAGNOSTIC_PYTEST.md, pytest-failures.txt |
| Compilation Python et suite complète | 123 sur 123 en 53,10 s dont 115 de référence et 8 locaux | pytest-complete.txt, collect-complete.txt |
| TypeScript et build | Réussis, typecheck rejoué après ajout du scénario complémentaire | typecheck.txt, typecheck-post.txt, build.txt |
| Vitest | 59 sur 59 dont les 48 précédents | test.txt |
| Playwright | 16 sur 16 en 6,5 min, incluant les 12 précédents | final.txt |
| Playwright supplémentaire | 1 scénario sur 1 avec les cinq réponses, comptes distincts, journal et aucune action externe | catalogue.txt |
| Présentation | Trois rôles, 1 détection, 8 actifs, 10 observations, 2 incidents, 2 demandes, 1 simulation. Chrome testé sur 15174 et 18181 | demo-check.txt et demo-browser.txt |
| Responsive | 75 contrôles F3/F4 et 50 F5, plus les contrôles historiques F1/F2 | operations/responsive, responsive, reference |
| Disponibilité | FastAPI live et ready et Vite 200. Trois conteneurs Wazuh actifs, agent Windows en cours, deux entrées actives | services.txt |

Les scénarios SOC, investigation et administration sont répartis sur plusieurs sessions de test. Le parcours F4 vérifie la concurrence et la séparation des responsabilités. Le scénario complémentaire prépare cinq dossiers qualifiés sur copie, puis utilise réellement le navigateur pour proposer, approuver et simuler. Les cas d’expiration, d’altération et de refus individuels proviennent de la campagne API conservée dans reports/frontend/cloture_f3_f4/books.txt. Les trois collectes Moto n’ont signalé aucun changement. Les imports et le contrôle de déduplication utilisent des données synthétiques.

### Performances

Les ressources dist/assets représentent 1 057 710 octets bruts et 314 054 octets après gzip individuel, somme des fichiers incluant les modules différés. Mesure en développement sur Chrome local avec la copie du laboratoire, une observation par page. Connexion automatisée et apparition du SOC en 3 069 ms, administration en 381 ms, liste des comptes en 75 ms, rapports en 80 ms et état système en 79 ms. Les 14 requêtes API observées en début de scénario ont une médiane de 45,00 ms et un P95 au rang supérieur de 295,665 ms. Cet échantillon court peut inclure le réseau local et le cache. Il ne mesure ni un rendu graphique indépendant ni une montée en charge. Données dans performance.json et bundle.csv.

Repères historiques du bloc 8, sans nouvelle charge sur le service réel. Le mix maximal à 100 000 détections et 20 requêtes concurrentes avait un P95 de 2 800,974 ms. La médiane de recherche via TestClient passait de 68,628 à 19,040 ms après indexation. Sources sous reports/block8, evidence/http_load.csv et database_optimization.md.

### Reste soumis à validation

Les 33 figures sont accompagnées de légendes et d’un manifeste. Onze schémas ont leurs sources et exports. Le dossier reports/pfa_final_materials regroupe une sélection des preuves. Les fichiers backend non suivis identifiés lors du diagnostic restent en dehors du périmètre Git proposé. Aucun commit ni push. Voir les guides de démarrage, d’utilisation, de démonstration et le bilan de sécurité.

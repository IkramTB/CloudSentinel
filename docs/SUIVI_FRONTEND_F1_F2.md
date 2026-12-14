# CloudSentinel — suivi F1 et F2

**Clôture du 14 décembre 2026.** F1 et F2 validés. Les sections du 13 décembre retracent la mise en place. La recette de clôture ci-dessous est la référence finale. Voir l’[architecture](ARCHITECTURE_FRONTEND.md), le [design system](DESIGN_SYSTEM_CLOUDSENTINEL.md) et la [transmission F3/F4](TRANSMISSION_FRONTEND_F3_F4.md).

## Audit du 13 décembre 2026

État de départ sur master, commit f46e24941de4b9bf2f672b28362e0712f2d29549. Aucun frontend suivi ni manifeste npm trouvé dans le projet applicatif. Le dossier dashboard/src contient assets, components, pages et services vides. Pas de node_modules dans dashboard. Conserver cette structure et les travaux non suivis (outils backend, rapports, UML).

Références examinées — AGENTS.md, docs/CONTRATS_FRONTEND_CLOUDSENTINEL.md, ARCHITECTURE_BACKEND_FINALE.md, GUIDE_INSTALLATION_CLOUDSENTINEL.md, MATRICE_TRACABILITE.md, reports/block8/evidence/openapi_offline.json et routes_permissions.json, puis les routes et services FastAPI correspondants. Le schéma contient 69 opérations et 65 chemins. La référence de clôture indique 115 tests. La capture de validation ultérieure en indique 123. Aucun nouveau test exécuté pendant cet audit.

Windows expose Node 24.22.3 via le runtime de Codex, sans npm disponible dans le PATH. Aucune commande node ou npm disponible dans Ubuntu-24.04. Espace libre mesuré sur D, environ 8,6 Gio, et sur C, environ 62,3 Gio. Chrome et Edge sont disponibles. Le port 5173 était libre sous WSL. FastAPI répond HTTP 200 sur /health/ready au port 8001, également joignable depuis Windows. Pas de connexion au port 8000 prévu par le guide. Aucune origine CORS définie dans backend/.env. Le code refuse les origines génériques. Aucun changement serveur prévu.

## Versions installées le 13 décembre 2026

Installation Windows uniquement sous D:\CloudSentinel\dashboard. Distribution portable officielle Node.js 24.24.0 LTS x64 avec npm 11.21.3 dans .tools/node, empreinte vérifiée avant extraction. PATH limité à la session. Dépendances directes épinglées dans package.json, résolution dans package-lock.json et installation locale dans node_modules. Exclure outils, caches, sorties de compilation, fichiers locaux et traces des tests du suivi Git. Aucun navigateur supplémentaire prévu.

| Usage | Versions directes confirmées par npm ls |
|---|---|
| Interface | react 19.3.1, react-dom 19.3.1, react-is 19.3.1, react-router 8.5.4 |
| Données et présentation | @tanstack/react-query 5.108.7, zod 4.6.7, recharts 3.11.3, lucide-react 1.91.0 |
| Compilation | typescript 7.0.2, vite 8.4.2, @vitejs/plugin-react 6.3.1, tailwindcss 4.3.5, @tailwindcss/vite 4.3.5 |
| Déclarations | @types/react 19.3.3, @types/react-dom 19.3.0, @types/node 24.19.5 |
| Tests | vitest 5.1.2, jsdom 31.3.0, @testing-library/react 16.3.3, @testing-library/dom 10.4.2, @testing-library/user-event 14.6.15, @playwright/test 1.66.0 |

Contrôle préalable sur les métadonnées du registre npm et de l’index Node.js. Node 24.24 satisfait notamment jsdom et Vite. React Router accepte React à partir de 19.2.7, Recharts requiert react-is, et les plugins Tailwind et React ainsi que Vitest acceptent Vite 8. Installation sans --force ni --legacy-peer-deps. npm indique 152 paquets ajoutés et 159 audités, zéro vulnérabilité signalée lors de l’installation. Les 22 versions directes correspondent au plan. Le navigateur est Chrome déjà installé.

## Plan approuvé et exécuté

1. Après approbation, préparer le runtime local, verrouiller les versions et vérifier l’arbre npm. Tester le proxy en boucle locale vers les seules familles /api et /health.
2. F1 — définir les composants et le thème, le client central, les validations de réponse, l’authentification en mémoire, les gardes de route et le menu par rôle. Valider connexion, refus, expiration, révocation, nettoyage du cache et déconnexion.
3. F2 — réaliser SOC Overview, Threat Analytics, Detections et son détail, MITRE ATT&CK. Valider la provenance, les plages temporelles, le tri et les réponses incomplètes avec les contrats existants.
4. Tester par scénarios explicitement simulés, puis sur FastAPI isolé avec données temporaires. Tester les vues sur navigateur réel, clavier et tailles mobile, tablette et bureau. Réserver les appels au laboratoire actif aux lectures autorisées. Login et logout peuvent écrire en session et audit, utiliser une instance isolée pour ne pas modifier la base réelle.
5. Contrôler le bundle, les appels réseau, les erreurs, les captures anonymisées et l’état Git. Documenter dans reports/frontend/f1_f2 les résultats exécutés, leurs limites et les commandes réellement validées.

## Démarrage local sous PowerShell

Démarrer préalablement le backend existant si nécessaire. Vérifier sa readiness avant de lancer Vite. Ne pas démarrer une deuxième instance sur la base du laboratoire.

```powershell
Set-Location D:\CloudSentinel\dashboard
$env:Path = "$PWD\.tools\node;$env:Path"
$env:npm_config_cache = "$PWD\.tools\cache"
$env:CS_API_PORT = '8001'
npm.cmd run dev
```

URL http://127.0.0.1:5173/login. Arrêt avec Ctrl+C dans le terminal propriétaire. Si le serveur en arrière-plan de la livraison est encore actif, utiliser directement son URL. Pour l’arrêter, relever le PID sur le port 5173 et vérifier que le processus appartient au dossier dashboard avant de le stopper. HMR désactivé pour conserver la restriction des scripts intégrés à la politique CSP. Après modification locale, recharger la page et se reconnecter.

Sur une nouvelle copie, restaurer le Node portable Windows x64 depuis la distribution officielle 24.24.0 vérifiée sous .tools/node, puis exécuter npm.cmd ci avec le fichier package-lock.json. Cette étape n’est pas nécessaire ici.

## Vérification de clôture du 14 décembre 2026

Depuis dashboard avec le même PATH, Chrome et Edge installés, WSL Ubuntu-24.04 et le venv backend du laboratoire. Vérifier que les ports 15173 et 18081 sont libres, que la base est en version 7 et qu’un administrateur est actif. Les scénarios dépendent du jeu validé avec 55 détections et TEST-001. Archiver le répertoire local reports/frontend/cloture_f1_f2 avant réexécution pour préserver les preuves précédentes.

```powershell
$env:CS_LAYOUT = 'cloture'
Get-FileHash ..\database\cloudsentinel.db -Algorithm SHA256
npm.cmd run typecheck
npm.cmd run build
npm.cmd test
npm.cmd run test:e2e
Get-FileHash ..\database\cloudsentinel.db -Algorithm SHA256
```

La sélection cloture réunit le contrôle des formats de toutes les pages et les scénarios de connexion avancés. Sans ce mode, la suite par défaut contient cinq parcours. Le serveur Playwright lance Vite 15173 avec CS_API_PORT=18081. Le script tests/isolated_api.py ouvre la source en mode ro et crée une copie avec SQLite backup sous WSL. Les comptes temporaires et les mutations de session utilisent exclusivement cette copie. La clé de test est générée pour chaque exécution et fournie par l’entrée standard. Ne pas activer traces ou vidéos contenant des informations d’authentification.

| Exigence | Vérification réalisée | Résultat |
|---|---|---|
| Typage et distribution | TypeScript sans émission et build Vite, 3 045 modules | Réussis |
| Contrats, états, cache, erreurs, composants et matrice | Vitest, 3 fichiers | 32/32 |
| Connexion, analyse, recherche, détail, MITRE, déconnexion | Playwright | 1/1 |
| Navigation et rôles admin, analyst, observer | Playwright | 3/3 |
| Refus, ressource interdite et session révoquée | FastAPI isolé, 401, 403 et 204 puis 401 | 1/1 |
| Clavier, visibilité, mouvement réduit, chargement, déconnexion réseau et reprise | Chrome | 1/1 |
| Style de remplissage automatique | Pseudo-état forcé par DevTools dans Chrome et Edge | 2/2 |

Total Playwright de 8/8. Tailles de fenêtre vérifiées à 1920 × 1080, 1536 × 864, 1366 × 768, 820 × 1180 et 390 × 844. Les captures pleine page peuvent être plus hautes que la fenêtre. Le contrôle autofill ne mobilise pas de coffre personnel. Aucun audit exhaustif de conformité WCAG, de production ou de tous les navigateurs.

### Intégrité et environnement

Le 14 décembre, pendant la campagne d’authentification puis séparément pendant la clôture, l’empreinte avant et après chaque campagne est identique. La valeur change entre les campagnes. Une connexion réussie est auditée à 20 h 24 min 45 s, heure de Paris. Elle suffit à rendre plausible une modification du fichier, sans établir son origine exclusive. La clôture entre 20 h 27 min 15 s et 20 h 28 min 44 s présente le SHA-256 suivant aux deux relevés.

`2AB5812CF440A257DBE36F443DC8C729207B8DF90EB650A63A7B4C1915B06A6E`

Lecture seule avant clôture, integrity_check ok, 55 détections, 8 actifs, 10 observations CSPM, 3 collectes et 0 incident. FastAPI sur 8001 répond HTTP 200 aux deux sondes, Vite sur 5173 répond HTTP 200 sur /login. Les trois conteneurs Wazuh sont démarrés, le Manager signale un agent actif et WazuhSvc fonctionne. Aucun déclenchement d’ingestion ni test d’alerte de bout en bout.

### Preuves locales conservées hors Git

Sous reports/frontend, les références esthétiques sont authentification_finale/captures, validation_visuelle/finale/captures pour SOC Overview et harmonisation/captures pour Analytics, Detections, le détail et MITRE. Le dossier cloture_f1_f2 regroupe les journaux typecheck.txt, build.txt, test.txt, playwright.txt, sqlite_sha256.txt et 49 PNG de contrôle répartis dans captures, verification/captures et verification/recette. Les sources HTML des deux schémas d’architecture et de session sont versionnées. Le script historique tests/export.mjs requiert les journaux locaux de la première campagne pour régénérer ses illustrations.

Les tests automatisés restent distincts de l’acceptation graphique accordée par l’utilisateur. Les modules F3 et F4 restent à planifier.

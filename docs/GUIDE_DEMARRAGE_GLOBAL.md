# Démarrage local CloudSentinel

## Préparation

Windows 11, Docker Desktop avec moteur Linux, WSL2 Ubuntu-24.04, Python 3.12, backend/.venv et dashboard/.tools/node existants. Le dépôt complet comprend backend, detection_engine/rules à la racine, database, dashboard et infrastructure. Les tests Pytest nécessitent également les outils locaux décrits dans [le diagnostic](../reports/frontend/f5_f6/DIAGNOSTIC_PYTEST.md). Ne pas installer ni migrer automatiquement.

### Windows, PowerShell

Ouvrir Docker Desktop. Dans la racine du projet, vérifier les conteneurs, l’agent et les processus déjà présents.

```powershell
Set-Location D:\CloudSentinel
docker.exe ps -a --filter name=wazuh
Get-Service WazuhSvc
Get-NetTCPConnection -State Listen | Where-Object LocalPort -In 5173,8001,4566,15173,18081,15174,18181
wsl.exe -d Ubuntu-24.04
```

Ne pas relancer une instance disponible. Si le laboratoire Wazuh doit être démarré, utiliser uniquement la pile existante autorisée. Depuis son répertoire infrastructure/wazuh-docker/single-node, vérifier docker compose ps puis docker compose start si les conteneurs existent et sont arrêtés. Ne pas recréer les volumes.

### Ubuntu

```bash
cd /mnt/d/CloudSentinel/backend
ss -ltnp
getent hosts wazuh.indexer
curl --resolve wazuh.dashboard:443:127.0.0.1 --cacert ../infrastructure/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem -sS -o /dev/null -w '%{http_code}\\n' https://wazuh.dashboard/
source .venv/bin/activate
curl -fsS http://127.0.0.1:8001/health/live
curl -fsS http://127.0.0.1:8001/health/ready
```

En cas d’absence du backend et seulement si le port et la base sont disponibles, après vérification des variables locales et des certificats du Manager et de l’Indexer, lancer depuis backend avec la base v7 existante.

```bash
CLOUDSENTINEL_PROFILE=development .venv/bin/python -B -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

La sonde ready agrège SQLite, administrateur actif et contrôles Wazuh. Si elle échoue, examiner DNS, noms présents sur les certificats, autorités de confiance, heure et services. Pour cette pile, wazuh.indexer doit résoudre 127.0.0.1 dans WSL. Ne désactiver aucune vérification TLS. Une sonde amont peut rester en cache 15 secondes.

### Frontend, autre terminal PowerShell

```powershell
Set-Location D:\CloudSentinel\dashboard
$env:Path="$PWD\.tools\node;$env:Path"
$env:CS_API_PORT='8001'
npm.cmd run dev
```

Utiliser http://127.0.0.1:5173. Le proxy transmet /api et /health. Les ports applicatifs acceptés sont 8000 et 8001. Les ports 18081 et 18181 sont réservés aux processus isolés. Le rechargement complet impose une connexion. Si un ancien serveur est actif, vérifier d’abord la version affichée, le rafraîchissement automatique est désactivé. Arrêter avec Ctrl+C uniquement dans le terminal de l’instance que vous avez lancée.

### Moto facultatif

Les données de démonstration utilisent l’inventaire Moto déjà enregistré. Pour une campagne Cloud distincte, vérifier la disponibilité de 127.0.0.1:4566. Si le port est libre et le simulateur nécessaire, utiliser depuis la racine WSL le lancement local qualifié.

```bash
env -i HOME=$(mktemp -d) PATH=/usr/bin:/bin AWS_EC2_METADATA_DISABLED=true MOTO_ACCOUNT_ID=000000000000 reports/block8/lab/.moto-venv/bin/python -B -c 'import moto.iam.models,moto.s3.models,moto.ec2.models; from moto.server import main; main()' -H 127.0.0.1 -p 4566
```

Une instance neuve peut être vide. Se référer au [protocole du laboratoire](../reports/VALIDATION_CSPM_LAB_20261213.md). Les tests attendent les ressources qualifiées. Aucun identifiant AWS personnel. Fermer avec Ctrl+C dans le terminal propriétaire.

### Recette isolée

Ne pas utiliser ces commandes sur l’interface principale. Dans dashboard avec le Node local, vérifier les ports 15173 et 18081 libres. Sauvegarder les preuves si les mêmes noms doivent être réutilisés. Les scénarios sont séquentiels et le projet dispose d’une limite de connexions par minute.

```powershell
npm.cmd run typecheck
npm.cmd run build
npm.cmd run test
$env:CS_LAYOUT='f5_f6'
npm.cmd run test:e2e
$env:CS_LAYOUT='portfolio'
npm.cmd run test:e2e -- --grep portfolio
```

Les deux profils écrivent dans des copies WSL distinctes. Le second prépare les cinq dossiers avant navigation. Pour la présentation au jury, suivre plutôt le [guide de démonstration](GUIDE_DEMONSTRATION_PFA.md).

#!/usr/bin/env python3
"""Rejoue les 17 scenarios E2E sur une copie SQLite et un frontend isoles."""
import ast
import base64
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime
from pathlib import Path
from uuid import uuid4

ROOT = Path("/mnt/d/CloudSentinel")
DASH = ROOT / "dashboard"
SOURCE = DASH / ".artifacts/recette-mad-finale-20261227_052634_69cab791"
VITE = DASH / "vite.recette-finale-2712.config.ts"
PORT_API = 18091
PORT_UI = 15183


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def storage():
    for path, minimum in (("/mnt/c", 15), ("/mnt/d", 30)):
        free = shutil.disk_usage(path).free / 1024**3
        print(f"{path}: {free:.3f} Gio libres", flush=True)
        need(free > minimum, f"Stockage insuffisant : {path}")


def snapshot():
    path = (ROOT / "database/cloudsentinel.db").resolve()
    need(path.is_file(), "Base principale absente")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=10)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
        need(integrity == "ok", "Integrite SQLite en echec")
        sha = hashlib.sha256()
        for line in db.iterdump():
            sha.update((line + "\n").encode("utf-8"))
        return {"integrity": integrity, "logical_sha256": sha.hexdigest(),
                "detections": db.execute("SELECT COUNT(*) FROM detections").fetchone()[0],
                "cloud_events": db.execute("SELECT COUNT(*) FROM cloud_events").fetchone()[0]}


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def ports_free():
    for port in (PORT_API, PORT_UI):
        s = subprocess.check_output(["ss", "-H", "-lntp", f"sport = :{port}"], text=True)
        need(not s.strip(), f"Port WSL {port} occupe ; aucun processus arrete")


def ignored(relative):
    return subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", relative]).returncode == 0


def prepare(tag, report, target):
    """Never edit the previously validated recipe or project source."""
    for name in ("live.spec.ts", "operations.ts", "office.ts", "isolated_api.py"):
        need((SOURCE / name).is_file(), f"Recette finale introuvable : {SOURCE / name}")
    need(VITE.is_file(), "Configuration Vite isolee introuvable")
    vite = VITE.read_text(encoding="utf-8")
    need("18091" in vite and "127.0.0.1" in vite and "proxy" in vite and "__ISOLATED__" in vite,
         "Configuration Vite isolee non confirmee")
    need((DASH / ".tools/node/node.exe").is_file(), "Node.js Windows local absent")
    need((DASH / "node_modules/@playwright/test/cli.js").is_file(), "Playwright absent")
    live = (SOURCE / "live.spec.ts").read_text(encoding="utf-8")
    for marker in ("18091", "15183", "SOAR_EMAIL=0", "CLOUDSENTINEL_SOAR_MOTO=0", "CS_EXPECTED_DETECTIONS"):
        need(marker in live, f"Protection ou reference absente dans la recette : {marker}")
    api = (SOURCE / "isolated_api.py").read_text(encoding="utf-8")
    for marker in ("mode=ro", "src.backup(dst)", "database.DATABASE_DIR = copy.parent",
                   "database.DATABASE_PATH = copy", "Isolation SQLite non",
                   'CLOUDSENTINEL_RETENTION_APPLY"] = "false"', "port=18091",
                   'host="127.0.0.1"'):
        need(marker in api, f"Protection SQLite absente : {marker}")
    # Redirect the already validated isolated API's temporary SQLite copy to a fresh ignored path.
    parsed = ast.parse(api)
    calls = [n for n in ast.walk(parsed) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
             and n.func.value.id == "tempfile" and n.func.attr == "mkdtemp"]
    need(len(calls) == 1, "Dossier temporaire API ambigu")
    old_call = ast.get_source_segment(api, calls[0])
    need(old_call and api.count(old_call) == 1, "Appel mkdtemp ambigu")
    api = api.replace(old_call, f"tempfile.mkdtemp(prefix='cs-ui-', dir={str(report / 'private')!r})", 1)
    ast.parse(api)

    rel_report = report.relative_to(ROOT).as_posix()
    rel_target = target.relative_to(DASH).as_posix()
    prepared = {}
    for path in SOURCE.iterdir():
        if not path.is_file() or path.suffix not in (".py", ".ts"):
            continue
        if path.name.startswith("playwright") and path.name.endswith(".config.ts"):
            continue
        content = api if path.name == "isolated_api.py" else path.read_text(encoding="utf-8")
        if path.suffix == ".ts":
            # Retain evidence paths within this new report; no prior screenshots overwritten.
            content = re.sub(r"\.\./reports?/", "../" + rel_report + "/evidence/", content)
        if path.name == "live.spec.ts":
            content, count = re.subn(r"\.artifacts/[^\s'\x22]+/isolated_api\.py",
                                     rel_target + "/isolated_api.py", content)
            need(count == 1, "Commande de lancement API isolee ambigue")
            content, count = re.subn(r"TMPDIR=[^\s'\x22]+",
                                     "TMPDIR=" + str(report / "private"), content)
            need(count == 1, "TMPDIR de la recette ambigu")
        if path.suffix == ".py":
            ast.parse(content)
        prepared[path.name] = content

    # Use the existing dedicated proxy, not the main Vite configuration.
    config = """import {defineConfig} from '@playwright/test'
export default defineConfig({
 testDir:'.',testMatch:'**/*.spec.ts',workers:1,retries:0,timeout:90000,
 reporter:'list',expect:{timeout:15000},
 use:{baseURL:'http://127.0.0.1:15183',locale:'fr-FR',channel:'chrome',headless:true,trace:'off',screenshot:'off',video:'off',viewport:{width:1500,height:960}},
 webServer:{cwd:process.cwd(),command:'npm run dev -- --config vite.recette-finale-2712.config.ts --host 127.0.0.1 --port 15183 --strictPort --bypass-lock',url:'http://127.0.0.1:15183',env:{CS_API_PORT:'18091'},reuseExistingServer:false}
})
"""
    prepared["playwright-revalidation.config.ts"] = config

    # Protect the isolated account database and all new test evidence from accidental commits.
    need(ignored(target.relative_to(ROOT).as_posix() + "/live.spec.ts"), "Repertoire .artifacts non ignore par Git")
    if not (ignored(rel_report + "/private/validation.db") and ignored(rel_report + "/result.json")):
        exclude = ROOT / ".git/info/exclude"
        need(exclude.is_file(), "Fichier .git/info/exclude absent")
        rule = "/" + rel_report + "/"
        with exclude.open("a", encoding="utf-8") as f:
            f.write("\n" + rule + "\n")
        need(ignored(rel_report + "/private/validation.db") and ignored(rel_report + "/result.json"), "Protection Git non confirmee")
    report.mkdir(parents=True, exist_ok=False)
    (report / "private/windows-temp").mkdir(parents=True)
    target.mkdir(parents=True, exist_ok=False)
    for name, content in prepared.items():
        (target / name).write_text(content, encoding="utf-8")
    print("RECETTE ISOLEE PREPAREE :", target, flush=True)
    print("RAPPORT :", report, flush=True)


def powershell(report, target, baseline):
    # Windows node.exe and browser are already installed. This process inherits no changes
    # to the user's PowerShell session or to the production services.
    wrel = target.relative_to(DASH).as_posix().replace("/", "\\")
    wreport = "D:\\CloudSentinel\\" + report.relative_to(ROOT).as_posix().replace("/", "\\")
    script = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
Set-Location 'D:\CloudSentinel\dashboard'
$env:Path = "$PWD\.tools\node;$env:Path"
$env:CS_API_PORT = '18091'
$env:CS_LAYOUT = 'f5_f6'
$env:CS_PFA = '0'
$env:CS_DIAGNOSTIC = '0'
Remove-Item Env:CS_QUICK -ErrorAction SilentlyContinue
$env:SOAR_EMAIL = '0'
$env:CLOUDSENTINEL_SOAR_MOTO = '0'
$env:CLOUDSENTINEL_RETENTION_APPLY = 'false'
$env:CS_EXPECTED_DETECTIONS = '__DETECTIONS__'
$node = "$PWD\.tools\node\node.exe"
$config = "$PWD\__CONFIG__"
$report = '__REPORT__'
$env:TEMP = "$report\private\windows-temp"
$env:TMP = $env:TEMP
foreach ($disk in @('C','D')) {
    $free = (Get-PSDrive -Name $disk).Free / 1GB
    $minimum = if ($disk -eq 'C') { 15 } else { 30 }
    Write-Host "$disk : $([math]::Round($free,3)) Gio"
    if ($free -le $minimum) { throw 'Stockage insuffisant' }
}
foreach ($port in @(18091,15183)) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "STOP : port $port deja occupe"
    }
}
& $node --version
& $node -e "if(typeof require('node:util').styleText!=='function')process.exit(1)"
if ($LASTEXITCODE -ne 0) { throw 'Version Node incompatible' }
Write-Host '===== LISTE DES 17 SCENARIOS ====='
$ErrorActionPreference = 'Continue'
$listing = & $node .\node_modules\@playwright\test\cli.js test --config="$config" --list 2>&1
$listCode = $LASTEXITCODE
$listing | Tee-Object -FilePath "$report\playwright-list.txt"
if ($listCode -ne 0 -or ($listing -join "`n") -notmatch 'Total:\s+17 tests') {
    Write-Host 'STOP : liste des scenarios inattendue'
    exit 2
}
Write-Host '===== EXECUTION INTEGRALE ====='
& $node .\node_modules\@playwright\test\cli.js test --config="$config" --workers=1 --retries=0 --reporter=list --output="$report\test-results" 2>&1 |
    Tee-Object -FilePath "$report\playwright.txt"
$code = $LASTEXITCODE
Write-Host "CODE PLAYWRIGHT : $code"
exit $code
'''
    script = script.replace("__DETECTIONS__", str(baseline["detections"]))
    script = script.replace("__CONFIG__", wrel + "\\playwright-revalidation.config.ts")
    script = script.replace("__REPORT__", wreport)
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]).returncode


def reported_passes(report):
    path = report / "playwright.txt"
    if not path.is_file():
        return None
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    output = raw.decode(encoding, errors="replace")
    matches = re.findall(r"(?m)^\s*(\d+) passed(?:\s|$)", output)
    return int(matches[-1]) if matches else None


def main():
    need(Path.cwd().resolve() == ROOT.resolve(), "Lancer depuis /mnt/d/CloudSentinel")
    need(shutil.which("powershell.exe"), "Interop WSL / PowerShell indisponible")
    storage()
    ports_free()
    tag = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid4().hex[:8]
    report = ROOT / "reports/validation-finale-e2e-20261227" / ("revalidation-mitre-" + tag)
    target = DASH / ".artifacts" / ("revalidation-mitre-" + tag)
    baseline = snapshot()
    prepare(tag, report, target)
    write_json(report / "database-before.json", baseline)
    print("REFERENCE SQLITE :", json.dumps(baseline), flush=True)
    print("Ne pas utiliser le dashboard principal pendant la recette.", flush=True)
    code = None
    try:
        code = powershell(report, target, baseline)
    finally:
        after = snapshot()
        write_json(report / "database-after.json", after)
        unchanged = after == baseline
        print("INTEGRITE SQLITE :", after["integrity"], flush=True)
        print("BASE PRINCIPALE INCHANGEE :", unchanged, flush=True)
        print("PREUVES :", report, flush=True)
        passed = reported_passes(report)
        print("SCENARIOS REUSSIS :", passed if passed is not None else "non confirme", flush=True)
        write_json(report / "result.json", {"playwright_exit_code": code,
                                             "passed": passed, "expected": 17,
                                             "database_unchanged": unchanged})
        storage()
    # Exit zero only if the entire Playwright run passed and the database is unchanged.
    if code == 0 and passed == 17 and unchanged:
        print("PLAYWRIGHT : 17/17 ; REVALIDATION REUSSIE", flush=True)
        return 0
    print("VALIDATION INCOMPLETE : consulter les journaux ; aucune restauration automatique", flush=True)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        sys.exit("STOP : " + str(exc))

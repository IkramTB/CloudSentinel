#!/usr/bin/env python3
"""CloudSentinel: panneau MITRE global sans modifier les historiques Wazuh."""
import argparse
import ast
import difflib
import hashlib
import json
import os
import shutil
import tempfile
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

ROOT = Path("/mnt/d/CloudSentinel")
BACKUPS = Path("reports/sauvegardes_manuelles")
PREFIX = "mitre_coverage_"
MODULE = "backend/app/services/mitre_coverage.py"
TEST = "backend/tests/test_mitre_coverage.py"
API = "backend/app/api/soc.py"
CONTRACT = "dashboard/src/services/contracts.ts"
PAGE = "dashboard/src/pages/Dashboard.tsx"
APP = "dashboard/src/App.tsx"

SERVICE_SOURCE = r'''"""Couverture des associations MITRE configurees, hors historique."""
import re

from app.services import advanced_detection as advanced
from app.services.advanced_mitre import MITRE_MAPPING_VERSION, mitre_reference
from app.services.detection_engine.rule_engine import RuleEngine


def catalog_coverage():
    groups = {source: [] for source in ("wazuh", "aws", "kubernetes")}
    seen = set()

    def add(source, rule_id, reference):
        if rule_id in seen:
            raise ValueError("Identifiant de regle duplique : " + rule_id)
        seen.add(rule_id)
        technique = reference.get("technique_id") if isinstance(reference, dict) else None
        if not isinstance(technique, str) or not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", technique):
            technique = None
        groups[source].append({"rule_id": rule_id, "technique": technique})

    for rule in RuleEngine().get_enabled_rules():
        add("wazuh", rule["id"], rule.get("mitre"))

    for signatures in (advanced.SIGNATURES, advanced.CONTEXTUAL_SIGNATURES):
        for (service, _), (rule_id, _) in signatures.items():
            source = "kubernetes" if service == "kubernetes" else "aws"
            add(source, rule_id, mitre_reference(rule_id))

    for source, rules in (
        ("aws", (advanced.AUTH_FAILURE_SIGNATURE, advanced.AUTH_REPEAT_SIGNATURE)),
        ("kubernetes", (advanced.KUBE_FAILURE_SIGNATURE, advanced.KUBE_REPEAT_SIGNATURE)),
    ):
        for rule_id, _ in rules:
            add(source, rule_id, mitre_reference(rule_id))

    sources = []
    for source, rules in groups.items():
        sources.append({
            "source": source,
            "total_rules": len(rules),
            "mapped_rules": sum(row["technique"] is not None for row in rules),
            "techniques": sorted({row["technique"] for row in rules if row["technique"]}),
            "rules": sorted(rules, key=lambda row: row["rule_id"]),
        })
    total = sum(s["total_rules"] for s in sources)
    mapped = sum(s["mapped_rules"] for s in sources)
    return {
        "kind": "configured_detection_rules",
        "mapping_version": MITRE_MAPPING_VERSION,
        "total_rules": total,
        "mapped_rules": mapped,
        "unmapped_rules": total - mapped,
        "techniques": sorted({technique for s in sources for technique in s["techniques"]}),
        "coverage_rate": mapped / total if total else None,
        "sources": sources,
    }
'''

TEST_SOURCE = '''from test_security import secured
from test_cloud import cloud
from test_cloud_advanced import advanced

from app.services.mitre_coverage import catalog_coverage


def test_mitre_catalog_coverage():
    result = catalog_coverage()
    assert result["total_rules"] == 24
    assert result["mapped_rules"] == 19
    assert result["unmapped_rules"] == 5
    assert result["coverage_rate"] == 19 / 24
    assert set(result["techniques"]) == {
        "T1110", "T1112", "T1098.001", "T1098.003", "T1136.003",
        "T1087.004", "T1530", "T1685.002", "T1578.002", "T1686.001",
    }
    assert {s["source"]: (s["total_rules"], s["mapped_rules"])
            for s in result["sources"]} == {
        "wazuh": (5, 4), "aws": (17, 15), "kubernetes": (2, 0),
    }
    assert {r["rule_id"] for s in result["sources"] for r in s["rules"]
            if r["technique"] is None} == {
        "CS-DB-001", "CS-CLOUD-ACT-001", "CS-CLOUD-ACT-016",
        "CS-K8S-001", "CS-K8S-002",
    }


def test_mitre_coverage_api(advanced):
    client, headers = advanced
    endpoint = "/api/dashboard/mitre/coverage"
    response = client.get(endpoint, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json() == catalog_coverage()
    denied = client.get(endpoint, headers={"Authorization": "Bearer invalid-coverage-token"})
    assert denied.status_code in (401, 403)
    historical = client.get("/api/dashboard/mitre", headers=headers)
    assert historical.status_code == 200, historical.text
    assert historical.json()["source"] == "wazuh"
'''

CONTRACT_SOURCE = """const mitreCoverageSource=z.object({source:z.enum(['wazuh','aws','kubernetes']),total_rules:count,mapped_rules:count,techniques:z.array(str),rules:z.array(z.object({rule_id:str,technique:str.nullable()}))})
export const mitreCoverage=z.object({kind:z.literal('configured_detection_rules'),mapping_version:str,total_rules:count,mapped_rules:count,unmapped_rules:count,techniques:z.array(str),coverage_rate:n.min(0).max(1).nullable(),sources:z.array(mitreCoverageSource)})
"""

PAGE_SOURCE = """function MitreCatalogueCoverage(){
 const coverage=useApi(base+'mitre/coverage',c.mitreCoverage)
 const labels={wazuh:'Wazuh · Windows et PostgreSQL',aws:'AWS CloudTrail',kubernetes:'Kubernetes'} as const
 return <Panel title="Couverture MITRE ATT&CK · catalogue" wide aside={<small>Règles configurées</small>}>
 <Result q={coverage}>{r=><>
  <div className="strip">
   <Kpi title="Identifiants MITRE distincts" value={r.techniques.length} hint="Techniques et sous-techniques" icon={Crosshair}/>
   <Kpi title="Règles mappées" value={r.mapped_rules+'/'+r.total_rules} hint="Catalogue de détection" icon={ShieldCheck}/>
   <Kpi title="Taux de règles associées" value={r.coverage_rate===null?'—':(100*r.coverage_rate).toLocaleString('fr-FR',{maximumFractionDigits:1})+' %'} hint="Hors historique" icon={Layers}/>
   <Kpi title="Non attribuées" value={r.unmapped_rules} hint="Règles sans correspondance" icon={Activity}/>
  </div>
  <div className="sources">{r.sources.map(s=><div key={s.source}><span>{labels[s.source]}<small>{s.techniques.length} identifiants MITRE distincts</small></span><b>{s.mapped_rules}/{s.total_rules} règles associées</b></div>)}</div>
  <details><summary>Afficher toutes les associations du catalogue</summary>
   <div className="scroll"><table><thead><tr><th>Source</th><th>Règle</th><th>MITRE ATT&CK</th></tr></thead><tbody>{r.sources.flatMap(s=>s.rules.map(rule=><tr key={rule.rule_id}><td>{labels[s.source]}</td><td>{rule.rule_id}</td><td>{rule.technique??'Non attribuée'}</td></tr>))}</tbody></table></div>
  </details>
  <small>Correspondances configurées, non une preuve d'attaque ni un taux de couverture de l'ensemble du référentiel MITRE. Les graphiques ci-dessous restent limités aux détections Wazuh observées.</small>
 </>}</Result></Panel>
}

export function Mitre({op=false}:{op?:boolean}={}){
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def normalized(raw):
    return raw.decode("utf-8").replace("\r\n", "\n")


def encode_like(new, raw):
    # Unchanged lines retain their original line endings, including mixed EOLs.
    old = raw.decode("utf-8").splitlines(True)
    a = [line.replace("\r\n", "\n") for line in old]
    b = new.splitlines(True)
    result = []
    for tag, i, j, k, l in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            result.extend(old[i:j])
        else:
            local = old[i:j] or old[max(0, i-1):i] or old[i:i+1]
            eol = "\r\n" if local and local[0].endswith("\r\n") else "\n"
            result.extend(line.replace("\n", eol) for line in b[k:l])
    return "".join(result).encode("utf-8")


def replace_once(s, old, new, path):
    require(s.count(old) == 1, f"Ancre absente ou ambigue : {path}: {old[:90]}")
    return s.replace(old, new, 1)


def prepare(root):
    before, after = {}, {}
    for rel in (API, CONTRACT, PAGE, APP):
        path = root / rel
        require(path.is_file() and not path.is_symlink(), f"Fichier absent ou lien : {rel}")
        before[rel] = path.read_bytes()
    for rel in (MODULE, TEST):
        require((root / rel).parent.is_dir(), f"Repertoire absent : {rel}")
        require(not (root / rel).exists() and not (root / rel).is_symlink(),
                f"Fichier deja present : {rel}. Utiliser --verify si deja applique.")
        before[rel] = None

    text = normalized(before[API])
    require('Operator = Annotated[dict, Depends(require("cloud_read"))]' in text,
            "Permission cloud_read non confirmee")
    text = replace_once(text, "from app.services.collectors.base import SOURCES",
                        "from app.services.collectors.base import SOURCES\nfrom app.services.mitre_coverage import catalog_coverage", API)
    anchor = '@router.get("/dashboard/mitre/timeline")'
    text = replace_once(text, anchor, '@router.get("/dashboard/mitre/coverage")\ndef mitre_coverage(user: Operator):\n    return read(catalog_coverage)\n\n\n' + anchor, API)
    after[API] = encode_like(text, before[API])

    text = normalized(before[CONTRACT])
    anchor = "export const techniques="
    text = replace_once(text, anchor, CONTRACT_SOURCE + anchor, CONTRACT)
    after[CONTRACT] = encode_like(text, before[CONTRACT])

    text = normalized(before[PAGE])
    text = replace_once(text, "export function Mitre(){\n", PAGE_SOURCE, PAGE)
    start = text.index("export function Mitre(")
    anchor = ' <Result q={all}>{r=><div className="strip">'
    text = text[:start] + replace_once(text[start:], anchor,
        ' {op&&<MitreCatalogueCoverage/>}\n' + anchor, PAGE)
    after[PAGE] = encode_like(text, before[PAGE])

    text = normalized(before[APP])
    require("const op=user.role!=='observer'" in text, "Roles frontend non confirmes")
    text = replace_once(text, '<Route path="/mitre" element={<Mitre/>}/>',
                        '<Route path="/mitre" element={<Mitre op={op}/>}/>', APP)
    after[APP] = encode_like(text, before[APP])
    after[MODULE] = SERVICE_SOURCE.encode("utf-8")
    after[TEST] = TEST_SOURCE.encode("utf-8")

    advanced_file = root / "backend/app/services/advanced_detection.py"
    mapping_file = root / "backend/app/services/advanced_mitre.py"
    for path in (advanced_file, mapping_file):
        require(path.is_file(), f"Dependance absente : {path}")
    require("def mitre_reference(" in normalized(mapping_file.read_bytes()), "Mapping MITRE absent")
    advanced_ast = ast.parse(advanced_file.read_bytes())
    names = {target.id for node in advanced_ast.body if isinstance(node, ast.Assign)
             for target in node.targets if isinstance(target, ast.Name)}
    needed = {"SIGNATURES", "CONTEXTUAL_SIGNATURES", "AUTH_FAILURE_SIGNATURE",
              "AUTH_REPEAT_SIGNATURE", "KUBE_FAILURE_SIGNATURE", "KUBE_REPEAT_SIGNATURE"}
    require(needed <= names, f"Catalogue avance incompatible : {needed - names}")
    for rel, data in after.items():
        if rel.endswith(".py"):
            ast.parse(data, filename=rel)
    return before, after


def snapshot(root):
    path = (root / "database/cloudsentinel.db").resolve()
    require(path.is_file(), "Base SQLite principale absente")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=10)) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        require(integrity == "ok", "Integrite SQLite en echec")
        digest = hashlib.sha256()
        for line in conn.iterdump():
            digest.update((line + "\n").encode("utf-8"))
        return {"integrity": integrity, "logical_sha256": digest.hexdigest(),
                "detections": conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0],
                "cloud_events": conn.execute("SELECT COUNT(*) FROM cloud_events").fetchone()[0]}


def storage():
    for path, minimum in (("/mnt/c", 15), ("/mnt/d", 30)):
        free = shutil.disk_usage(path).free / 1024**3
        print(f"{path}: {free:.3f} Gio libres")
        require(free > minimum, f"Stockage insuffisant : {path}")


def current(root, rel):
    p = root / rel
    return p.read_bytes() if p.is_file() else None


def write_exclusive(path, data):
    with path.open("xb") as file:
        file.write(data)


def replace_file(path, data):
    # Prepare the replacement in the same directory, then replace atomically.
    with tempfile.NamedTemporaryFile(prefix=".mitre-coverage-", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            f.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        if path.exists():
            os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def apply(root, before, after):
    db_before = snapshot(root)
    folder = root / BACKUPS / (PREFIX + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    folder.mkdir(parents=True, exist_ok=False)
    for rel, data in before.items():
        if data is not None:
            copy = folder / "original" / rel
            copy.parent.mkdir(parents=True, exist_ok=True)
            write_exclusive(copy, data)
    manifest = {"before": {rel: sha(data) if data is not None else None for rel, data in before.items()},
                "after": {rel: sha(data) for rel, data in after.items()}, "database": db_before}
    write_exclusive(folder / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
    for rel, data in before.items():
        require(current(root, rel) == data, f"Fichier modifie depuis le controle : {rel}")
    done = []
    try:
        for rel, data in after.items():
            path = root / rel
            require(current(root, rel) == before[rel], f"Modification concurrente : {rel}")
            if before[rel] is None:
                write_exclusive(path, data)
            else:
                replace_file(path, data)
            done.append(rel)
        for rel, data in after.items():
            require(current(root, rel) == data, f"Verification en echec : {rel}")
        db_after = snapshot(root)
        require(db_after == db_before, "Base principale changee pendant le correctif ; verifier activite concurrente")
    except BaseException:
        for rel in reversed(done):
            path = root / rel
            if current(root, rel) != after[rel]:
                print(f"REVUE MANUELLE NECESSAIRE : {rel}")
                continue
            if before[rel] is None:
                path.unlink()
            else:
                replace_file(path, before[rel])
        print("Sauvegarde de securite :", folder)
        raise
    write_exclusive(folder / "applied.ok", b"OK\n")
    print("CORRECTIF APPLIQUE ; BASE PRINCIPALE INCHANGEE")
    print("SAUVEGARDE :", folder)


def latest(root):
    folders = sorted(p for p in (root / BACKUPS).glob(PREFIX + "*")
                     if (p / "applied.ok").is_file() and not (p / "restored.ok").exists())
    require(bool(folders), "Aucune sauvegarde appliquee trouvee")
    folder = folders[-1]
    m = json.loads((folder / "manifest.json").read_text())
    require(set(m["after"]) == {API, CONTRACT, PAGE, APP, MODULE, TEST}, "Manifest incompatible")
    for rel, expected in m["after"].items():
        data = current(root, rel)
        require(data is not None and sha(data) == expected, f"Fichier modifie depuis le correctif : {rel}")
    return folder, m


def verify(root):
    folder, m = latest(root)
    after = snapshot(root)
    print(json.dumps(after, indent=2))
    require(after == m["database"], "Base changee depuis application : examiner les activites legitimes du backend")
    print("EMPREINTES CODE : OK")
    print("INTEGRITE SQLITE : OK | BASE PRINCIPALE INCHANGEE")
    print("SAUVEGARDE :", folder)


def restore(root):
    folder, m = latest(root)
    originals = {}
    for rel, expected in m["before"].items():
        if expected is None:
            originals[rel] = None
        else:
            data = (folder / "original" / rel).read_bytes()
            require(sha(data) == expected, f"Sauvegarde alteree : {rel}")
            originals[rel] = data
    for rel, data in originals.items():
        path = root / rel
        if data is None:
            path.unlink()
        else:
            replace_file(path, data)
    write_exclusive(folder / "restored.ok", b"OK\n")
    print("CODE RESTAURE ; BASE NON MODIFIEE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    for action in ("check", "apply", "verify", "restore"):
        group.add_argument("--" + action, action="store_true")
    args = parser.parse_args()
    require(Path.cwd().resolve() == ROOT.resolve(), "Lancer depuis /mnt/d/CloudSentinel")
    storage()
    if args.verify:
        verify(ROOT)
    elif args.restore:
        restore(ROOT)
    else:
        before, after = prepare(ROOT)
        for rel, data in before.items():
            print(("NOUVEAU " if data is None else "MODIFIE ") + rel)
        print("ANCRES ET SYNTAXE PYTHON : OK")
        if args.apply:
            apply(ROOT, before, after)
            storage()
        else:
            print("MODE VERIFICATION : aucune modification")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, sqlite3.Error) as exc:
        raise SystemExit("STOP : " + str(exc))

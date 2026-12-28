#!/usr/bin/env python3
"""CloudSentinel: enrichissement MITRE additif, sans migration SQLite."""
import argparse
import ast
from contextlib import closing
from datetime import datetime
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import sys

VERSION = "cloudsentinel-mitre-2026-12-27"
ENGINE = "backend/app/services/advanced_detection.py"
API = "backend/app/api/advanced.py"
TEST = "backend/tests/test_all_cloud_rules.py"
UI = "dashboard/src/pages/Behavior.tsx"
DOC = "docs/MATRICE_MITRE_CLOUD.md"
MODULE = "backend/app/services/advanced_mitre.py"

# Empreintes normalisees des cinq fichiers fournis dans l'audit.
EXPECTED = {
    DOC: "5fa65cab35fa8a9734ee11617c183e50db20f123fe33dce59d04baf9d57124b1",
    ENGINE: "8069d67f9719151f5f6f409333284e4e42e3a371749bcb581e98e8d68a249d81",
    API: "e57623f83b26a7b23ecba9f9002ce9706452991f92db7342a7952ff03e44180f",
    TEST: "0888c976914fa26a75d207aa2e6b2939b3552239b776c71b931313d9dd92154e",
    UI: "97638a3e9b82e5873f973cf53a88d4285d0a975c53c19d9feb92633fbcedcccb",
}
TECHNIQUES = {
    "T1098.003": ("Additional Cloud Roles", ("Persistence", "Privilege Escalation")),
    "T1136.003": ("Cloud Account", ("Persistence",)),
    "T1098.001": ("Additional Cloud Credentials", ("Persistence", "Privilege Escalation")),
    "T1087.004": ("Cloud Account", ("Discovery",)),
    "T1530": ("Data from Cloud Storage", ("Collection",)),
    "T1685.002": ("Disable or Modify Cloud Log", ("Defense Impairment",)),
    "T1578.002": ("Create Cloud Instance", ("Defense Impairment",)),
    "T1686.001": ("Cloud Firewall", ("Defense Impairment",)),
    "T1110": ("Brute Force", ("Credential Access",)),
}
# ACT-001, ACT-016 et K8S-001/002: association non attribuee.
RULE_IDS = {
    "CS-CLOUD-ACT-002": "T1098.003", "CS-CLOUD-ACT-003": "T1098.003",
    "CS-CLOUD-ACT-004": "T1136.003", "CS-CLOUD-ACT-005": "T1098.001",
    "CS-CLOUD-ACT-006": "T1098.003", "CS-CLOUD-ACT-007": "T1098.003",
    "CS-CLOUD-ACT-008": "T1098.003", "CS-CLOUD-ACT-009": "T1087.004",
    "CS-CLOUD-ACT-010": "T1087.004", "CS-CLOUD-ACT-011": "T1530",
    "CS-CLOUD-ACT-012": "T1685.002", "CS-CLOUD-ACT-013": "T1685.002",
    "CS-CLOUD-ACT-014": "T1578.002", "CS-CLOUD-ACT-015": "T1686.001",
    "CS-CLOUD-ACT-017": "T1110",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def change(text, before, after, label):
    require(text.count(before) == 1, f"Ancre absente ou ambigue: {label}")
    return text.replace(before, after, 1)


def normalized(raw):
    return raw.decode("utf-8").replace("\r\n", "\n")


def encode_like(text, raw):
    from difflib import SequenceMatcher

    original = raw.decode("utf-8").splitlines(True)

    old = [
        line.replace("\r\n", "\n")
        for line in original
    ]

    new = text.splitlines(True)

    result = []

    matcher = SequenceMatcher(
        None, old, new, autojunk=False
    )

    for tag, i, j, k, l in matcher.get_opcodes():

        if tag == "equal":
            result.extend(original[i:j])
            continue

        candidates = original[i:j]

        if i > 0:
            candidates = candidates + [original[i-1]]

        if j < len(original):
            candidates = candidates + [original[j]]

        ending = "\n"

        for line in candidates:

            if line.endswith("\r\n"):
                ending = "\r\n"
                break

            if line.endswith("\n"):
                break

        for line in new[k:l]:

            if line.endswith("\n"):
                result.append(line[:-1] + ending)
            else:
                result.append(line)

    data = "".join(result).encode("utf-8")

    if normalized(data) != text:
        raise RuntimeError(
            "Conversion des fins de ligne non conforme"
        )

    return data


def module_source():
    return '''"""Correspondances MITRE ATT&CK indicatives pour le catalogue Cloud.

Aucune influence sur le score, les seuils ou la decision de detection.
Une association n'est pas la preuve d'une attaque reussie.
"""
from typing import Optional

MITRE_MAPPING_VERSION = ''' + repr(VERSION) + '''
TECHNIQUES = ''' + repr(TECHNIQUES) + '''
RULE_TECHNIQUES = ''' + repr(RULE_IDS) + '''


def mitre_reference(rule_id: Optional[str]):
    technique = RULE_TECHNIQUES.get(rule_id)
    if technique is None:
        return None
    name, tactics = TECHNIQUES[technique]
    return {
        "technique_id": technique,
        "technique_name": name,
        "tactics": list(tactics),
        "mapping_version": MITRE_MAPPING_VERSION,
        "url": "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/",
    }


def with_mitre_reference(item):
    """Projection en lecture: ne modifie jamais le payload historique."""
    payload = item.get("payload")
    signature = payload.get("signature") if isinstance(payload, dict) else None
    rule_id = signature[0] if isinstance(signature, (list, tuple)) and signature else None
    reference = mitre_reference(rule_id) if isinstance(rule_id, str) else None
    return {**item, "mitre_reference": reference}
'''


def prepare(root):
    before = {}
    texts = {}
    for path, expected in EXPECTED.items():
        file = root / path
        require(file.is_file(), f"Fichier absent: {path}")
        raw = file.read_bytes()
        text = normalized(raw)
        actual = sha(text.rstrip("\n").encode("utf-8"))
        require(actual == expected, f"Fichier different de l'audit: {path} (aucune modification appliquee)")
        before[path] = raw
        texts[path] = text
    require(not (root / MODULE).exists(), f"Module deja existant: {MODULE}")

    s = texts[ENGINE]
    s = change(s, "from app.services.collectors.base import utc\n",
               "from app.services.collectors.base import utc\n"
               "from app.services.advanced_mitre import (\n"
               "    MITRE_MAPPING_VERSION, mitre_reference, with_mitre_reference,\n"
               ")\n", "engine import")
    s = change(s, '            "formula_version": "2.0-cloud", "signature": rule,\n',
        '            "formula_version": "2.0-cloud", "signature": rule,\n'
        '            "mitre": mitre_reference(rule[0] if rule else None),\n'
        '            "mitre_mapping_version": MITRE_MAPPING_VERSION,\n', "engine evidence")
    s = change(s, '''        return serialize(connection.execute(
            "SELECT * FROM cloud_assessments WHERE event_id=?", (event_id,)
        ).fetchone())''', '''        return with_mitre_reference(serialize(connection.execute(
            "SELECT * FROM cloud_assessments WHERE event_id=?", (event_id,)
        ).fetchone()))''', "engine result")
    s = change(s, '        return [serialize(row) for row in rows]\n',
        '        return [with_mitre_reference(serialize(row)) for row in rows]\n', "engine historical read")
    texts[ENGINE] = s

    s = texts[API]
    s = change(s, 'def catalog(user: CloudUser):\n    return {"signatures":',
        'def catalog(user: CloudUser):\n    result = {"signatures":', "API catalog")
    s = change(s, '            "correlation": "CS-MULTI-001", "formula_version": "2.0-cloud"}\n',
        '            "correlation": "CS-MULTI-001", "formula_version": "2.0-cloud"}\n'
        '    for item in result["signatures"]:\n'
        '        item["mitre"] = engine.mitre_reference(item["id"])\n'
        '    result["mitre_mapping_version"] = engine.MITRE_MAPPING_VERSION\n'
        '    return result\n', "API enrichment")
    texts[API] = s

    s = texts[TEST]
    # Tests independants du code de mapping: les identifiants attendus restent
    # explicites dans la recette.
    expected_test = ("EXPECTED_MITRE = " + repr(RULE_IDS) + "\n\n")
    s = change(s, 'API = "/api/detections/advanced"\n\n',
        'API = "/api/detections/advanced"\n\n' + expected_test, "test map")
    s = change(s, '    assert saved["risk_score"] == result["risk_score"]\n',
        '    assert saved["risk_score"] == result["risk_score"]\n'
        '    technique = EXPECTED_MITRE.get(expected)\n'
        '    reference = result["payload"]["mitre"]\n'
        '    assert (reference["technique_id"] if reference else None) == technique\n'
        '    assert result["mitre_reference"] == reference\n'
        '    assert saved["mitre_reference"] == reference\n'
        '    assert saved["payload"]["mitre"] == reference\n', "test evidence")
    s += '''

def test_mitre_advanced_catalog(advanced):
    client, headers = advanced
    response = client.get(f"{API}/catalog", headers=headers)
    assert response.status_code == 200
    data = response.json()
    rows = {r["id"]: r for r in data["signatures"]}
    expected_ids = {f"CS-CLOUD-ACT-{i:03d}" for i in range(1, 18)}
    expected_ids |= {"CS-K8S-001", "CS-K8S-002"}
    assert len(data["signatures"]) == 19
    assert set(rows) == expected_ids
    mapped = {key: value["mitre"]["technique_id"]
              for key, value in rows.items() if value["mitre"] is not None}
    assert mapped == EXPECTED_MITRE
    assert len(mapped) == 15
    assert len(set(mapped.values())) == 9
    assert data["mitre_mapping_version"]


def test_mitre_historical_projection():
    from app.services.advanced_mitre import with_mitre_reference
    existing = {"payload": {"signature": ["CS-CLOUD-ACT-005", "IAM"]}}
    original = {"payload": {"signature": ["CS-CLOUD-ACT-005", "IAM"]}}
    result = with_mitre_reference(existing)
    assert existing == original
    assert result["payload"] == original["payload"]
    assert result["mitre_reference"]["technique_id"] == "T1098.001"
    for rule in ("CS-CLOUD-ACT-001", "CS-CLOUD-ACT-016", "CS-K8S-001", "CS-K8S-002"):
        assert with_mitre_reference({"payload": {"signature": [rule, "test"]}})["mitre_reference"] is None
    assert with_mitre_reference({"payload": {"signature": None}})["mitre_reference"] is None
    assert with_mitre_reference({"payload": {}})["mitre_reference"] is None
    result = with_mitre_reference({"payload": {"signature": ["CS-CLOUD-ACT-017", "test"]}})
    assert result["mitre_reference"]["technique_id"] == "T1110"
'''
    texts[TEST] = s

    s = texts[UI]
    s = change(s, "const base='detections/advanced/'\n",
        """const base='detections/advanced/'
const mitreReference=z.object({technique_id:z.string().regex(/^T\\d{4}(\\.\\d{3})?$/),technique_name:str,tactics:z.array(str),mapping_version:str,url:str})
const mitreOptional=mitreReference.nullable().optional()
const catalogWithMitre=catalog.and(z.object({signatures:z.array(z.object({id:str,mitre:mitreOptional})),mitre_mapping_version:str.optional()}))
const assessmentWithMitre=assessment.and(z.object({mitre_reference:mitreOptional}))
""", "UI typed additive schemas")
    s = change(s, "q=list(base+'assessments?limit=100',assessment)",
        "q=list(base+'assessments?limit=100',assessmentWithMitre)", "UI assessment list")
    s = change(s, "useRead(base+'catalog',catalog)", "useRead(base+'catalog',catalogWithMitre)", "UI catalog")
    s = change(s, "{event_id:selected},assessment,()=>{}", "{event_id:selected},assessmentWithMitre,()=>{}", "UI evaluation")
    s = change(s, '{r.signatures.map(s=><div className="line" key={s.id}>{s.name}<b>{s.id}</b></div>)}',
        '''{r.mitre_mapping_version&&<p><b>{r.signatures.filter(s=>s.mitre).length}/{r.signatures.length}</b> règles associées · <b>{new Set(r.signatures.flatMap(s=>s.mitre?[s.mitre.technique_id]:[])).size}</b> identifiants MITRE distincts · correspondances indicatives</p>}{r.signatures.map(s=><div className="line" key={s.id}><span>{s.name}{r.mitre_mapping_version&&<small style={{display:'block'}}>{s.mitre?<>{s.mitre.technique_id} · {s.mitre.technique_name}</>:'MITRE : non attribuée'}</small>}</span><b>{s.id}</b></div>)}''', "UI signature display")
    s = change(s, '<span title={x.event_id}>{short(x.event_id)}</span>,x.baseline_id',
        '''<span title={x.event_id}>{short(x.event_id)}{x.mitre_reference&&<small style={{display:'block'}} title={x.mitre_reference.technique_name}>MITRE (réf. actuelle) : {x.mitre_reference.technique_id}</small>}</span>,x.baseline_id''', "UI evaluation reference")
    texts[UI] = s

    s = texts[DOC]
    s = change(s, "Date de validation : 26 decembre 2026",
        "Validation historique : 26 decembre 2026\n"
        "Version de correspondance proposée : " + VERSION + "\n"
        "Les résultats de la nouvelle recette sont consignés séparément.", "doc version")
    s = change(s,
        '[T1537](https://attack.mitre.org/techniques/T1537/) - Transfer Data to Cloud Account | Exfiltration',
        'Non attribuée (changement de politique seul) | —', "doc S3 policy")
    s = change(s,
        '[T1069.003](https://attack.mitre.org/techniques/T1069/003/) - Cloud Groups',
        '[T1087.004](https://attack.mitre.org/techniques/T1087/004/) - Account Discovery / Cloud Account',
        "doc ListRoles")
    s = change(s, "## 3. Resultats de validation historiques",
        """| CS-CLOUD-ACT-016 | signin | ConsoleLogin | Échec isolé | Non attribuée | — |
| CS-CLOUD-ACT-017 | signin | ConsoleLogin | 5 échecs en 300 secondes | [T1110](https://attack.mitre.org/techniques/T1110/) - Brute Force (hypothèse) | Credential Access |
| CS-K8S-001 | kubernetes | AccessForbidden | Refus RBAC | Non attribuée | — |
| CS-K8S-002 | kubernetes | AccessForbidden | 5 refus en 300 secondes | Non attribuée | — |

### Couverture du catalogue (pas un taux d'efficacité)

- Catalogue avancé : 19 règles, dont 15 associées à 9 identifiants MITRE distincts.
- Catalogue classique : 5 règles, dont 4 associées à T1110 ou T1112 ; l'échec PostgreSQL isolé n'est pas attribué.
- Total attendu : 24 règles, 19 associées et 10 identifiants distincts (techniques et sous-techniques).
- Le mapping est proposé sur la base des comportements observés. Il ne prouve ni la malveillance ni le succès d'une attaque.
- ListUsers et ListRoles : T1087.004, explicitement décrits dans la source MITRE.
- PutBucketPolicy seul ne démontre pas un transfert vers un autre compte (T1537).
- Un refus RBAC Kubernetes ne démontre ni une élévation effective de privilèges, ni une méthode d'authentification.
- Le catalogue est enrichi dans l'API. Les nouvelles évaluations conservent leur mapping dans les preuves ; les anciennes exposent le référentiel actuel en lecture seule.
- La vue MITRE Wazuh demeure distincte des évaluations Cloud. Aucune migration ni réécriture des données historiques.

## 3. Resultats de validation historiques""", "doc catalogue")
    s = change(s, "\n\n| CS-CLOUD-ACT-016", "\n| CS-CLOUD-ACT-016", "doc table continuity")
    texts[DOC] = s

    prepared = {path: encode_like(text, before[path]) for path, text in texts.items()}
    prepared[MODULE] = module_source().encode("utf-8")
    for path, data in prepared.items():
        if path.endswith(".py"):
            ast.parse(normalized(data), filename=path)
    return before, prepared


def check_storage():
    for name, threshold in (("/mnt/c", 15), ("/mnt/d", 30)):
        free = shutil.disk_usage(name).free / 1024**3
        print(f"{name}: {free:.3f} Gio libres")
        require(free > threshold, f"STOP: stockage insuffisant sur {name}")


def snapshot(root):
    db = root / "database/cloudsentinel.db"
    require(db.is_file(), "Base principale absente")
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as con:
        con.execute("PRAGMA query_only=ON")
        con.execute("BEGIN")
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        require(integrity == "ok", "Integrite SQLite non confirmee")
        digest = hashlib.sha256()
        for line in con.iterdump():
            digest.update((line + "\n").encode("utf-8"))
        return {
            "integrity": integrity, "logical_sha256": digest.hexdigest(),
            "detections": con.execute("SELECT COUNT(*) FROM detections").fetchone()[0],
            "cloud_events": con.execute("SELECT COUNT(*) FROM cloud_events").fetchone()[0],
        }


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def backup_dir(root):
    base = root / "reports/sauvegardes_manuelles"
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    folder = base / f"mitre_final_{stamp}"
    folder.mkdir(exist_ok=False)
    return folder


def apply(root, before, prepared):
    reference = snapshot(root)
    folder = backup_dir(root)
    for path, data in before.items():
        file = folder / "original" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        require(file.read_bytes() == data, f"Copie non verifiee: {path}")
    write_json(folder / "manifest.json", {
        "version": VERSION, "before": {p: sha(d) for p, d in before.items()},
        "after": {p: sha(d) for p, d in prepared.items()}, "database": reference,
    })
    print("SAUVEGARDE CODE :", folder, flush=True)
    # Revalider tous les fichiers avant toute ecriture.
    for path, data in before.items():
        require((root / path).read_bytes() == data, f"Fichier modifie pendant la preparation: {path}")
    require(not (root / MODULE).exists(), "Module apparu pendant la preparation")
    touched = []
    try:
        for path, data in prepared.items():
            target = root / path
            touched.append(path)
            with target.open("xb" if path == MODULE else "wb") as stream:
                stream.write(data)
            require(target.read_bytes() == data, f"Ecriture non verifiee: {path}")
        check_storage()
        require(snapshot(root) == reference, "Base principale changee pendant la preparation")
    except BaseException:
        for path in reversed(touched):
            target = root / path
            if path in before:
                target.write_bytes(before[path])
            elif target.exists() and target.read_bytes() == prepared[path]:
                target.unlink()
        raise
    print("CORRECTIF APPLIQUE ; BASE PRINCIPALE INCHANGEE.")
    print("Lancer les tests AVANT de redemarrer les services.")
    print("PREUVES :", folder)


def latest_manifest(root):
    base = root / "reports/sauvegardes_manuelles"
    folders = sorted(base.glob("mitre_final_*"), reverse=True)
    require(bool(folders), "Aucune sauvegarde MITRE")
    path = folders[0] / "manifest.json"
    m = json.loads(path.read_text(encoding="utf-8"))
    require(m.get("version") == VERSION, "Version manifeste inattendue")
    require(set(m["before"]) == set(EXPECTED) and set(m["after"]) == set(EXPECTED) | {MODULE},
            "Liste des fichiers inattendue")
    return folders[0], m


def verify(root, restore=False):
    folder, m = latest_manifest(root)
    for path, digest in m["after"].items():
        require((root / path).is_file() and sha((root / path).read_bytes()) == digest,
                f"Fichier absent ou modifie depuis le correctif: {path}")
    if restore:
        for path, digest in m["before"].items():
            require(sha((folder / "original" / path).read_bytes()) == digest, f"Copie alteree: {path}")
        for path in m["before"]:
            (root / path).write_bytes((folder / "original" / path).read_bytes())
        (root / MODULE).unlink()
        print("CODE ORIGINAL RESTAURE. Aucune restauration de la base.")
        return
    current = snapshot(root)
    print(json.dumps(current, indent=2))
    require(current == m["database"], "Base principale differente du point de reference; examiner les activites concurrentes.")
    print("INTEGRITE SQLITE : OK | BASE PRINCIPALE INCHANGEE")
    print("EMPREINTES DES FICHIERS CORRIGEES : OK")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    write_json(folder / f"verification_{stamp}.json", current)
    print("PREUVES :", folder)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--apply", action="store_true")
    group.add_argument("--verify", action="store_true")
    group.add_argument("--restore", action="store_true")
    args = parser.parse_args()
    root = Path.cwd().resolve()
    require(root == Path("/mnt/d/CloudSentinel"), "STOP: lancer depuis /mnt/d/CloudSentinel")
    check_storage()
    if args.verify or args.restore:
        verify(root, restore=args.restore)
        return
    before, prepared = prepare(root)
    print("Sources de l'audit et syntaxe Python : OK")
    for path in prepared:
        print("NOUVEAU" if path == MODULE else "MODIFIE", path)
    print("19 regles avancees ; 15 associations ; 9 identifiants distincts.")
    print("Total attendu avec les 5 regles classiques : 24 / 19 associees / 10 identifiants.")
    if args.apply:
        apply(root, before, prepared)
    else:
        print("MODE VERIFICATION : aucune ecriture")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, sqlite3.Error) as exc:
        print("STOP :", exc, file=sys.stderr)
        sys.exit(1)

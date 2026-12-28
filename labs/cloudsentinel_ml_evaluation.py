#!/usr/bin/env python3
"""Evaluation reproductible des moteurs existants CloudSentinel (donnees synthetiques)."""
from __future__ import annotations

import csv
import hashlib
import html
import json
import random
import shutil
import sqlite3
import sys
import time
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path("/mnt/d/CloudSentinel")
SEED = 20261227
UTC = timezone.utc
START = datetime(2025, 1, 1, tzinfo=UTC)
NORMAL = ("normal", "maintenance_benigne")
CATEGORIES_IF = ("echecs_massifs", "echecs_multicomptes", "rafale_activite", "echecs_modérés")
CATEGORIES_MAD = ("echecs_massifs", "rafale_activite", "ressources_multiples", "ecart_modéré")


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def storage():
    for path, minimum in (("/mnt/c", 15), ("/mnt/d", 30)):
        free = shutil.disk_usage(path).free / 1024**3
        print(f"{path}: {free:.3f} Gio libres", flush=True)
        need(free > minimum, f"Stockage insuffisant : {path}")


def file_sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def db_snapshot(root):
    db = (root / "database/cloudsentinel.db").resolve()
    need(db.is_file(), "Base principale absente")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=15)) as con:
        con.execute("PRAGMA query_only=ON")
        con.execute("BEGIN")
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        need(integrity == "ok", "Integrite SQLite non confirmee")
        digest = hashlib.sha256()
        for line in con.iterdump():
            digest.update((line + "\n").encode("utf-8"))
        result = {"integrity": integrity, "logical_sha256": digest.hexdigest(),
                  "detections": con.execute("SELECT COUNT(*) FROM detections").fetchone()[0],
                  "cloud_events": con.execute("SELECT COUNT(*) FROM cloud_events").fetchone()[0]}
    # The Isolation Forest persistence file is separate from the primary database.
    behavior = db.with_suffix(".behavior.sqlite3")
    result["behavior_db_sha256"] = file_sha(behavior) if behavior.is_file() else None
    return result


def dump_json(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, allow_nan=False)
        f.write("\n")


def dump_jsonl(path, records):
    with path.open("x", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n")


def dump_csv(path, records):
    need(bool(records), "Sortie CSV vide")
    fields = list(dict.fromkeys(k for row in records for k in row))
    with path.open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(records)


def training_categories(rng, count):
    return ["maintenance_benigne" if rng.random() < 0.10 else "normal" for _ in range(count)]


def heldout_categories(rng, anomalies):
    plan = ["normal"] * 48 + ["maintenance_benigne"] * 12
    for category in anomalies:
        plan.extend([category] * 15)
    rng.shuffle(plan)
    need(len(plan) == 120, "Plan de test inattendu")
    return plan


def label(category):
    return int(category not in NORMAL)


def wazuh_window(rng, hour, category, index):
    # Synthetic events only: no real account, traffic, address, or attack execution.
    if category == "normal":
        n, failures, users, rules, level, cluster = rng.randint(12, 34), rng.randint(0, 5), rng.randint(2, 8), rng.randint(2, 6), rng.randint(4, 7), 60
    elif category == "maintenance_benigne":
        n, failures, users, rules, level, cluster = rng.randint(32, 58), rng.randint(0, 6), rng.randint(3, 10), rng.randint(3, 8), rng.randint(5, 8), rng.choice((15, 30, 60))
    elif category == "echecs_massifs":
        n = rng.randint(25, 48)
        failures, users, rules, level, cluster = rng.randint(n * 2 // 3, n), rng.randint(1, 3), rng.randint(2, 4), rng.randint(5, 9), rng.randint(4, 10)
    elif category == "echecs_multicomptes":
        n = rng.randint(22, 42)
        failures, users, rules, level, cluster = rng.randint(9, 22), rng.randint(9, 19), rng.randint(3, 7), rng.randint(5, 9), 60
    elif category == "rafale_activite":
        n, failures, users, rules, level, cluster = rng.randint(48, 105), rng.randint(0, 5), rng.randint(3, 12), rng.randint(4, 10), rng.randint(6, 10), rng.randint(5, 20)
    elif category == "echecs_modérés":
        n, failures, users, rules, level, cluster = rng.randint(15, 35), rng.randint(4, 9), rng.randint(2, 8), rng.randint(2, 6), rng.randint(4, 8), 60
    else:
        raise ValueError(category)
    fail_at = set(rng.sample(range(n), failures))
    events = []
    start_min = rng.randint(0, 60 - cluster)
    for i in range(n):
        t = hour + timedelta(minutes=start_min + rng.randrange(cluster), seconds=rng.randrange(60))
        failed = i in fail_at
        user = "synthetic-user-" + str(rng.randrange(users))
        events.append({
            "id": f"synthetic-wazuh-{index}-{i}", "timestamp": t.isoformat(),
            "agent": {"id": "900001"},
            "rule": {"id": str(900000 + rng.randrange(rules)), "level": rng.randint(3, level)},
            "data": {"win": {"system": {"eventID": "4625" if failed else "4624"},
                             "eventdata": {"targetUserName": user}}}
        })
    return events


def cloud_window(rng, start, category, index):
    if category == "normal":
        n, failures, resources = rng.randint(8, 24), rng.randint(0, 4), rng.randint(2, 10)
    elif category == "maintenance_benigne":
        n, failures, resources = rng.randint(24, 42), rng.randint(0, 5), rng.randint(5, 15)
    elif category == "echecs_massifs":
        n = rng.randint(18, 42)
        failures, resources = rng.randint(n // 2, n), rng.randint(2, 8)
    elif category == "rafale_activite":
        n, failures, resources = rng.randint(42, 90), rng.randint(0, 5), rng.randint(3, 15)
    elif category == "ressources_multiples":
        n, failures = rng.randint(22, 43), rng.randint(0, 5)
        resources = rng.randint(16, min(30, n))
    elif category == "ecart_modéré":
        n, failures, resources = rng.randint(12, 30), rng.randint(3, 8), rng.randint(5, 13)
    else:
        raise ValueError(category)
    failures = min(failures, n)
    resources = min(resources, n)
    fail_at = set(rng.sample(range(n), failures))
    ids = list(range(resources)) + [rng.randrange(resources) for _ in range(n - resources)]
    rng.shuffle(ids)
    return [{
        "id": f"synthetic-cloud-{index}-{i}",
        "event_at": (start + timedelta(seconds=rng.randrange(300))).isoformat(),
        "outcome": "failure" if i in fail_at else "success",
        "resource_id": f"synthetic-resource-{ids[i]}",
        "scope": "synthetic:ml-lab",
        "principal_id": "synthetic-ml-principal"
    } for i in range(n)]


def metrics(predictions):
    from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                                 confusion_matrix, balanced_accuracy_score, roc_auc_score)
    labels = [row["label"] for row in predictions]
    pred = [row["prediction"] for row in predictions]
    scores = [row["score"] for row in predictions]
    tn, fp, fn, tp = (int(x) for x in confusion_matrix(labels, pred, labels=[0, 1]).ravel())
    need(tn + fp + fn + tp == len(predictions), "Matrice incoherente")
    categories = {}
    for row in predictions:
        group = categories.setdefault(row["scenario"], {"label": row["label"], "n": 0, "flagged": 0,
                                                     "correct": 0})
        group["n"] += 1
        group["flagged"] += row["prediction"]
        group["correct"] += int(row["prediction"] == row["label"])
    for group in categories.values():
        group["flagged_rate"] = group["flagged"] / group["n"]
    return {
        "test_windows": len(labels), "normal_windows": labels.count(0), "anomalous_windows": labels.count(1),
        "confusion": {"TN": tn, "FP": fp, "FN": fn, "TP": tp},
        "accuracy": float(accuracy_score(labels, pred)), "precision": float(precision_score(labels, pred, zero_division=0)),
        "recall": float(recall_score(labels, pred, zero_division=0)), "f1": float(f1_score(labels, pred, zero_division=0)),
        "balanced_accuracy": float(balanced_accuracy_score(labels, pred)),
        "false_positive_rate": fp / (fp + tn), "specificity": tn / (tn + fp),
        "roc_auc": float(roc_auc_score(labels, scores)),
        "categories": categories,
    }


def isolation_forest(behavior, folder):
    rng = random.Random(SEED)
    plan = training_categories(rng, 280) + heldout_categories(rng, CATEGORIES_IF)
    events, expected = [], {}
    for i, category in enumerate(plan):
        hour = START + timedelta(hours=i)
        expected[hour.isoformat()] = {"scenario": category, "label": label(category),
                                     "partition": "train" if i < 280 else "test"}
        events.extend(wazuh_window(rng, hour, category, i))
    # Scramble raw event order; aggregate() must sort/deduplicate the inputs.
    rng.shuffle(events)
    need(len(set(e["id"] for e in events)) == len(events), "IDs non uniques")
    dump_jsonl(folder / "wazuh_synthetic.jsonl", events)
    rows = list(behavior.aggregate(events))
    need(len(rows) == 400, "Agregation Wazuh incomplete")
    need(set(r["hour"] for r in rows) == set(expected), "Fenêtres Wazuh manquantes")
    need(all(expected[r["hour"]]["label"] == 0 for r in rows[:280]), "Reference IF non benigne")
    feature_names = list(behavior.FEATURES)
    need(len(feature_names) == 7, "Schema des caracteristiques Wazuh different")
    dataset = []
    for row in rows:
        dataset.append({"hour": row["hour"], **expected[row["hour"]],
                        **dict(zip(feature_names, row["values"]))})
    dump_csv(folder / "wazuh_windows.csv", dataset)
    # The actual application trains on the earliest 70% of hours, then predicts the rest.
    t0 = time.perf_counter()
    result = behavior.evaluate(events, source="synthetic_ml_benchmark")
    elapsed = time.perf_counter() - t0
    need(result["train"] == 280 and len(result["windows"]) == 120, "Decoupage IF inattendu")
    need(result["split"] == (START + timedelta(hours=280)).isoformat(), "Frontiere temporelle inattendue")
    needed = {h for h, meta in expected.items() if meta["partition"] == "test"}
    need(len({r["hour"] for r in result["windows"]}) == 120 and
         {r["hour"] for r in result["windows"]} == needed, "Correspondance temporelle IF invalide")
    threshold = float(result["threshold"])
    predictions = []
    for row in result["windows"]:
        value = float(row["score"])
        predictions.append({"hour": row["hour"], **expected[row["hour"]],
                            "score": value, "prediction": int(value > threshold),
                            **dict(zip(feature_names, row["values"]))})
    observed = metrics(predictions)
    need(sum(r["prediction"] for r in predictions) == int(result["anomalies"]), "Decision IF incoherente")
    observed.update({"algorithm": result["model"], "scikit_learn": result["version"],
                     "train_windows": result["train"], "window_minutes": 60, "threshold": threshold,
                     "trees": result["trees"], "model_seed": result["seed"], "raw_events": len(events),
                     "elapsed_seconds": elapsed, "elapsed_scope": "evaluate(): aggregation, scaling, fit, score",
                     "features": feature_names})
    dump_csv(folder / "isolation_forest_predictions.csv", predictions)
    return observed


def mad(detector_class, features, folder):
    rng = random.Random(SEED + 1)
    plan = training_categories(rng, 60) + heldout_categories(rng, CATEGORIES_MAD)
    samples, raw_events, dataset = [], [], []
    for i, category in enumerate(plan):
        start = START + timedelta(minutes=5 * i)
        events = cloud_window(rng, start, category, i)
        raw_events.extend(events)
        sample = features(events)  # actual CloudSentinel advanced_detection.features
        need(set(sample) == {"activity_count", "failed_count", "distinct_resources"}, "Caracteristiques Cloud inattendues")
        samples.append(sample)
        dataset.append({"window": start.isoformat(), "scenario": category, "label": label(category),
                        "partition": "train" if i < 60 else "test", **sample})
    dump_jsonl(folder / "cloud_synthetic.jsonl", raw_events)
    dump_csv(folder / "cloud_windows.csv", dataset)
    need(all(row["label"] == 0 for row in dataset[:60]), "Reference MAD non benigne")
    t0 = time.perf_counter()
    detector = detector_class()
    detector.fit(samples[:60])
    evaluated = [detector.score(sample) for sample in samples[60:]]
    elapsed = time.perf_counter() - t0
    predictions = []
    for row, result in zip(dataset[60:], evaluated):
        need(result["status"] == "evaluated", "Fenetre MAD non evaluable")
        predictions.append({**row, "prediction": int(result["is_anomaly"]),
                            "score": float(result["anomaly_score"])})
    observed = metrics(predictions)
    observed.update({"algorithm": "MAD", "train_windows": 60, "window_minutes": 5,
                     "threshold": detector.threshold, "raw_events": len(raw_events),
                     "baseline_statistics": detector.baseline, "elapsed_seconds": elapsed,
                     "elapsed_scope": "fit() et score() sur caracteristiques deja extraites",
                     "features": list(samples[0])})
    dump_csv(folder / "mad_predictions.csv", predictions)
    return observed


def report_html(path, result):
    esc = html.escape
    rate = lambda x: f"{100*x:.1f}".replace(".", ",") + " %"
    def section(r, title, subtitle):
        c = r["confusion"]
        items = [("Exactitude", r["accuracy"]), ("Précision", r["precision"]),
                 ("Rappel", r["recall"]), ("F1-score", r["f1"]),
                 ("Faux positifs", r["false_positive_rate"]), ("ROC AUC", r["roc_auc"])]
        bars = "".join(f'<div class="barrow"><span>{name}</span><div class="track"><div class="fill" style="width:{100*v:.3f}%"></div></div><b>{rate(v)}</b></div>'
                       for name, v in items)
        table = "".join(f'<tr><td>{esc(name.replace("_", " "))}</td><td>{"Anomalie" if v["label"] else "Normal"}</td><td>{v["n"]}</td><td>{v["flagged"]}</td><td>{v["correct"]}</td></tr>'
                        for name, v in sorted(r["categories"].items()))
        return f'''<section><h2>{esc(title)}</h2><p class="muted">{esc(subtitle)} · {r["train_windows"]} fenêtres normales de référence · {r["test_windows"]} fenêtres de test</p>
<div class="metrics">{bars}</div>
<h3>Matrice de confusion</h3>
<table class="matrix"><thead><tr><th>Réel / prédit</th><th>Normal</th><th>Anormal</th></tr></thead><tbody>
<tr><th>Normal</th><td class="good"><strong>{c["TN"]}</strong>Vrais négatifs</td><td class="bad"><strong>{c["FP"]}</strong>Faux positifs</td></tr>
<tr><th>Anormal</th><td class="bad"><strong>{c["FN"]}</strong>Faux négatifs</td><td class="good"><strong>{c["TP"]}</strong>Vrais positifs</td></tr></tbody></table>
<h3>Résultats par scénario</h3><table><thead><tr><th>Scénario</th><th>Étiquette</th><th>Fenêtres</th><th>Signalées</th><th>Correctes</th></tr></thead><tbody>{table}</tbody></table>
<p class="muted">Temps mesuré : {r["elapsed_seconds"]:.4f} s · {esc(r["elapsed_scope"])}. Seuil de décision : {r["threshold"]:.6f}.</p></section>'''
    content = f'''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloudSentinel — Évaluation ML</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#edf0f1;color:#172427;font-family:Arial,sans-serif;line-height:1.5}}main{{max-width:1000px;margin:auto;padding:36px 24px}}header{{border-bottom:3px solid #176b64;padding-bottom:20px;margin-bottom:24px}}h1{{font-size:32px;line-height:1.2;margin:8px 0}}h2{{margin:0 0 10px;font-size:24px}}h3{{margin:22px 0 10px;font-size:17px}}section{{background:white;border:1px solid #d5dcdb;border-radius:12px;padding:24px;margin:18px 0;break-inside:avoid}}.muted{{color:#4d6265;font-size:13px}}.notice{{padding:14px;border-left:4px solid #b27a24;background:#fff8e9}}table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:14px}}th,td{{border:1px solid #d5dcdb;padding:10px;text-align:left}}thead th{{background:#e7eeed}}.matrix td{{text-align:center}}.matrix strong{{font-size:27px;display:block}}.good{{background:#def3ea}}.bad{{background:#fce7e5}}.barrow{{display:grid;grid-template-columns:130px 1fr 76px;gap:12px;align-items:center;margin:8px 0;font-size:14px}}.track{{height:12px;background:#e6eeed;border-radius:4px;overflow:hidden}}.fill{{height:100%;background:#176b64}}@media(max-width:600px){{main{{padding:14px}}section{{padding:12px}}.barrow{{grid-template-columns:95px 1fr 58px;gap:5px}}}}@media print{{body{{background:#fff}}main{{max-width:none;padding:0}}section{{border-radius:0}}.fill{{print-color-adjust:exact}}}}
</style></head><body><main><header><div class="muted">CloudSentinel · Validation académique</div><h1>Évaluation du Machine Learning et du MAD</h1><p>Jeux de données synthétiques reproductibles · graine {result["seed"]}</p></header>
<div class="notice"><strong>Périmètre :</strong> les résultats portent sur des scénarios synthétiques, étiquetés avant l'analyse et indépendants des références. Ils ne constituent pas une mesure de la détection d'attaques réelles. Les deux moteurs traitent des sources et des fenêtres différentes ; leurs scores ne constituent pas un classement comparatif.</div>
{section(result["isolation_forest"],"Isolation Forest — Wazuh","Fenêtres d'une heure, découpage temporel 70 % / 30 %")}
{section(result["mad"],"MAD — Cloud","Fenêtres de cinq minutes, référence de 60 fenêtres")}
<section><h2>Intégrité et reproductibilité</h2><p>Intégrité SQLite : {esc(result["database_after"]["integrity"])}. Base principale et fichier comportemental inchangés pendant l'évaluation : <strong>{'Oui' if result["database_unchanged"] else 'Non confirmé'}</strong>.</p><p>Classes : 60 fenêtres normales et 60 anormales par moteur, dont 12 maintenances bénignes et 15 fenêtres par type d'anomalie. Seuils d'origine conservés ; aucune optimisation sur les étiquettes de test.</p><p>Versions : Python {esc(result["python"])}, scikit-learn {esc(result["scikit_learn"])}. Les CSV associés permettent de vérifier les matrices et les métriques.</p><p class="muted">Temps d'exécution non directement comparables : IF inclut l'agrégation des événements et la normalisation ; MAD mesure l'ajustement et le score sur les caractéristiques déjà extraites.</p></section></main></body></html>'''
    with path.open("x", encoding="utf-8") as f:
        f.write(content)


def run(root, folder, before):
    # Import the actual modules, not a reimplementation. No API call, no saved model,
    # no call to behavior.save(), cloud build_baseline() or cloud evaluate().
    sys.path.insert(0, str(root / "backend"))
    from app.services.detection_engine import behavior_ml
    from app.services.detection_engine.anomaly_detector import RobustAnomalyDetector
    from app.services.advanced_detection import features
    import sklearn
    import numpy

    files = {
        str(Path(behavior_ml.__file__).resolve().relative_to(root)): file_sha(Path(behavior_ml.__file__)),
    }
    import app.services.detection_engine.anomaly_detector as ad
    import app.services.advanced_detection as advanced
    for module in (ad, advanced):
        file = Path(module.__file__).resolve()
        files[str(file.relative_to(root))] = file_sha(file)
    print("===== ISOLATION FOREST : ÉVALUATION SYNTHÉTIQUE =====", flush=True)
    if_result = isolation_forest(behavior_ml, folder)
    print("===== MAD : ÉVALUATION SYNTHÉTIQUE =====", flush=True)
    mad_result = mad(RobustAnomalyDetector, features, folder)
    after = db_snapshot(root)
    unchanged = after == before
    result = {
        "evaluation_type": "synthetic_holdout_benchmark",
        "seed": SEED, "python": sys.version.split()[0],
        "scikit_learn": sklearn.__version__, "numpy": numpy.__version__,
        "model_source_sha256": files,
        "isolation_forest": if_result, "mad": mad_result,
        "database_before": before, "database_after": after,
        "database_unchanged": unchanged,
        "limitations": ["Scenarios synthetiques, pas de verite terrain de production.",
                        "Distribution de test equilibree, non representative des taux d'attaques reels.",
                        "IF et MAD utilisent des caracteristiques et fenetres differentes.",
                        "Evaluation des deux moteurs seulement, pas du score SOC combine ni de la chaine d'ingestion reelle.",
                        "Les temps ne couvrent pas les memes operations.",
                        "Seuils originaux, sans ajustement sur le test."],
    }
    result["artifact_sha256"] = {file.name: file_sha(file) for file in sorted(folder.iterdir()) if file.is_file()}
    dump_json(folder / "metrics.json", result)
    report_html(folder / "rapport_ml.html", result)
    for key, r in (("Isolation Forest", if_result), ("MAD", mad_result)):
        print(f"\n===== {key} =====")
        print("Reference :", r["train_windows"], "| Test :", r["test_windows"])
        print("Matrice :", json.dumps(r["confusion"]))
        for metric in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc"):
            print(f"{metric:22s} : {r[metric]:.4f}")
        print(f"elapsed_seconds        : {r['elapsed_seconds']:.4f}")
    print("\nINTEGRITE SQLITE :", after["integrity"])
    print("BASES INCHANGEES :", unchanged)
    print("PREUVES :", folder)
    need(unchanged, "Empreinte changee pendant le benchmark : examiner l'activite concurrente")
    print("EVALUATION ML TERMINEE ; aucune modification du code des algorithmes.")


def main():
    need(Path.cwd().resolve() == ROOT.resolve(), "Lancer depuis /mnt/d/CloudSentinel")
    storage()
    before = db_snapshot(ROOT)
    folder = ROOT / "reports" / ("validation-ml-" + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    folder.mkdir(parents=True, exist_ok=False)
    dump_json(folder / "database-before.json", before)
    print("PREUVES :", folder, flush=True)
    try:
        run(ROOT, folder, before)
    finally:
        after = db_snapshot(ROOT)
        print("CONTROLE FINAL SQLITE :", after["integrity"])
        print("BASES INCHANGEES :", after == before)
        if not (folder / "database-after.json").exists():
            dump_json(folder / "database-after.json", after)
        storage()
        need(after == before, "Base changee pendant le controle final : examiner les activites concurrentes")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, sqlite3.Error, ImportError) as exc:
        sys.exit("STOP : " + str(exc))

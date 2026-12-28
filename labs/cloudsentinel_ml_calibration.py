#!/usr/bin/env python3
"""Calibration hors ligne, avec validation et test synthetiques separes.

Ne modifie ni les detecteurs, ni leurs seuils de production, ni leurs bases.
Reutilise les generateurs et metriques de cloudsentinel_ml_evaluation.py.
"""
from __future__ import annotations

import html
import json
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter

import cloudsentinel_ml_evaluation as previous

ROOT = Path("/mnt/d/CloudSentinel")
ORIGINAL = ROOT / "reports/validation-ml-20261227_171515_207880/metrics.json"
START = datetime(2025, 3, 1, tzinfo=timezone.utc)
# Predefined independent RNG seeds. No changes based on the test metrics.
SEEDS_IF = {"train": 20261301, "validation": 20261302, "test": 20261303}
SEEDS_MAD = {"train": 20261311, "validation": 20261312, "test": 20261313}
TRAIN_IF = 560
TRAIN_MAD = 60
HOLDOUT = 120
MAX_FPR_IF = .10
MAX_FPR_MAD = .05

need = previous.need


def make_plan(train_count, seeds, scenarios):
    return [
        (partition, category)
        for partition, categories in (
            ("train", previous.training_categories(random.Random(seeds["train"]), train_count)),
            ("validation", previous.heldout_categories(random.Random(seeds["validation"]), scenarios)),
            ("test", previous.heldout_categories(random.Random(seeds["test"]), scenarios)),
        )
        for category in categories
    ]


def evaluate_records(rows):
    # Basic metrics for threshold selection, independent of test labels.
    need(len(rows) == HOLDOUT, "Partition de test/validation incomplete")
    need(sum(r["label"] for r in rows) == HOLDOUT // 2, "Partition non equilibree")
    return previous.metrics(rows)


def quality(rows, threshold):
    # AUC is threshold-independent; candidate selection uses only recall, F1 and FPR.
    tp = sum(r["label"] == 1 and r["prediction"] == 1 for r in rows)
    tn = sum(r["label"] == 0 and r["prediction"] == 0 for r in rows)
    fp = sum(r["label"] == 0 and r["prediction"] == 1 for r in rows)
    fn = sum(r["label"] == 1 and r["prediction"] == 0 for r in rows)
    recall = tp/(tp+fn)
    precision = tp/(tp+fp) if tp+fp else 0.0
    return {"threshold": threshold, "TN": tn, "FP": fp, "FN": fn, "TP": tp,
            "recall": recall, "precision": precision,
            "f1": 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0.0,
            "false_positive_rate": fp/(fp+tn)}


def select_threshold(calibration, thresholds, original, cap, predict):
    """This function receives only the validation partition, never the test partition."""
    need(len(calibration) == HOLDOUT and all(r["partition"] == "validation" for r in calibration),
         "Fuite de donnees : selection limitee a la validation")
    grid = sorted(set(round(t, 12) for t in thresholds) | {original})
    results = []
    for threshold in grid:
        evaluated = predict(calibration, threshold)
        q = quality(evaluated, threshold)
        q["eligible"] = q["false_positive_rate"] <= cap + 1e-12
        results.append(q)
    eligible = [q for q in results if q["eligible"]]
    if not eligible:
        return original, results, "Aucun candidat sous le plafond de faux positifs ; seuil original conserve."
    # Primary target: recall. Secondary: F1, FPR, and smallest change.
    winner = max(eligible, key=lambda q: (q["recall"], q["f1"], -q["false_positive_rate"],
                                         -abs(q["threshold"] - original)))
    return winner["threshold"], results, "Candidat choisi uniquement sur validation."


def decision(original, candidate, cap, changed):
    # Pre-established acceptance gate, not another threshold search on test data.
    # A positive result means promising on this synthetic benchmark, not deployment authorization.
    if not changed:
        return "Conserver le seuil original : la validation ne propose pas de changement."
    gain = candidate["recall"] > original["recall"] + 1e-12
    f1_ok = candidate["f1"] >= original["f1"] - 1e-12
    fpr_ok = candidate["false_positive_rate"] <= cap + 1e-12
    if gain and f1_ok and fpr_ok:
        return "Candidat prometteur sur ce test synthetique ; validation terrain necessaire avant deploiement."
    return "Conserver le seuil original : le candidat ne satisfait pas tous les criteres sur le test independant."


def export_comparison(folder, prefix, cal, test, original, candidate, candidates, cap, selection, predict):
    need(all(r["partition"] == "test" for r in test), "Partition de test invalide")
    predicted = {}
    results = {}
    for name, partition in (("validation", cal), ("test", test)):
        for kind, threshold in (("original", original), ("candidate", candidate)):
            rows = predict(partition, threshold)
            predicted[(name, kind)] = rows
            results[name + "_" + kind] = evaluate_records(rows)
            previous.dump_csv(folder / f"{prefix}_{name}_{kind}.csv", rows)
    previous.dump_csv(folder / f"{prefix}_calibration_thresholds.csv", candidates)
    results.update({"threshold_original": original, "threshold_candidate": candidate,
                    "validation_fpr_cap": cap, "selection": selection,
                    "recommendation": decision(results["test_original"], results["test_candidate"],
                                               cap, abs(candidate-original) > 1e-12)})
    return results


def isolation_forest(behavior, folder):
    plan = make_plan(TRAIN_IF, SEEDS_IF, previous.CATEGORIES_IF)
    need(len(plan) == 800 and len(plan)*7//10 == TRAIN_IF, "Decoupage IF incompatible")
    generators = {k: random.Random(v + 1000) for k, v in SEEDS_IF.items()}
    events, meta = [], {}
    for i, (partition, category) in enumerate(plan):
        stamp = START + timedelta(hours=i)
        meta[stamp.isoformat()] = {"partition": partition, "scenario": category, "label": previous.label(category)}
        events.extend(previous.wazuh_window(generators[partition], stamp, category, i))
    random.Random(20261304).shuffle(events)
    before = perf_counter()
    result = behavior.evaluate(events, source="synthetic_ml_independent_calibration")
    elapsed = perf_counter()-before
    need(result["train"] == TRAIN_IF and len(result["windows"]) == HOLDOUT*2, "Decoupage IF inattendu")
    need(result["split"] == (START+timedelta(hours=TRAIN_IF)).isoformat(), "Frontiere temporelle invalide")
    need(len({r["hour"] for r in result["windows"]}) == HOLDOUT*2, "Fenêtres IF dupliquees")
    expected = {k for k, v in meta.items() if v["partition"] != "train"}
    need({r["hour"] for r in result["windows"]} == expected, "Fenêtres IF non conformes")
    rows = [{"hour": r["hour"], **meta[r["hour"]], "score": float(r["score"]),
             **dict(zip(behavior.FEATURES, r["values"]))} for r in result["windows"]]
    cal = [r for r in rows if r["partition"] == "validation"]
    test = [r for r in rows if r["partition"] == "test"]
    original = float(result["threshold"])
    def predict(records, threshold):
        return [{**r, "prediction": int(r["score"] > threshold)} for r in records]
    # Offsets chosen before seeing any validation/test labels.
    grid = [original + i*0.005 for i in range(-12, 13)]
    candidate, choices, selection = select_threshold(cal, grid, original, MAX_FPR_IF, predict)
    results = export_comparison(folder, "if", cal, test, original, candidate, choices, MAX_FPR_IF, selection, predict)
    results.update({"model": result["model"], "model_seed": result["seed"], "trees": result["trees"],
                    "train_windows": TRAIN_IF, "raw_events": len(events),
                    "window_minutes": 60, "seeds": SEEDS_IF, "elapsed_seconds": elapsed,
                    "candidate_offset": candidate-original})
    previous.dump_jsonl(folder / "wazuh_synthetic.jsonl", events)
    windows = [{"hour": r["hour"], **meta[r["hour"]], **dict(zip(behavior.FEATURES, r["values"]))}
               for r in behavior.aggregate(events)]
    need(len(windows) == 800, "Agregation incomplete")
    need(all(r["label"] == 0 for r in windows[:TRAIN_IF]), "Reference non benigne")
    previous.dump_csv(folder / "wazuh_windows.csv", windows)
    return results


def mad(detector_class, features, folder):
    plan = make_plan(TRAIN_MAD, SEEDS_MAD, previous.CATEGORIES_MAD)
    generators = {k: random.Random(v+1000) for k, v in SEEDS_MAD.items()}
    windows, events = [], []
    for i, (partition, category) in enumerate(plan):
        stamp = START + timedelta(minutes=5*i)
        window_events = previous.cloud_window(generators[partition], stamp, category, i)
        events.extend(window_events)
        sample = features(window_events)
        need(set(sample) == {"activity_count", "failed_count", "distinct_resources"}, "Caracteristiques MAD inattendues")
        windows.append({"window": stamp.isoformat(), "partition": partition, "scenario": category,
                        "label": previous.label(category), **sample})
    def sample(row):
        return {k: row[k] for k in ("activity_count", "failed_count", "distinct_resources")}
    detector = detector_class()
    train = [r for r in windows if r["partition"] == "train"]
    need(len(train) == TRAIN_MAD and all(r["label"] == 0 for r in train), "Reference MAD invalide")
    detector.fit([sample(r) for r in train])
    original = float(detector.threshold)
    def predict(records, threshold):
        # Same reference statistics; use the real score() logic with a candidate threshold.
        model = detector_class(threshold=threshold)
        model.baseline = detector.baseline
        rows = []
        for r in records:
            outcome = model.score(sample(r))
            need(outcome["status"] == "evaluated", "Fenêtre MAD non evaluable")
            rows.append({**r, "score": float(outcome["anomaly_score"]),
                         "prediction": int(outcome["is_anomaly"])})
        return rows
    cal = [r for r in windows if r["partition"] == "validation"]
    test = [r for r in windows if r["partition"] == "test"]
    grid = [1.5 + .25*i for i in range(15)]
    candidate, choices, selection = select_threshold(cal, grid, original, MAX_FPR_MAD, predict)
    results = export_comparison(folder, "mad", cal, test, original, candidate, choices, MAX_FPR_MAD, selection, predict)
    results.update({"model": "MAD", "train_windows": TRAIN_MAD, "window_minutes": 5, "seeds": SEEDS_MAD,
                    "raw_events": len(events), "reference_statistics": detector.baseline})
    previous.dump_csv(folder / "cloud_windows.csv", windows)
    previous.dump_jsonl(folder / "cloud_synthetic.jsonl", events)
    return results


def html_report(path, data):
    esc = html.escape
    def pct(v): return f"{v*100:.1f}".replace(".", ",")+" %"
    def section(title, r):
        v0,v1,t0,t1 = (r[k] for k in ("validation_original","validation_candidate","test_original","test_candidate"))
        rows = "".join(f"<tr><th>{name}</th><td>{pct(v0[key])}</td><td>{pct(v1[key])}</td><td>{pct(t0[key])}</td><td>{pct(t1[key])}</td></tr>"
                       for name,key in (("Exactitude","accuracy"),("Précision","precision"),("Rappel","recall"),("F1","f1"),("Faux positifs","false_positive_rate")))
        def matrix(c, name):
            return f'<div><h3>{name}</h3><table><thead><tr><th>Réel / prédit</th><th>Normal</th><th>Anormal</th></tr></thead><tbody><tr><th>Normal</th><td class="good">{c["TN"]}</td><td class="bad">{c["FP"]}</td></tr><tr><th>Anormal</th><td class="bad">{c["FN"]}</td><td class="good">{c["TP"]}</td></tr></tbody></table></div>'
        return f'''<section><h2>{esc(title)}</h2><p>{r["train_windows"]} fenêtres d'apprentissage ou de référence · 120 validation · 120 test</p><p>Seuil original : <b>{r["threshold_original"]:.6f}</b> · candidat : <b>{r["threshold_candidate"]:.6f}</b> · plafond de faux positifs : {pct(r["validation_fpr_cap"])}</p><table><thead><tr><th></th><th colspan="2">Validation (choix du seuil)</th><th colspan="2">Test inédit</th></tr><tr><th>Métrique</th><th>Original</th><th>Candidat</th><th>Original</th><th>Candidat</th></tr></thead><tbody>{rows}</tbody></table><div class="grid">{matrix(t0["confusion"],"Test : seuil original")}{matrix(t1["confusion"],"Test : seuil candidat")}</div><p><b>Décision :</b> {esc(r["recommendation"])}</p></section>'''
    content=f'''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CloudSentinel — Calibration ML</title><style>
body{{font-family:Arial,sans-serif;background:#e9eeee;color:#172427;margin:0;line-height:1.5}}main{{max-width:1100px;margin:auto;padding:32px 20px}}section{{background:white;border:1px solid #d3dddd;padding:22px;border-radius:12px;margin:20px 0}}h1{{line-height:1.2;font-size:30px}}h2,h3{{margin:8px 0 14px}}table{{width:100%;border-collapse:collapse;margin:12px 0}}th,td{{padding:9px;border:1px solid #d0dddd;text-align:left}}thead th{{background:#e6eeee}}.grid{{display:grid;grid-template-columns:1fr 1fr;gap:18px}}.good{{background:#e0f1e7}}.bad{{background:#fbe7e5}}.notice{{padding:14px;background:#fff8e8;border-left:4px solid #ad7d20}}@media(max-width:680px){{.grid{{grid-template-columns:1fr}}table{{font-size:12px}}th,td{{padding:5px}}}}@media print{{body{{background:white}}main{{padding:0}}section{{break-inside:avoid}}}}
</style></head><body><main><h1>CloudSentinel — Calibration expérimentale des seuils</h1><p class="notice">Les seuils candidats sont sélectionnés uniquement sur les données de validation. Le test indépendant ne sert pas à la sélection. Données synthétiques, pas de mesure terrain ; pas de modification de production.</p>{section("Isolation Forest · Wazuh",data["isolation_forest"])}{section("MAD · Cloud",data["mad"])}<section><h2>Protocole et intégrité</h2><p>Objectif fixé avant l'évaluation : maximiser le rappel sur validation sous un plafond de faux positifs, avec F1 puis FPR comme critères de départage. Un candidat est jugé prometteur seulement si le rappel progresse sur le test indépendant, F1 ne diminue pas et le plafond de faux positifs est respecté. Les moteurs ne sont pas comparés directement entre eux.</p><p>Code initial inchangé : {esc(str(data["sources_unchanged"]))}. Bases inchangées : {esc(str(data["database_unchanged"]))}.</p></section></main></body></html>'''
    path.write_text(content,encoding="utf-8")


def run(root, folder, original_record, before):
    sys.path.insert(0,str(root/"backend"))
    from app.services.detection_engine import behavior_ml
    from app.services.detection_engine.anomaly_detector import RobustAnomalyDetector
    from app.services.advanced_detection import features
    import sklearn
    source_hashes = original_record["model_source_sha256"]
    def check_sources():
        for rel, sha in source_hashes.items():
            path = (root/rel).resolve()
            need(path.is_relative_to(root) and path.is_file() and previous.file_sha(path)==sha,
                 f"Source modifiee depuis l'evaluation initiale : {rel}")
    check_sources()
    print("===== CALIBRATION ISOLATION FOREST =====",flush=True)
    r_if=isolation_forest(behavior_ml,folder)
    print("===== CALIBRATION MAD =====",flush=True)
    r_mad=mad(RobustAnomalyDetector,features,folder)
    check_sources()
    after=previous.db_snapshot(root)
    data={"evaluation_type":"synthetic_validation_and_independent_test",
          "scikit_learn":sklearn.__version__, "sources_unchanged":True,
          "database_before":before,"database_after":after,"database_unchanged":after==before,
          "model_source_sha256":source_hashes,
          "reference_benchmark":str(ORIGINAL),
          "threshold_selection":"Validation only; maximize recall under predefined FPR cap, then F1, FPR, distance",
          "test_decision_gate":"Recall strictly improves, F1 does not decrease, FPR <= cap",
          "limitations":["Synthetic scenarios only", "Distinct sources and time windows", "No deployment", "No evaluation of combined SOC engine"],
          "isolation_forest":r_if,"mad":r_mad}
    previous.dump_json(folder/"calibration_metrics.json",data)
    html_report(folder/"rapport_calibration.html",data)
    for model,r in (("Isolation Forest",r_if),("MAD",r_mad)):
        print(f"\n===== {model} =====")
        print(f"Seuil original : {r['threshold_original']:.6f} | Candidat : {r['threshold_candidate']:.6f}")
        print("Validation originale, candidat (rappel, FPR) :")
        for key in ("validation_original","validation_candidate"):
            print(key, f"recall={r[key]['recall']:.4f} FPR={r[key]['false_positive_rate']:.4f}")
        print("Test independant :")
        for key in ("test_original","test_candidate"):
            x=r[key]
            print(key, json.dumps(x["confusion"],ensure_ascii=False),
                  f"recall={x['recall']:.4f} f1={x['f1']:.4f} FPR={x['false_positive_rate']:.4f}")
        print("DECISION :",r["recommendation"])
    print("\nBASES INCHANGEES :",data["database_unchanged"])
    print("PREUVES :",folder)
    need(data["database_unchanged"],"Base changee durant l'evaluation ; examiner activite concurrente")
    print("CALIBRATION TERMINEE — aucun seuil de production modifie.")


def main():
    need(Path.cwd().resolve()==ROOT.resolve(),"Lancer depuis /mnt/d/CloudSentinel")
    previous.storage()
    need(ORIGINAL.is_file(),"Resultat ML initial introuvable")
    original_record=json.loads(ORIGINAL.read_text(encoding="utf-8"))
    need(original_record.get("evaluation_type")=="synthetic_holdout_benchmark" and
         original_record.get("database_unchanged") is True,"Evaluation initiale non confirmee")
    before=previous.db_snapshot(ROOT)
    folder=ROOT/"reports"/("validation-ml-calibration-"+datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    folder.mkdir(parents=True,exist_ok=False)
    previous.dump_json(folder/"database-before.json",before)
    print("PREUVES :",folder,flush=True)
    try:
        run(ROOT,folder,original_record,before)
    finally:
        after=previous.db_snapshot(ROOT)
        previous.dump_json(folder/"database-after.json",after)
        print("CONTROLE FINAL SQLITE :",after["integrity"])
        print("BASES INCHANGEES :",before==after)
        previous.storage()
        need(before==after,"Base changee au controle final : examiner activite concurrente")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,ImportError,sqlite3.Error) as exc:
        sys.exit("STOP : "+str(exc))

"""Evaluate the framework against the lab ground truth.

Inputs: the SQLite database built by ``cli.py ingest`` and the ground-truth
CSVs written by ``lab/campaign.py`` (lab_data/truth/<asset>.csv).

The ground truth says *what was done* (fault applied / reverted / benign
change).  The database says *what the framework concluded*.  The two are
produced independently, so this is a genuine test of detection.

Metrics (per check and overall)
-------------------------------
* Episode recall: a FAULT episode is DETECTED if at least one assessment
  between apply and revert reports its target check NON_COMPLIANT.
  Episodes with no assessment inside their window are UNOBSERVABLE and are
  reported separately (not counted as misses).
* Detection latency: first NON_COMPLIANT assessment time - apply time.
* Recovery latency: first COMPLIANT assessment after revert - revert time.
* False positives (assessment level): a NON_COMPLIANT result for a check
  while no fault for that check was active (a grace period of one
  collection interval after a revert is allowed for the next run to see it).
  Precision = TP observations / (TP + FP observations).
* Benign changes: share of BENIGN episodes that produced no NON_COMPLIANT
  result (configuration drift may still be recorded, which is correct).
* Undetermined rate: share of results that were UNKNOWN or ERROR.
* Risk response: share of detected faults where the risk score at detection
  was higher than the last score before the fault.
"""
from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from core.catalog import CHECKS
from core.timeutil import parse_iso
from storage.database import Database


@dataclass
class Episode:
    asset_id: str
    episode_id: str
    injection_id: str
    check_id: str
    kind: str
    applied: datetime
    reverted: datetime | None
    ok: bool


def load_truth(truth_dir: str | Path) -> list[Episode]:
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for f in sorted(Path(truth_dir).glob("*.csv")):
        for r in csv.DictReader(f.open()):
            key = (r["asset_id"], r["episode_id"])
            e = rows.setdefault(key, {"asset_id": r["asset_id"], "episode_id": r["episode_id"],
                                      "injection_id": r["injection_id"], "check_id": r["check_id"], "kind": r["kind"],
                                      "applied": None, "reverted": None, "ok": True})
            t = parse_iso(r["action_time_utc"])
            if r["action"] == "APPLY":
                e["applied"] = e["applied"] or t      # first record wins
            else:
                e["reverted"] = e["reverted"] or t
            e["ok"] = e["ok"] and r["executed_ok"] in ("True", "true", "1")
    return [Episode(**e) for e in rows.values() if e["applied"] is not None]


def _observations(db: Database) -> dict[str, list[tuple[datetime, int, dict[str, str]]]]:
    out: dict[str, list[tuple[datetime, int, dict[str, str]]]] = defaultdict(list)
    runs = db.query("SELECT run_id, asset_id, started_at FROM assessment_runs WHERE status != 'FAILED' "
                    "AND data_origin = 'HOST' ORDER BY started_at, run_id")
    for r in runs:
        st = {cid: x["status"] for cid, x in db.check_results(r["run_id"]).items()}
        out[r["asset_id"]].append((parse_iso(r["started_at"]), r["run_id"], st))
    return out


def _scores(db: Database) -> dict[str, list[tuple[datetime, float]]]:
    out: dict[str, list[tuple[datetime, float]]] = defaultdict(list)
    for r in db.query("SELECT asset_id, calculated_at, score FROM risk_scores WHERE score IS NOT NULL ORDER BY calculated_at"):
        out[r["asset_id"]].append((parse_iso(r["calculated_at"]), r["score"]))
    return out


def _score_at(series: list[tuple[datetime, float]], t: datetime, before: bool) -> float | None:
    vals = [s for (ts, s) in series if (ts < t if before else ts <= t)]
    return vals[-1] if vals else None


def _pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    k = (len(xs) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return round(xs[lo] + (xs[hi] - xs[lo]) * (k - lo), 2)


def collection_cost(data_dir: str | Path | None) -> dict[str, Any] | None:
    """Collector run time per assessment, read from the raw evidence files (collection_ms)."""
    if not data_dir:
        return None
    ms = []
    for f in Path(data_dir).glob("evidence/*/*.json"):
        try:
            v = json.loads(f.read_text()).get("collection_ms")
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(v, (int, float)):
            ms.append(float(v))
    if not ms:
        return None
    return {"runs": len(ms), "median_ms": _r(statistics.median(ms)), "p95_ms": _pct(ms, 0.95), "max_ms": _r(max(ms))}


def evaluate(db: Database, truth_dir: str | Path, interval_minutes: float = 15.0,
             data_dir: str | Path | None = None) -> dict[str, Any]:
    episodes = load_truth(truth_dir)
    obs = _observations(db)
    scores = _scores(db)
    grace = timedelta(minutes=interval_minutes * 1.5)
    per_check = {c: {"episodes": 0, "detected": 0, "missed": 0, "unobservable": 0, "tp_obs": 0, "fp_obs": 0,
                     "latency_min": [], "recovery_min": []} for c in CHECKS}
    episode_rows = []
    benign = {"episodes": 0, "clean": 0}
    risk_up = risk_total = 0

    # active fault windows per (asset, check) for FP accounting
    windows: dict[tuple[str, str], list[tuple[datetime, datetime]]] = defaultdict(list)
    for e in episodes:
        if e.kind == "FAULT" and e.ok:
            windows[(e.asset_id, e.check_id)].append((e.applied, (e.reverted or datetime.max.replace(tzinfo=e.applied.tzinfo)) + grace))

    for e in episodes:
        series = obs.get(e.asset_id, [])
        end = e.reverted or (series[-1][0] if series else e.applied)
        inside = [(t, rid, st) for (t, rid, st) in series if e.applied < t <= end]
        if e.kind == "BENIGN":
            benign["episodes"] += 1
            if inside and all(st.get(e.check_id) != "NON_COMPLIANT" or any(a <= t <= b for a, b in windows[(e.asset_id, e.check_id)])
                              for t, _, st in inside):
                benign["clean"] += 1
            continue
        if not e.ok:
            episode_rows.append({**_row(e), "result": "INJECTION_FAILED"})
            continue
        pc = per_check[e.check_id]
        pc["episodes"] += 1
        if not inside:
            pc["unobservable"] += 1
            episode_rows.append({**_row(e), "result": "UNOBSERVABLE"})
            continue
        hit = next(((t, rid) for t, rid, st in inside if st.get(e.check_id) == "NON_COMPLIANT"), None)
        if hit:
            pc["detected"] += 1
            lat = (hit[0] - e.applied).total_seconds() / 60
            pc["latency_min"].append(lat)
            before = _score_at(scores.get(e.asset_id, []), e.applied, before=True)
            at = _score_at(scores.get(e.asset_id, []), hit[0], before=False)
            if before is not None and at is not None:
                risk_total += 1
                risk_up += at > before
            rec = None
            if e.reverted:
                after = next((t for t, _, st in series if t > e.reverted and st.get(e.check_id) == "COMPLIANT"), None)
                if after:
                    rec = (after - e.reverted).total_seconds() / 60
                    pc["recovery_min"].append(rec)
            episode_rows.append({**_row(e), "result": "DETECTED", "latency_min": round(lat, 1),
                                 "recovery_min": None if rec is None else round(rec, 1), "run_id": hit[1]})
        else:
            pc["missed"] += 1
            seen = sorted({st.get(e.check_id) for _, _, st in inside})
            episode_rows.append({**_row(e), "result": "MISSED", "statuses_seen": seen})

    # A check that already failed in an asset's first (baseline) assessment cannot be
    # evaluated on that asset: its later NON_COMPLIANT results are not attributable to
    # an injection.  Such (asset, check) pairs are reported and left out of FP counting.
    not_baseline = {asset: sorted(c for c, s in series[0][2].items() if s != "COMPLIANT")
                    for asset, series in obs.items() if series}
    undetermined = total = 0
    for asset, series in obs.items():
        for t, _, st in series:
            for cid, s in st.items():
                total += 1
                undetermined += s in ("UNKNOWN", "ERROR")
                if s != "NON_COMPLIANT" or cid not in per_check or cid in not_baseline.get(asset, []):
                    continue
                active = any(a <= t <= b for a, b in windows[(asset, cid)])
                per_check[cid]["tp_obs" if active else "fp_obs"] += 1

    def summary(d: dict[str, Any]) -> dict[str, Any]:
        observable = d["detected"] + d["missed"]
        prec_den = d["tp_obs"] + d["fp_obs"]
        recall = d["detected"] / observable if observable else None
        precision = d["tp_obs"] / prec_den if prec_den else None
        f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
        return {"episodes": d["episodes"], "detected": d["detected"], "missed": d["missed"],
                "unobservable": d["unobservable"], "recall": _r(recall), "precision": _r(precision), "f1": _r(f1),
                "fp_observations": d["fp_obs"],
                "latency_median_min": _r(statistics.median(d["latency_min"])) if d["latency_min"] else None,
                "latency_p95_min": _pct(d["latency_min"], 0.95),
                "recovery_median_min": _r(statistics.median(d["recovery_min"])) if d["recovery_min"] else None}

    tot = {k: (sum(v[k] for v in per_check.values()) if not isinstance(next(iter(per_check.values()))[k], list)
               else [x for v in per_check.values() for x in v[k]]) for k in next(iter(per_check.values()))}
    return {
        "assets": sorted(obs), "assessments": sum(len(s) for s in obs.values()),
        "fault_episodes": sum(1 for e in episodes if e.kind == "FAULT"),
        "overall": summary(tot),
        "per_check": {c: summary(v) for c, v in per_check.items() if v["episodes"] or v["fp_obs"]},
        "benign_episodes": benign["episodes"],
        "benign_without_false_alarm": _r(benign["clean"] / benign["episodes"]) if benign["episodes"] else None,
        "undetermined_rate": _r(undetermined / total) if total else None,
        "risk_increased_on_detection": _r(risk_up / risk_total) if risk_total else None,
        "collection_cost": collection_cost(data_dir),
        "not_compliant_at_baseline": {a: c for a, c in not_baseline.items() if c},
        "episodes": episode_rows,
    }


def _row(e: Episode) -> dict[str, Any]:
    return {"asset_id": e.asset_id, "episode_id": e.episode_id, "injection_id": e.injection_id, "check_id": e.check_id,
            "applied": e.applied.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reverted": e.reverted.strftime("%Y-%m-%dT%H:%M:%SZ") if e.reverted else None}


def _r(x: float | None) -> float | None:
    return None if x is None else round(float(x), 3)


def write_report(result: dict[str, Any], out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "real_eval.json").write_text(json.dumps(result, indent=2, default=str))
    with (out / "real_eval_episodes.csv").open("w", newline="") as fh:
        cols = ["asset_id", "episode_id", "injection_id", "check_id", "applied", "reverted", "result",
                "latency_min", "recovery_min", "run_id", "statuses_seen"]
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(result["episodes"])
    o = result["overall"]
    lines = ["# Lab evaluation (HOST data, ground truth from lab/campaign.py)", "",
             f"Assets: {', '.join(result['assets'])}; assessments: {result['assessments']}; "
             f"fault episodes: {result['fault_episodes']}; benign changes: {result['benign_episodes']}", "",
             "| Metric | Value |", "|---|---|",
             f"| Episode recall | {o['recall']} ({o['detected']}/{o['detected'] + o['missed']}) |",
             f"| Precision (assessment level) | {o['precision']} |", f"| F1 | {o['f1']} |",
             f"| False-positive observations | {o['fp_observations']} |",
             f"| Detection latency median / p95 (min) | {o['latency_median_min']} / {o['latency_p95_min']} |",
             f"| Recovery latency median (min) | {o['recovery_median_min']} |",
             f"| Benign changes without false alarm | {result['benign_without_false_alarm']} |",
             f"| Undetermined (UNKNOWN/ERROR) rate | {result['undetermined_rate']} |",
             f"| Risk score rose on detection | {result['risk_increased_on_detection']} |",
             f"| Asset/check pairs not compliant at baseline (excluded) | "
             f"{sum(len(v) for v in result.get('not_compliant_at_baseline', {}).values())} |",
             f"| Collector run time median / p95 (ms) | "
             f"{(result.get('collection_cost') or {}).get('median_ms')} / {(result.get('collection_cost') or {}).get('p95_ms')} |", "",
             "| Check | Episodes | Detected | Missed | Unobservable | Recall | Precision | Median latency (min) |",
             "|---|---|---|---|---|---|---|---|"]
    for c, v in result["per_check"].items():
        lines.append(f"| {c} | {v['episodes']} | {v['detected']} | {v['missed']} | {v['unobservable']} | "
                     f"{v['recall']} | {v['precision']} | {v['latency_median_min']} |")
    (out / "real_eval.md").write_text("\n".join(lines) + "\n")
    return [out / "real_eval.json", out / "real_eval_episodes.csv", out / "real_eval.md"]

"""Second reading of a lab run: check the ground truth against the collected evidence.

The raw evaluation (real_eval.py) trusts the campaign log: an injection that was
logged is assumed to have taken effect, and a revert is assumed to have restored
compliance.  This script tests both assumptions against the evidence the
framework itself stored, and reports the metrics with and without the
corrections, so a reader can see exactly what changed and why.

Rule 1 - ineffective injection: a FAULT episode whose evidence shows the target
         condition never existed (for LOG-001: logs stayed persistent because
         rsyslog kept running) is excluded from recall.
Rule 2 - revert side effect: a NON_COMPLIANT KRN-001 result after an
         ip_forwarding_on revert, whose only violation is a redirect setting, is
         a real state of the host caused by the revert (writing ip_forward makes
         the kernel reset accept_redirects), so it is counted as a correct
         detection, not a false positive.

Both raw and corrected numbers must be reported together.
"""
from __future__ import annotations

import csv
import json
import sqlite3
import sys
from pathlib import Path


def annotate(db_path: str, results_dir: str) -> dict:
    res_dir = Path(results_dir)
    raw = json.loads((res_dir / "real_eval.json").read_text())
    eps = list(csv.DictReader((res_dir / "real_eval_episodes.csv").open()))
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row

    def evidence(asset, check, t0, t1):
        return [json.loads(r["evidence"]) for r in con.execute(
            "SELECT cr.evidence FROM check_results cr JOIN assessment_runs r ON r.run_id = cr.run_id "
            "WHERE cr.check_id = ? AND r.asset_id = ? AND r.started_at > ? AND r.started_at <= ?",
            (check, asset, t0, t1))]

    ineffective = []
    for e in eps:
        if e["result"] != "MISSED" or e["injection_id"] != "logging_volatile":
            continue
        evs = [x.get("evidence", x) for x in evidence(e["asset_id"], "LOG-001", e["applied"], e["reverted"])]
        if evs and all(x.get("rsyslog_active") and x.get("persistent_logging") for x in evs):
            ineffective.append(e["episode_id"])

    side_effect = 0
    reverts = {e["asset_id"]: e["reverted"] for e in eps if e["injection_id"] == "ip_forwarding_on" and e["reverted"]}
    for asset, t in reverts.items():
        for r in con.execute(
                "SELECT cr.reason FROM check_results cr JOIN assessment_runs r ON r.run_id = cr.run_id "
                "WHERE cr.check_id = 'KRN-001' AND cr.status = 'NON_COMPLIANT' AND r.asset_id = ? AND r.started_at > ?",
                (asset, t)):
            if "redirects" in r["reason"] and "ip_forward is" not in r["reason"]:
                side_effect += 1

    o = raw["overall"]
    detected, missed = o["detected"], o["missed"] - len(ineffective)
    fp = max(0, o["fp_observations"] - side_effect)
    tp_obs = round(o["precision"] * o["fp_observations"] / (1 - o["precision"])) if o["precision"] and o["precision"] < 1 else None
    out = {
        "raw": {"recall": o["recall"], "precision": o["precision"], "f1": o["f1"],
                "missed": o["missed"], "fp_observations": o["fp_observations"]},
        "ineffective_injections": ineffective,
        "revert_side_effect_observations": side_effect,
        "corrected": {
            "recall": round(detected / (detected + missed), 3) if detected + missed else None,
            "fp_observations": fp,
            "precision": round(tp_obs / (tp_obs + fp), 3) if tp_obs is not None and tp_obs + fp else (1.0 if fp == 0 else None),
        },
    }
    lines = ["# Lab run: ground truth checked against evidence", "",
             "| | Raw (campaign log trusted) | Corrected (evidence-checked) |", "|---|---|---|",
             f"| Episode recall | {o['recall']} ({o['detected']}/{o['detected'] + o['missed']}) | "
             f"{out['corrected']['recall']} ({detected}/{detected + missed}) |",
             f"| False-positive observations | {o['fp_observations']} | {fp} |",
             f"| Precision | {o['precision']} | {out['corrected']['precision']} |", "",
             f"**Ineffective injections ({len(ineffective)}):** {', '.join(ineffective) or 'none'}. "
             "The `logging_volatile` injection switched journald to volatile storage and stopped rsyslog, but "
             "Ubuntu's `syslog.socket` started rsyslog again, so logs stayed persistent. The stored evidence shows "
             "`rsyslog_active: true` and `persistent_logging: true` throughout, so COMPLIANT was the correct result.", "",
             f"**Revert side effects ({side_effect} observations):** after `ip_forwarding_on` was reverted with "
             "`sysctl -w net.ipv4.ip_forward=0`, the kernel reset `conf.all.accept_redirects` to 1. The host really was "
             "non-compliant, so the framework was right and the campaign log was wrong.", "",
             "Both injections were corrected afterwards in lab/misconfig.py (stop syslog.socket; reload all sysctl "
             "files on revert). Report the raw and corrected figures together and explain the difference."]
    (res_dir / "real_eval_annotated.md").write_text("\n".join(lines) + "\n")
    (res_dir / "real_eval_annotated.json").write_text(json.dumps(out, indent=2))
    return out


if __name__ == "__main__":
    print(json.dumps(annotate(sys.argv[1], sys.argv[2]), indent=2))

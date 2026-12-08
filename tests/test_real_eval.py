"""real_eval scoring logic on a small hand-built timeline (test fixture, not lab results)."""
from __future__ import annotations

import csv
import json

from assessment.ingest import ingest
from evaluation.real_eval import evaluate, write_report
from evaluation.synthetic import compliant_evidence, mutate


def _write_truth(path, rows):
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["action_time_utc", "asset_id", "episode_id", "action", "injection_id",
                                           "check_id", "kind", "expected_status_after", "executed_ok", "note"])
        w.writeheader()
        for r in rows:
            w.writerow({"expected_status_after": "", "executed_ok": "True", "note": "", **r})


def test_metrics_on_known_timeline(db, model, params, opa, tmp_path):
    cfg = {"assets": [{"asset_id": "lab-web", "criticality": "High"}], "policy_params": params, "collector": {}}
    ev = tmp_path / "evidence" / "lab-web"
    ev.mkdir(parents=True)
    base = compliant_evidence("lab-web", "2026-12-10T00:00:00Z", params)
    timeline = [
        ("00:00", {}),                                         # baseline
        ("00:15", {"SSH-001": {"permit_root_login": "yes"}}),  # fault E1 applied 00:05 -> detected, 10 min
        ("00:30", {}),                                         # E1 reverted 00:20 -> recovered
        ("00:45", {}),                                         # E2 (FILE-002) applied 00:40, never seen -> MISSED
        ("01:00", {"KRN-002": {"randomize_va_space": 0}}),     # no fault logged -> false positive
    ]
    for hhmm, changes in timeline:
        d = base
        for cid, kv in changes.items():
            d = mutate(d, cid, None, **kv)
        d = mutate(d, "FS-001", f"2026-12-10T{hhmm}:00Z")
        d["data_origin"] = "HOST"
        (ev / f"{hhmm.replace(':', '')}.json").write_text(json.dumps(d))
    ingest(db, cfg, model, tmp_path, opa)
    truth = tmp_path / "truth"
    truth.mkdir()
    _write_truth(truth / "lab-web.csv", [
        {"action_time_utc": "2026-12-10T00:05:00Z", "asset_id": "lab-web", "episode_id": "E1", "action": "APPLY",
         "injection_id": "ssh_root_login", "check_id": "SSH-001", "kind": "FAULT"},
        {"action_time_utc": "2026-12-10T00:20:00Z", "asset_id": "lab-web", "episode_id": "E1", "action": "REVERT",
         "injection_id": "ssh_root_login", "check_id": "SSH-001", "kind": "FAULT"},
        {"action_time_utc": "2026-12-10T00:40:00Z", "asset_id": "lab-web", "episode_id": "E2", "action": "APPLY",
         "injection_id": "var_tmp_no_sticky", "check_id": "FILE-002", "kind": "FAULT"},
        {"action_time_utc": "2026-12-10T00:50:00Z", "asset_id": "lab-web", "episode_id": "E2", "action": "REVERT",
         "injection_id": "var_tmp_no_sticky", "check_id": "FILE-002", "kind": "FAULT"},
    ])
    r = evaluate(db, truth, interval_minutes=15)
    assert r["overall"]["detected"] == 1 and r["overall"]["missed"] == 1 and r["overall"]["recall"] == 0.5
    assert r["per_check"]["SSH-001"]["latency_median_min"] == 10.0
    assert r["per_check"]["SSH-001"]["recovery_median_min"] == 10.0
    assert r["per_check"]["KRN-002"]["fp_observations"] == 1
    assert r["overall"]["precision"] == 0.5          # 1 true NON_COMPLIANT observation, 1 false
    assert r["risk_increased_on_detection"] == 1.0
    files = write_report(r, tmp_path / "out")
    assert all(f.exists() for f in files)

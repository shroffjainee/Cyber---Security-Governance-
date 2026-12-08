"""Replaying collected lab files: time order, idempotence, scores dated at evidence time."""
from __future__ import annotations

import json

from assessment.ingest import ingest
from evaluation.synthetic import compliant_evidence, mutate


def test_ingest_replays_in_time_order_once(db, model, params, opa, tmp_path):
    cfg = {"assets": [{"asset_id": "lab-web", "criticality": "High"}], "policy_params": params, "collector": {}}
    d = tmp_path / "evidence" / "lab-web"
    d.mkdir(parents=True)
    e1 = compliant_evidence("lab-web", "2026-12-10T00:00:00Z", params)
    e2 = mutate(e1, "SSH-001", "2026-12-10T00:30:00Z", permit_root_login="yes")
    e1["data_origin"] = e2["data_origin"] = "HOST"
    (d / "b.json").write_text(json.dumps(e1))          # file names deliberately out of order
    (d / "a.json").write_text(json.dumps(e2))
    out = ingest(db, cfg, model, tmp_path, opa)
    assert out["evidence"] == 2 and not out["errors"]
    runs = db.query("SELECT run_id, started_at FROM assessment_runs ORDER BY run_id")
    assert [r["started_at"] for r in runs] == ["2026-12-10T00:00:00Z", "2026-12-10T00:30:00Z"]
    cats = [r["category"] for r in db.query("SELECT category FROM config_drift_events ORDER BY drift_id")]
    assert cats[0] == "BASELINE" and "NEW_NON_COMPLIANCE" in cats
    scores = db.query("SELECT calculated_at FROM risk_scores ORDER BY score_id")
    assert [s["calculated_at"] for s in scores] == ["2026-12-10T00:00:00Z", "2026-12-10T00:30:00Z"]
    assert ingest(db, cfg, model, tmp_path, opa)["skipped_known"] == 2

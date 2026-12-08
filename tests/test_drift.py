"""Configuration drift detection tests (SYNTHETIC evidence; OPA used for realistic statuses)."""
from __future__ import annotations


import pytest

from assessment.pipeline import register_asset, store_evidence_assessment
from drift.drift_detector import canonical_hash, evidence_diff, normalize_check, normalize_evidence
from evaluation.synthetic import collector_error, compliant_evidence, mutate, with_time


@pytest.fixture
def setup(db, params, opa):
    register_asset(db, {"asset_id": "syn-d", "criticality": "Medium"}, "SYNTHETIC")
    base = compliant_evidence("syn-d", "2026-09-01T00:00:00Z", params)
    return db, base, opa


def cats(db, run_id):
    return [(e["category"], e["check_id"]) for e in db.drift_events_for_run(run_id)]


def test_normalization_ignores_time_order_whitespace_and_line_numbers(params):
    a = compliant_evidence("x", "2026-01-01T00:00:00Z", params)
    b = with_time(a, "2026-02-02T00:00:00Z")
    b["checks"]["SVC-001"]["evidence"]["running_units"].reverse()
    b["checks"]["FW-001"]["evidence"]["rules"] = ["22/tcp    |  ALLOW IN | Anywhere"]
    a["checks"]["SSH-001"]["evidence"]["value_origin"] = "/etc/ssh/sshd_config:12"
    b["checks"]["SSH-001"]["evidence"]["value_origin"] = "/etc/ssh/sshd_config:30"
    assert canonical_hash(normalize_evidence(a)) == canonical_hash(normalize_evidence(b))


def test_normalization_detects_real_change(params):
    a = compliant_evidence("x", "2026-01-01T00:00:00Z", params)
    b = mutate(a, "SSH-001", permit_root_login="yes")
    assert normalize_check(a["checks"]["SSH-001"]) != normalize_check(b["checks"]["SSH-001"])


def test_evidence_diff_lists():
    before, after = evidence_diff({"e": {"units": ["a", "b"]}}, {"e": {"units": ["b", "c"]}})
    assert before == {"e.units": {"removed": ["a"]}} and after == {"e.units": {"added": ["c"]}}


def test_first_assessment_is_baseline_not_drift(setup):
    db, base, opa = setup
    run = store_evidence_assessment(db, base, opa)
    assert cats(db, run) == [("BASELINE", None)]


def test_new_non_compliance_and_correction(setup):
    db, base, opa = setup
    store_evidence_assessment(db, base, opa)
    r2 = store_evidence_assessment(db, mutate(base, "FW-001", ts="2026-09-02T00:00:00Z", active=False), opa)
    ev = db.drift_events_for_run(r2)
    assert [(e["category"], e["check_id"], e["priority"]) for e in ev] == [("NEW_NON_COMPLIANCE", "FW-001", "CRITICAL")]
    assert '"evidence.active":true' in ev[0]["previous_value"] and '"evidence.active":false' in ev[0]["current_value"]
    r3 = store_evidence_assessment(db, with_time(base, "2026-09-03T00:00:00Z"), opa)
    assert cats(db, r3) == [("CORRECTED", "FW-001")]


def test_no_change_no_events(setup):
    db, base, opa = setup
    store_evidence_assessment(db, base, opa)
    r2 = store_evidence_assessment(db, with_time(base, "2026-09-02T00:00:00Z"), opa)
    assert cats(db, r2) == []


def test_configuration_change_without_status_change(setup):
    db, base, opa = setup
    store_evidence_assessment(db, base, opa)
    r2 = store_evidence_assessment(db, mutate(base, "SVC-001", ts="2026-09-02T00:00:00Z",
                                              running_units=["cron", "nginx", "ssh"]), opa)
    ev = db.drift_events_for_run(r2)
    assert [(e["category"], e["priority"]) for e in ev] == [("CONFIGURATION_CHANGE", "LOW")]
    assert "nginx" in ev[0]["current_value"]


def test_missing_evidence_and_incomplete(setup):
    db, base, opa = setup
    store_evidence_assessment(db, base, opa)
    r2 = store_evidence_assessment(db, collector_error(with_time(base, "2026-09-02T00:00:00Z"), "LOCK-001"), opa)
    c = cats(db, r2)
    assert ("MISSING_EVIDENCE", "LOCK-001") in c and ("ASSESSMENT_INCOMPLETE", None) in c
    assert db.get_run(r2)["status"] == "PARTIAL"


def test_failed_assessment_not_used_as_reference(setup):
    db, base, _ = setup
    opa = setup[2]
    r1 = store_evidence_assessment(db, base, opa)
    r2 = store_evidence_assessment(db, with_time(base, "2026-09-02T00:00:00Z"), None)  # OPA unavailable
    assert db.get_run(r2)["status"] == "FAILED" and cats(db, r2) == [("ASSESSMENT_FAILED", None)]
    r3 = store_evidence_assessment(db, mutate(base, "SSH-001", ts="2026-09-03T00:00:00Z", permit_root_login="yes"), opa)
    ev = db.drift_events_for_run(r3)
    assert ev[0]["previous_run_id"] == r1 and ev[0]["category"] == "NEW_NON_COMPLIANCE"


def test_policy_param_change_flagged(setup):
    db, base, opa = setup
    store_evidence_assessment(db, base, opa)
    doc = with_time(base, "2026-09-02T00:00:00Z")
    doc["policy_params"]["password_min_length"] = 16
    r2 = store_evidence_assessment(db, doc, opa)
    c = cats(db, r2)
    assert ("POLICY_CHANGE", None) in c and ("NEW_NON_COMPLIANCE", "PWD-001") in c


def test_unknown_to_non_compliant_is_transition(setup):
    db, base, opa = setup
    store_evidence_assessment(db, mutate(base, "FW-001", active=None), opa)
    r2 = store_evidence_assessment(db, mutate(base, "FW-001", ts="2026-09-02T00:00:00Z", active=False), opa)
    assert ("COMPLIANCE_TRANSITION", "FW-001") in cats(db, r2)


def test_no_secrets_in_snapshots(setup):
    db, base, opa = setup
    r = store_evidence_assessment(db, base, opa)
    text = db.query("SELECT normalized_evidence FROM config_snapshots WHERE run_id=?", (r,))[0]["normalized_evidence"]
    assert "$6$" not in text and "PRIVATE KEY" not in text
    assert "collected_at" not in text  # timestamps removed from normalized evidence

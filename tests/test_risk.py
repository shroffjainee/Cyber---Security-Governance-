"""Risk scoring and risk-drift tests: boundaries, missing/invalid inputs, weights, aggregation, repeatability."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from core.catalog import CHECKS
from core.config import ConfigError, validate_weights
from risk.risk_score import combine, compliance_component, compute_risk, drift_component, vulnerability_component

NOW = datetime(2026, 9, 10, tzinfo=timezone.utc)
ALL_OK = {c: {"status": "COMPLIANT", "result_id": i} for i, c in enumerate(CHECKS, 1)}


def scan(days_old: float = 1) -> dict:
    return {"scan_id": 1, "scan_ended_at": (NOW - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%SZ")}


def f(key: str, cvss, label=None, qod=80, status="OPEN", fid=1) -> dict:
    return {"finding_id": fid, "finding_key": key, "cvss_score": cvss, "severity_label": label, "qod": qod,
            "status": status, "name": key, "cves": []}


def risk(model, **kw):
    args = dict(check_results=ALL_OK, findings=[], scan=scan(), drift_events=[], is_baseline=False,
                criticality="Medium", now=NOW)
    args.update(kw)
    return compute_risk(model, **args)


# ------------------------------------------------------------ boundaries
def test_minimum_score(model):
    r = risk(model, criticality="Low")
    assert r["status"] == "COMPLETE" and r["score"] == pytest.approx(0.10 * 25)


def test_maximum_score_capped_at_100(model):
    findings = [f(f"k{i}", 10.0, fid=i) for i in range(50)]
    nc = {c: {"status": "NON_COMPLIANT", "result_id": 1} for c in CHECKS}
    events = [{"drift_id": i, "check_id": c, "category": "NEW_NON_COMPLIANCE", "priority": "CRITICAL",
               "detected_at": "2026-09-09T00:00:00Z"} for i, c in enumerate(CHECKS)]
    r = risk(model, findings=findings, check_results=nc, drift_events=events, criticality="Critical")
    assert r["score"] == 100.0 and r["band"] == "Critical"
    for k in "VCDA":
        assert 0 <= r["components"][k]["value"] <= 100


def test_vulnerability_formula(model):
    c = vulnerability_component([f("a", 9.8), f("b", 2.6, fid=2)], scan(), model["vulnerability"], NOW)
    expected = 0.7 * 98 + 0.3 * 100 * ((0.98 + 0.26) / 10)
    assert c["value"] == pytest.approx(expected)


def test_bands_boundaries(model):
    from risk.risk_score import _band
    assert _band(24.99, model["bands"]) == "Low" and _band(25, model["bands"]) == "Medium"
    assert _band(75, model["bands"]) == "Critical" and _band(0, model["bands"]) == "Low"


# ------------------------------------------------------------ missing data
def test_no_scan_is_not_zero_risk(model):
    r = risk(model, scan=None, findings=None)
    assert r["components"]["V"]["value"] is None and r["status"] == "PARTIAL"
    assert r["upper"] - r["lower"] == pytest.approx(45.0)        # missing V spans 0..100 * 0.45
    assert any("not zero" in w for w in r["warnings"])


def test_stale_scan_flagged(model):
    r = risk(model, findings=[f("a", 5.0)], scan=scan(days_old=45))
    assert r["components"]["V"]["stale"] and r["status"] == "PARTIAL"


def test_unknown_when_most_weight_missing(model):
    r = risk(model, scan=None, findings=None, check_results=None, drift_events=None)
    assert r["status"] == "UNKNOWN" and r["score"] is None


def test_undetermined_checks_penalised_with_bounds(model):
    res = copy.deepcopy(ALL_OK)
    res["FW-001"]["status"] = "UNKNOWN"
    c = compliance_component(res, model["compliance"])
    w = model["compliance"]["check_weights"]
    total = sum(w.values())
    assert c["value"] == pytest.approx(100 * 0.5 * w["FW-001"] / total)
    assert c["lower"] == 0 and c["upper"] == pytest.approx(100 * w["FW-001"] / total)


def test_too_many_undetermined_makes_c_unavailable(model):
    res = {c: {"status": "ERROR", "result_id": 1} for c in CHECKS}
    assert compliance_component(res, model["compliance"])["available"] is False


def test_missing_cvss_uses_label_then_default(model):
    c = vulnerability_component([f("a", None, "High"), f("b", None, None, fid=2)], scan(), model["vulnerability"], NOW)
    assert c["details"]["estimated_cvss"] == 2
    assert c["details"]["max_cvss"] == model["vulnerability"]["label_fallback_cvss"]["high"]


def test_low_qod_and_false_positive_excluded(model):
    c = vulnerability_component([f("a", 9.0, qod=10), f("b", 9.0, status="FALSE_POSITIVE", fid=2)], scan(),
                                model["vulnerability"], NOW)
    assert c["value"] == 0 and c["details"]["excluded_low_qod"] == 1


def test_duplicate_findings_not_double_counted(model):
    one = vulnerability_component([f("a", 7.0)], scan(), model["vulnerability"], NOW)
    dup = vulnerability_component([f("a", 7.0), f("a", 7.0, fid=2)], scan(), model["vulnerability"], NOW)
    assert one["value"] == dup["value"]


def test_baseline_drift_is_zero_and_flagged(model):
    d = drift_component([], {c: "COMPLIANT" for c in CHECKS}, True, model["drift"])
    assert d["value"] == 0 and d["details"]["baseline"]


def test_drift_latest_event_per_check_and_resolved_ignored(model):
    ev = [{"drift_id": 1, "check_id": "FW-001", "category": "NEW_NON_COMPLIANCE", "priority": "CRITICAL", "detected_at": "a"},
          {"drift_id": 2, "check_id": "FW-001", "category": "CONFIGURATION_CHANGE", "priority": "MEDIUM", "detected_at": "b"},
          {"drift_id": 3, "check_id": "SSH-001", "category": "NEW_NON_COMPLIANCE", "priority": "CRITICAL", "detected_at": "a"},
          {"drift_id": 4, "check_id": None, "category": "ASSESSMENT_INCOMPLETE", "priority": "MEDIUM", "detected_at": "a"}]
    statuses = {c: "COMPLIANT" for c in CHECKS} | {"FW-001": "NON_COMPLIANT"}
    d = drift_component(ev, statuses, False, model["drift"])
    assert d["value"] == 10  # only FW-001's latest (MEDIUM); SSH-001 resolved; INCOMPLETE ignored


# ---------------------------------------------------------- invalid input
def test_invalid_weights_rejected():
    with pytest.raises(ConfigError):
        validate_weights({"V": 0.5, "C": 0.5, "D": 0.2, "A": 0.1})
    with pytest.raises(ConfigError):
        validate_weights({"V": 1.1, "C": -0.1, "D": 0.0, "A": 0.0})
    with pytest.raises(ConfigError):
        validate_weights({"V": 1.0})


def test_out_of_range_component_rejected(model):
    comps = {k: {"value": 50.0, "available": True, "lower": 50, "upper": 50, "note": "", "details": {}} for k in "VCDA"}
    comps["V"]["value"] = 150.0
    with pytest.raises(ValueError):
        combine(comps, model["weights"], model["bands"])


def test_out_of_range_cvss_clamped(model):
    c = vulnerability_component([f("a", 12.0)], scan(), model["vulnerability"], NOW)
    assert c["value"] <= 100


# ---------------------------------------------- weights, aggregation, repeat
def test_weights_respected_and_sensitivity(model):
    r = risk(model, findings=[f("a", 8.0)])
    comps = r["components"]
    manual = sum(model["weights"][k] * comps[k]["value"] for k in "VCDA")
    assert r["score"] == pytest.approx(manual, abs=0.01)
    assert set(r["sensitivity"]) == set(model["alternative_weight_sets"])
    eq = r["sensitivity"]["equal"]
    assert eq == pytest.approx(sum(comps[k]["value"] for k in "VCDA") / 4, abs=0.01)


def test_more_findings_never_lower_v(model):
    a = vulnerability_component([f("a", 5.0)], scan(), model["vulnerability"], NOW)["value"]
    b = vulnerability_component([f("a", 5.0), f("b", 5.0, fid=2)], scan(), model["vulnerability"], NOW)["value"]
    assert b >= a


def test_repeatable(model):
    a = risk(model, findings=[f("a", 6.5)])
    b = risk(model, findings=[f("a", 6.5)])
    assert a == b


# ---------------------------------------------------------- risk drift (DB)
def test_risk_drift_baseline_increase_decrease(db, model, params, opa, tmp_path):
    from assessment.pipeline import register_asset, store_evidence_assessment
    from evaluation.synthetic import SAMPLE_FINDINGS, compliant_evidence, greenbone_xml, mutate, with_time
    from risk.risk_score import score_asset
    from vulnerability.greenbone_importer import import_report

    register_asset(db, {"asset_id": "syn-r", "criticality": "High", "ip_address": "10.1.1.1"}, "SYNTHETIC")
    p = tmp_path / "r.xml"
    p.write_text(greenbone_xml("rep", "10.1.1.1", "2026-09-01T00:00:00Z", "2026-09-01T01:00:00Z", SAMPLE_FINDINGS[1:]))
    import_report(db, p, "syn-r", "SYNTHETIC")
    base = compliant_evidence("syn-r", "2026-09-01T02:00:00Z", params)
    store_evidence_assessment(db, base, opa)
    s1 = score_asset(db, "syn-r", model, now=datetime(2026, 9, 1, 3, tzinfo=timezone.utc))
    store_evidence_assessment(db, mutate(base, "SSH-001", ts="2026-09-02T02:00:00Z", permit_root_login="yes"), opa)
    s2 = score_asset(db, "syn-r", model, now=datetime(2026, 9, 2, 3, tzinfo=timezone.utc))
    store_evidence_assessment(db, with_time(base, "2026-09-03T02:00:00Z"), opa)
    s3 = score_asset(db, "syn-r", model, now=datetime(2026, 9, 3, 3, tzinfo=timezone.utc))
    ev = {r["score_id"]: r for r in db.query("SELECT * FROM risk_drift_events")}
    assert ev[s1]["direction"] == "BASELINE"
    assert ev[s2]["direction"] == "INCREASED" and ev[s2]["significant"] == 1
    assert ev[s3]["direction"] == "DECREASED"
    # delta decomposes exactly into component contributions
    import json
    cd = json.loads(ev[s2]["component_deltas"])
    assert sum(v for v in cd.values() if v is not None) == pytest.approx(ev[s2]["delta"], abs=0.03)
    expl = db.query("SELECT factor, evidence_ref FROM risk_explanations WHERE score_id=? AND kind='DRIFT'", (s2,))
    assert any(e["factor"] == "compliance_transition" and e["evidence_ref"].startswith("check_results:") for e in expl)
    assert any(e["factor"] == "configuration_drift" for e in expl)


def test_risk_drift_not_comparable_across_model_versions(db, model, params, opa):
    from assessment.pipeline import register_asset, store_evidence_assessment
    from evaluation.synthetic import compliant_evidence
    from risk.risk_score import score_asset

    register_asset(db, {"asset_id": "syn-m", "criticality": "Low"}, "SYNTHETIC")
    store_evidence_assessment(db, compliant_evidence("syn-m", "2026-09-01T00:00:00Z", params), opa)
    score_asset(db, "syn-m", model, now=datetime(2026, 9, 1, 1, tzinfo=timezone.utc))
    m2 = copy.deepcopy(model)
    m2["model_version"] = "rdf-risk-test-next"
    s2 = score_asset(db, "syn-m", m2, now=datetime(2026, 9, 1, 2, tzinfo=timezone.utc))
    ev = db.query("SELECT direction FROM risk_drift_events WHERE score_id=?", (s2,))[0]
    assert ev["direction"] == "BASELINE"  # first score of the new model version, not a delta


def test_unknown_score_drift_not_computed(db, model):
    from risk.risk_score import score_asset
    db.upsert_asset("syn-u", "Low", data_origin="SYNTHETIC")
    sid = score_asset(db, "syn-u", model, now=NOW)
    assert db.get_score(sid)["status"] == "UNKNOWN"
    assert db.query("SELECT direction FROM risk_drift_events WHERE score_id=?", (sid,))[0]["direction"] == "NOT_COMPARABLE"

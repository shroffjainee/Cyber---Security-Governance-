"""End-to-end: evaluation scenarios, baseline comparison, CLI and dashboard (Streamlit AppTest)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.opa
ROOT = Path(__file__).resolve().parent.parent


def test_all_evaluation_scenarios_pass(opa):
    from evaluation.scenarios import metrics, run_all
    obs = run_all()
    failed = [o.name for o in obs if not o.passed]
    assert not failed, failed
    m = metrics(obs)
    assert m["check_fp"] == 0 and m["check_fn"] == 0 and m["drift_fp"] == 0 and m["drift_fn"] == 0


def test_baseline_comparison_runs(opa, tmp_path):
    from evaluation.baselines import run_comparison
    res = run_comparison(out_dir=tmp_path)
    assert len(res["table"]) == 6 and (tmp_path / "baseline_comparison.md").exists()
    assert all(r["risk_status"] == "COMPLETE" for r in res["table"])


def test_cli_assess_from_evidence_file(opa, tmp_path, params):
    import json

    import cli
    from evaluation.synthetic import compliant_evidence
    db = tmp_path / "cli.sqlite3"
    ev = compliant_evidence("ubuntu-vm-01", "2026-09-01T00:00:00Z", params)
    (tmp_path / "e.json").write_text(json.dumps(ev))
    assert cli.main(["--db", str(db), "init-db"]) == 0
    assert cli.main(["--db", str(db), "assess", "--asset-id", "ubuntu-vm-01", "--evidence", str(tmp_path / "e.json")]) == 0
    assert cli.main(["--db", str(db), "evaluate", "--evidence", str(tmp_path / "e.json")]) == 0


def test_dashboard_all_pages_render(opa, tmp_path):
    from streamlit.testing.v1 import AppTest

    from evaluation.demo import build_demo
    db = tmp_path / "demo.sqlite3"
    build_demo(db)
    os.environ["RDF_DB"] = str(db)
    try:
        at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()
        assert not at.exception
        pages = at.sidebar.radio[0].options
        assert len(pages) == 9
        for asset in ("syn-timeline", "syn-web-dmz"):
            at.sidebar.selectbox[0].set_value(asset)
            for p in pages:
                at.sidebar.radio[0].set_value(p).run()
                assert not at.exception, (asset, p, at.exception)
        assert any("SYNTHETIC" in w.value for w in at.warning)
    finally:
        os.environ.pop("RDF_DB", None)


def test_dashboard_empty_state(tmp_path):
    from streamlit.testing.v1 import AppTest
    os.environ["RDF_DB"] = str(tmp_path / "missing.sqlite3")
    try:
        at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()
        assert not at.exception and any("No database found" in i.value for i in at.info)
    finally:
        os.environ.pop("RDF_DB", None)

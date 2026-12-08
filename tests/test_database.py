"""SQLite layer tests: schema, constraints, transactions/rollback, duplicates, parameterization."""
from __future__ import annotations

import sqlite3

import pytest

from storage.database import SCHEMA_VERSION, Database, DatabaseError, DuplicateImportError

SCAN = {"asset_id": "a1", "source_report_id": "r1", "source_file": "x.xml", "file_sha256": "h1",
        "report_format": "GREENBONE_XML", "imported_at": "2026-09-01T00:00:00Z", "data_origin": "SYNTHETIC"}


@pytest.fixture
def adb(db):
    db.upsert_asset("a1", "High", "host", "10.0.0.1", data_origin="SYNTHETIC", changed_at="2026-09-01T00:00:00Z")
    return db


def test_schema_version_and_idempotent_init(db):
    assert db.init_schema() == SCHEMA_VERSION
    assert db.query("SELECT value FROM schema_meta WHERE key='schema_version'")[0]["value"] == str(SCHEMA_VERSION)
    tables = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    for t in ("assets", "assessment_runs", "config_snapshots", "check_results", "config_drift_events",
              "vulnerability_scans", "vulnerability_findings", "risk_scores", "risk_drift_events", "risk_explanations"):
        assert t in tables


def test_persistence_on_disk(tmp_path):
    p = tmp_path / "x.sqlite3"
    with Database(p) as d:
        d.init_schema()
        d.upsert_asset("a", "Low")
    with Database(p, read_only=True) as d:
        assert d.get_asset("a")["criticality"] == "Low"
        with pytest.raises(sqlite3.OperationalError):
            d.conn.execute("DELETE FROM assets")


def test_read_only_missing_file(tmp_path):
    with pytest.raises(DatabaseError):
        Database(tmp_path / "nope.sqlite3", read_only=True)


def test_criticality_history(adb):
    adb.upsert_asset("a1", "High")  # unchanged -> no new history row
    adb.upsert_asset("a1", "Critical", changed_at="2026-09-02T00:00:00Z")
    assert [h["criticality"] for h in adb.criticality_history("a1")] == ["High", "Critical"]
    with pytest.raises(ValueError):
        adb.upsert_asset("a1", "Extreme")


def test_check_constraint_status(adb):
    run = {"asset_id": "a1", "started_at": "t", "status": "COMPLETE", "data_origin": "SYNTHETIC"}
    with pytest.raises(sqlite3.IntegrityError):
        adb.store_assessment(run, None, [{"check_id": "X", "title": "x", "status": "MAYBE"}])
    assert adb.query("SELECT COUNT(*) n FROM assessment_runs")[0]["n"] == 0  # rolled back


def test_foreign_keys_enforced(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_run({"asset_id": "ghost", "started_at": "t", "status": "COMPLETE", "data_origin": "HOST"})


def test_duplicate_scan_import(adb):
    adb.store_scan(SCAN, [{"finding_key": "k1", "cvss_score": 5.0, "cves": ["CVE-2024-1"]}])
    with pytest.raises(DuplicateImportError):
        adb.store_scan(SCAN, [])
    with pytest.raises(DuplicateImportError):
        adb.store_scan({**SCAN, "file_sha256": "other"}, [])  # same report id for the same asset


def test_scan_rollback_on_bad_finding(adb):
    with pytest.raises(DatabaseError):
        adb.store_scan({**SCAN, "file_sha256": "h2", "source_report_id": "r2"},
                       [{"finding_key": "k1", "cvss_score": 5.0}, {"finding_key": "k2", "cvss_score": 42.0}])
    assert adb.query("SELECT COUNT(*) n FROM vulnerability_scans")[0]["n"] == 0
    assert adb.query("SELECT COUNT(*) n FROM vulnerability_findings")[0]["n"] == 0


def test_parameterized_queries_resist_injection(adb):
    evil = "a1' OR '1'='1"
    assert adb.get_asset(evil) is None
    adb.upsert_asset("x'); DROP TABLE assets;--", "Low")
    assert adb.get_asset("x'); DROP TABLE assets;--") is not None
    assert adb.query("SELECT COUNT(*) n FROM assets")[0]["n"] == 2


def test_previous_comparable_run_skips_failed_and_other_origin(adb):
    ids = []
    for status, origin in (("COMPLETE", "SYNTHETIC"), ("FAILED", "SYNTHETIC"), ("COMPLETE", "HOST"), ("PARTIAL", "SYNTHETIC")):
        ids.append(adb.insert_run({"asset_id": "a1", "started_at": "t", "status": status, "data_origin": origin}))
    assert adb.previous_comparable_run("a1", ids[3], "SYNTHETIC")["run_id"] == ids[0]
    assert adb.latest_successful_run("a1")["run_id"] == ids[3]


def test_latest_scan_respects_time(adb):
    adb.store_scan({**SCAN, "scan_ended_at": "2026-09-01T00:00:00Z"}, [])
    adb.store_scan({**SCAN, "file_sha256": "h3", "source_report_id": "r3", "scan_ended_at": "2026-09-05T00:00:00Z"}, [])
    assert adb.latest_scan("a1")["source_report_id"] == "r3"
    assert adb.latest_scan("a1", at="2026-09-02T00:00:00Z")["source_report_id"] == "r1"


def test_transaction_nested_rollback(adb):
    with pytest.raises(RuntimeError):
        with adb.transaction():
            adb.conn.execute("UPDATE assets SET hostname='changed' WHERE asset_id='a1'")
            raise RuntimeError("boom")
    assert adb.get_asset("a1")["hostname"] == "host"

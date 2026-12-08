"""Threat-intelligence import and its effect on the vulnerability score.

The KEV test uses the real CISA catalogue snapshot shipped in
sample_data/threat_intel/; EPSS and NVD inputs here are small hand-made
files in the official formats (test fixtures, not real scores).
"""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from risk.risk_score import vulnerability_component
from vulnerability.threat_intel import FeedFormatError, download, import_feed, parse_epss, parse_kev, parse_nvd

KEV_SNAPSHOT = Path(__file__).resolve().parent.parent / "sample_data" / "threat_intel" / "known_exploited_vulnerabilities.json"
NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)

EPSS_CSV = ("#model_version:v2025.03.14,score_date:2026-12-05T12:55:00Z\n"
            "cve,epss,percentile\nCVE-2024-6387,0.94,0.999\nCVE-2023-0001,0.01,0.40\nbad,2,0.1\n")
NVD_JSON = {"timestamp": "2026-12-05T00:00:00.000", "vulnerabilities": [
    {"cve": {"id": "CVE-2023-0001", "lastModified": "2026-01-01T00:00:00",
             "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}]}}},
    {"cve": {"id": "CVE-2023-0002", "metrics": {}}}]}


def test_real_kev_snapshot_parses():
    rows, version = parse_kev(KEV_SNAPSHOT.read_bytes())
    ids = {r["cve_id"] for r in rows}
    assert len(rows) > 1000 and version
    assert "CVE-2021-44228" in ids                      # Log4Shell is on KEV


def test_kev_rejects_garbage():
    with pytest.raises(FeedFormatError):
        parse_kev(b"not json")
    with pytest.raises(FeedFormatError):
        parse_kev(b'{"vulnerabilities": []}')


def test_epss_csv_and_gzip():
    rows, date = parse_epss(EPSS_CSV.encode())
    assert date == "2026-12-05" and [r["cve_id"] for r in rows] == ["CVE-2024-6387", "CVE-2023-0001"]
    rows2, _ = parse_epss(gzip.compress(EPSS_CSV.encode()))
    assert rows2 == rows
    with pytest.raises(FeedFormatError):
        parse_epss(b"a,b\n1,2\n")


def test_nvd_prefers_primary_v31():
    rows, _ = parse_nvd(json.dumps(NVD_JSON).encode())
    assert rows == [{"cve_id": "CVE-2023-0001", "base_score": 7.5, "cvss_version": "3.1",
                     "vector": "CVSS:3.1/AV:N", "last_modified": "2026-01-01T00:00:00"}]


def test_import_records_provenance_and_skips_identical_file(db, tmp_path):
    f = tmp_path / "epss.csv"
    f.write_text(EPSS_CSV)
    first = import_feed(db, "epss", f)
    assert first["status"] == "imported" and first["records"] == 2
    assert import_feed(db, "epss", f)["status"] == "unchanged"
    intel = db.intel_for_cves(["cve-2024-6387"])
    assert intel["CVE-2024-6387"]["epss"] == 0.94
    assert db.latest_feed("FIRST_EPSS")["feed_version"] == "2026-12-05"


def test_download_refuses_unlisted_hosts(tmp_path):
    with pytest.raises(ValueError):
        download("kev", tmp_path, url="https://evil.example.com/kev.json")
    with pytest.raises(ValueError):
        download("kev", tmp_path, url="http://www.cisa.gov/x.json")


def _finding(cves, cvss, key="k1"):
    return {"finding_id": 1, "finding_key": key, "status": "OPEN", "qod": 80, "cvss_score": cvss,
            "severity_label": "Medium", "name": "test", "cves": cves}


SCAN = {"scan_id": 1, "scan_ended_at": "2026-12-05T00:00:00Z"}


def test_kev_raises_severity_and_epss_adds(model):
    cfg, tcfg = model["vulnerability"], model["threat_intel"]
    plain = vulnerability_component([_finding(["CVE-2021-44228"], 5.0)], SCAN, cfg, NOW)
    kev = vulnerability_component([_finding(["CVE-2021-44228"], 5.0)], SCAN, cfg, NOW,
                                  {"CVE-2021-44228": {"kev": {}}}, tcfg)
    both = vulnerability_component([_finding(["CVE-2021-44228"], 5.0)], SCAN, cfg, NOW,
                                   {"CVE-2021-44228": {"kev": {}, "epss": 0.5}}, tcfg)
    assert plain["details"]["max_cvss"] == 5.0
    assert kev["details"]["max_cvss"] == tcfg["kev_floor"] and kev["details"]["kev_findings"] == 1
    assert both["details"]["max_cvss"] == 10.0          # 9.5 + 1.5*0.5 capped at 10
    assert plain["value"] < kev["value"] <= both["value"]


def test_nvd_fills_missing_cvss(model):
    v = vulnerability_component([_finding(["CVE-2023-0001"], None)], SCAN, model["vulnerability"], NOW,
                                {"CVE-2023-0001": {"nvd_score": 7.5}}, model["threat_intel"])
    top = v["details"]["top"][0]
    assert top["s"] == 7.5 and top["basis"] == "nvd" and v["details"]["estimated_cvss"] == 0


def test_low_epss_barely_moves_score(model):
    v = vulnerability_component([_finding(["CVE-X"], 4.0)], SCAN, model["vulnerability"], NOW,
                                {"CVE-X": {"epss": 0.01}}, model["threat_intel"])
    assert 4.0 < v["details"]["top"][0]["s"] < 4.05      # rounded to 2 dp

"""Greenbone importer tests. Fixtures are SYNTHETIC files shaped like Greenbone XML / CSV exports."""
from __future__ import annotations

import json

import pytest

from evaluation.synthetic import SAMPLE_FINDINGS, greenbone_csv, greenbone_xml
from storage.database import DuplicateImportError
from vulnerability.greenbone_importer import ReportFormatError, extract_cves, import_report, parse_cvss, parse_report

LEGACY_XML = """<?xml version="1.0"?>
<get_reports_response status="200" status_text="OK">
 <report id="legacy-1" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5">
  <report id="legacy-1">
   <omp><version>7.0</version></omp>
   <scan_start>2026-09-01T10:00:00+02:00</scan_start><scan_end>2026-09-01T11:00:00+02:00</scan_end>
   <results>
    <result id="r1"><name>Old style finding (synthetic)</name><host>10.0.0.9</host><port>80/tcp</port>
     <nvt oid="1.3.6.1.4.1.25623.1.0.111"><name>Old style finding</name><cvss_base>7.5</cvss_base>
       <cve>CVE-2020-1111, CVE-2020-2222</cve><tags>summary=Legacy summary|solution=Upgrade it</tags></nvt>
     <threat>High</threat><severity>7.5</severity><qod><value>70</value></qod></result>
    <result id="r2"><name>Old style finding (synthetic)</name><host>10.0.0.9</host><port>80/tcp</port>
     <nvt oid="1.3.6.1.4.1.25623.1.0.111"><cvss_base>7.5</cvss_base><cve>NOCVE</cve></nvt>
     <threat>High</threat><severity>7.5</severity></result>
    <result id="r3"><name>Overridden false positive</name><host>10.0.0.9</host><port>443/tcp</port>
     <nvt oid="1.3.6.1.4.1.25623.1.0.222"/><threat>False Positive</threat><severity>-1.0</severity></result>
    <result id="r4"><name>Other host</name><host>10.0.0.99</host><port>22/tcp</port>
     <nvt oid="1.3.6.1.4.1.25623.1.0.333"/><threat>Medium</threat><severity>5.0</severity></result>
   </results>
  </report>
 </report>
</get_reports_response>"""


@pytest.fixture
def asset(db):
    db.upsert_asset("syn-g", "High", ip_address="10.0.0.9", data_origin="SYNTHETIC")
    return db


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return p


def test_parse_helpers():
    assert parse_cvss("7.5") == 7.5 and parse_cvss("") is None and parse_cvss("n/a") is None and parse_cvss("x") is None
    assert extract_cves("CVE-2023-38408, cve-2024-12345 NOCVE") == ["CVE-2023-38408", "CVE-2024-12345"]


def test_modern_xml(tmp_path):
    p = write(tmp_path, "r.xml", greenbone_xml("rep-1", "10.0.0.9", "2026-09-01T08:00:00Z", "2026-09-01T09:00:00Z",
                                               SAMPLE_FINDINGS))
    rep, sha = parse_report(p)
    assert rep.report_format == "GREENBONE_XML" and rep.report_id == "rep-1" and rep.scanner_version == "22.4"
    assert rep.scan_ended_at == "2026-09-01T09:00:00Z" and len(sha) == 64
    top = next(f for f in rep.findings if f.cvss_score == 9.8)
    assert top.cves == ["CVE-2023-38408"] and top.nvt_oid.endswith("900001") and top.port == "22/tcp"
    assert top.cvss_vector.startswith("CVSS:3.1")


def test_legacy_xml_dedup_fp_and_timezone(tmp_path):
    rep, _ = parse_report(write(tmp_path, "l.xml", LEGACY_XML))
    assert rep.report_id == "legacy-1" and rep.scan_started_at == "2026-09-01T08:00:00Z"
    keys = {f.finding_key: f for f in rep.findings}
    assert rep.duplicate_count == 1                                   # r1/r2 same nvt/host/port merged
    f = keys["1.3.6.1.4.1.25623.1.0.111|10.0.0.9|80/tcp"]
    assert f.cves == ["CVE-2020-1111", "CVE-2020-2222"] and f.solution == "Upgrade it"
    fp = keys["1.3.6.1.4.1.25623.1.0.222|10.0.0.9|443/tcp"]
    assert fp.status == "FALSE_POSITIVE" and fp.cvss_score is None


def test_import_filters_other_hosts_and_records(asset, tmp_path):
    s = import_report(asset, write(tmp_path, "l.xml", LEGACY_XML), "syn-g", "SYNTHETIC")
    assert s["findings"] == 2 and s["skipped"] == 1 and s["duplicates_merged"] == 1
    rows = asset.query("SELECT host FROM vulnerability_findings")
    assert {r["host"] for r in rows} == {"10.0.0.9"}


def test_csv_import_and_missing_cvss(asset, tmp_path):
    rows = [dict(SAMPLE_FINDINGS[0]), dict(SAMPLE_FINDINGS[1], severity=None)]
    p = write(tmp_path, "r.csv", greenbone_csv("10.0.0.9", "2026-09-01T09:00:00Z", rows))
    s = import_report(asset, p, "syn-g", "SYNTHETIC")
    assert s["format"] == "GREENBONE_CSV" and s["findings"] == 2 and s["missing_cvss"] == 1
    f = asset.query("SELECT cvss_score, cves, port FROM vulnerability_findings ORDER BY finding_id")
    assert f[0]["cvss_score"] == 9.8 and json.loads(f[0]["cves"]) == ["CVE-2023-38408"] and f[0]["port"] == "22/tcp"
    assert f[1]["cvss_score"] is None
    assert asset.query("SELECT scan_ended_at FROM vulnerability_scans")[0]["scan_ended_at"] == "2026-09-01T09:00:00Z"


def test_duplicate_file_refused(asset, tmp_path):
    p = write(tmp_path, "l.xml", LEGACY_XML)
    import_report(asset, p, "syn-g", "SYNTHETIC")
    with pytest.raises(DuplicateImportError):
        import_report(asset, p, "syn-g", "SYNTHETIC")


def test_repeated_scan_new_report_id_allowed(asset, tmp_path):
    for i in range(2):
        p = write(tmp_path, f"r{i}.xml", greenbone_xml(f"rep-{i}", "10.0.0.9", "2026-09-01T08:00:00Z",
                                                       f"2026-09-0{i + 1}T09:00:00Z", SAMPLE_FINDINGS))
        import_report(asset, p, "syn-g", "SYNTHETIC")
    assert asset.query("SELECT COUNT(*) n FROM vulnerability_scans")[0]["n"] == 2
    assert asset.latest_scan("syn-g")["source_report_id"] == "rep-1"


@pytest.mark.parametrize("content", [
    "", "<report><results><result>", "<html><body>not a report</body></html>", "foo,bar\n1,2\n",
    '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><report><results/></report>',
    '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><r>&b;</r>',
])
def test_malformed_rejected(asset, tmp_path, content):
    p = write(tmp_path, "bad.xml", content)
    with pytest.raises(ReportFormatError):
        import_report(asset, p, "syn-g", "SYNTHETIC")
    assert asset.query("SELECT COUNT(*) n FROM vulnerability_scans")[0]["n"] == 0


def test_unknown_asset(db, tmp_path):
    with pytest.raises(ValueError):
        import_report(db, write(tmp_path, "l.xml", LEGACY_XML), "nobody")


def test_out_of_range_cvss_warning(tmp_path):
    xml = greenbone_xml("x", "h", "2026-09-01T00:00:00Z", "2026-09-01T01:00:00Z",
                        [dict(SAMPLE_FINDINGS[0], severity=12.0)])
    rep, _ = parse_report(write(tmp_path, "x.xml", xml))
    assert rep.findings[0].cvss_score is None and any("out of range" in w for w in rep.warnings)

"""Ubuntu OVAL results import (hand-made fixture in the oscap results format)."""
from __future__ import annotations

import pytest

from vulnerability.greenbone_importer import ReportFormatError
from vulnerability.oval_importer import import_oval, parse_oval_results

FIXTURE = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5"
              xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5"
              xmlns:d="http://oval.mitre.org/XMLSchema/oval-definitions-5">
  <generator><oval:product_name>cpe:/a:open-scap:oscap</oval:product_name>
    <oval:product_version>1.3.9</oval:product_version><oval:timestamp>2026-12-08T10:00:00</oval:timestamp></generator>
  <d:oval_definitions><d:definitions>
    <d:definition id="oval:com.ubuntu.noble:def:70001000000" class="patch" version="1">
      <d:metadata><d:title>USN-7000-1 -- OpenSSH vulnerability</d:title>
        <d:reference source="USN" ref_id="USN-7000-1" ref_url="https://ubuntu.com/security/notices/USN-7000-1"/>
        <d:advisory><d:severity>High</d:severity>
          <d:cve href="https://ubuntu.com/security/CVE-2024-6387" priority="high" cvss_score="8.1">CVE-2024-6387</d:cve>
        </d:advisory></d:metadata>
    </d:definition>
    <d:definition id="oval:com.ubuntu.noble:def:70002000000" class="patch" version="1">
      <d:metadata><d:title>USN-7001-1 -- libfoo vulnerabilities</d:title>
        <d:advisory><d:severity>Medium</d:severity>
          <d:cve priority="medium">CVE-2025-0001</d:cve></d:advisory></d:metadata>
    </d:definition>
    <d:definition id="oval:com.ubuntu.noble:def:70003000000" class="patch" version="1">
      <d:metadata><d:title>USN-7002-1 -- patched already</d:title></d:metadata>
    </d:definition>
  </d:definitions></d:oval_definitions>
  <results><system><definitions>
    <definition definition_id="oval:com.ubuntu.noble:def:70001000000" result="true" version="1"/>
    <definition definition_id="oval:com.ubuntu.noble:def:70002000000" result="true" version="1"/>
    <definition definition_id="oval:com.ubuntu.noble:def:70003000000" result="false" version="1"/>
  </definitions></system></results>
</oval_results>"""


def test_parse_hits_and_metadata():
    p = parse_oval_results(FIXTURE)
    assert p["evaluated"] == 3 and len(p["hits"]) == 2
    m = p["meta"]["oval:com.ubuntu.noble:def:70001000000"]
    assert m["cves"] == ["CVE-2024-6387"] and m["cvss"] == 8.1 and m["usn"] == "USN-7000-1"
    assert p["scanner_version"] == "oscap 1.3.9"


def test_import_stores_findings(db, tmp_path):
    db.upsert_asset("lab-01", "High")
    f = tmp_path / "20261208T100000Z.xml"
    f.write_bytes(FIXTURE)
    r = import_oval(db, f, "lab-01")
    assert r["findings"] == 2 and r["with_cvss"] == 1
    rows = db.findings_for_scan(r["scan_id"])
    by = {x["name"]: x for x in rows}
    assert by["USN-7001-1 -- libfoo vulnerabilities"]["cvss_score"] is None
    assert by["USN-7001-1 -- libfoo vulnerabilities"]["severity_label"] == "Medium"   # label fallback in V
    assert db.latest_scan("lab-01")["report_format"] == "UBUNTU_OVAL"


def test_rejects_other_xml_and_xxe():
    with pytest.raises(ReportFormatError):
        parse_oval_results(b"<report/>")
    with pytest.raises(ReportFormatError):
        parse_oval_results(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><oval_results>&e;</oval_results>')


def test_slim_results_keeps_findings():
    from vulnerability.oval_importer import slim_results
    full, slim = parse_oval_results(FIXTURE), parse_oval_results(slim_results(FIXTURE))
    assert slim["hits"] == full["hits"] and slim["timestamp"] == full["timestamp"]
    for h in full["hits"]:
        assert {k: slim["meta"][h][k] for k in ("title", "cves", "cvss", "usn")} == \
               {k: full["meta"][h][k] for k in ("title", "cves", "cvss", "usn")}

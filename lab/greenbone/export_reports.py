#!/usr/bin/env python3
"""Export finished Greenbone reports as XML into lab_data/greenbone/<asset>/.

Run on the machine where Greenbone Community Edition runs (needs
``pip install python-gvm``).  It only *reads* reports over GMP; it never
creates, starts or changes scans.  A report is written once per lab asset it
covers (the framework's importer keeps only that asset's findings, matched
by IP address), and reports already exported are skipped.

  GVM_USER=admin GVM_PASSWORD=... python3 export_reports.py \
      --socket /tmp/gvm/gvmd/gvmd.sock --out ../../lab_data/greenbone

The socket path depends on the installation: /run/gvmd/gvmd.sock for a
source/package install; for the Greenbone Community Containers, the gvmd
socket volume (see the Greenbone docs: "Using gvm-tools" with the
containers).  Tested against python-gvm 27.x API; verify against your
installation before relying on it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeCheckCommandTransform
from lxml import etree

XML_FORMAT = "a994b278-1f62-11e1-96ac-406186ea4fc5"   # Greenbone built-in "XML" report format


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--socket", default="/run/gvmd/gvmd.sock")
    p.add_argument("--out", required=True)
    p.add_argument("--assets", default=str(Path(__file__).resolve().parents[1] / "config" / "asset_policy.lab.json"))
    args = p.parse_args()
    user, password = os.environ.get("GVM_USER"), os.environ.get("GVM_PASSWORD")
    if not user or not password:
        print("set GVM_USER and GVM_PASSWORD", file=sys.stderr)
        return 2
    ip_to_asset = {a["ip_address"]: a["asset_id"] for a in json.loads(Path(args.assets).read_text())["assets"]}
    out = Path(args.out)
    written = 0
    with Gmp(UnixSocketConnection(path=args.socket), transform=EtreeCheckCommandTransform()) as gmp:
        gmp.authenticate(user, password)
        reports = gmp.get_reports(filter_string="rows=-1 sort-reverse=date", details=False, ignore_pagination=True)
        for rep in reports.xpath("report"):
            rid = rep.get("id")
            status = rep.xpath("string(report/scan_run_status)")
            if status and status != "Done":
                continue
            full = gmp.get_report(rid, report_format_id=XML_FORMAT, ignore_pagination=True, details=True)
            node = full.xpath("report")[0]
            hosts = set(node.xpath(".//results/result/host/text()")) | set(node.xpath(".//host/ip/text()"))
            for ip in sorted(h.strip() for h in hosts):
                asset = ip_to_asset.get(ip)
                if not asset:
                    continue
                target = out / asset / f"{rid}.xml"
                if target.exists():
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(etree.tostring(node, xml_declaration=True, encoding="UTF-8"))
                written += 1
                print(f"exported report {rid} for {asset}")
    print(f"{written} new report file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

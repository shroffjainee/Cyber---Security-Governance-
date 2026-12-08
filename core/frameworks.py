"""Roll check results up to external frameworks (CIS, NIST SP 800-53, ISO/IEC 27001).

Mapping source: config/control_mappings.json (built by
tools/build_control_mappings.py from the ComplianceAsCode project).

A framework control is satisfied only if *every* check mapped to it is
COMPLIANT.  If any mapped check is NON_COMPLIANT the control fails; if none
fail but some are UNKNOWN/ERROR, the control is undetermined.  The
percentage is compliant / (compliant + non-compliant) and the undetermined
count is always shown next to it, so missing evidence never inflates the
figure.
"""
from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from core.config import CONFIG_DIR

FRAMEWORKS = {"cis": "CIS Ubuntu 24.04 v1.0.0", "nist": "NIST SP 800-53 Rev. 5", "iso": "ISO/IEC 27001:2022 Annex A"}


@lru_cache(maxsize=1)
def load_mappings() -> dict[str, Any]:
    return json.loads((CONFIG_DIR / "control_mappings.json").read_text(encoding="utf-8"))


def _controls(row: dict[str, Any], framework: str) -> list[str]:
    if framework == "cis":
        return [c["id"] for c in row.get("cis", [])]
    if framework == "nist":
        # collapse enhancements to the base control family member, e.g. AC-6(1) -> AC-6
        ids = row.get("nist_800_53", []) + row.get("nist_author_mapped", [])
        return sorted({i.split("(")[0].split(".")[0] for i in ids})
    if framework == "iso":
        return row.get("iso_27001_2022", [])
    raise ValueError(framework)


def framework_compliance(statuses: dict[str, str], framework: str) -> dict[str, Any]:
    """statuses: {check_id: COMPLIANT|NON_COMPLIANT|UNKNOWN|ERROR}."""
    by_control: dict[str, list[str]] = {}
    for cid, row in load_mappings()["checks"].items():
        if cid not in statuses:
            continue
        for ctl in _controls(row, framework):
            by_control.setdefault(ctl, []).append(cid)
    controls = {}
    for ctl, cids in by_control.items():
        sts = [statuses[c] for c in cids]
        if "NON_COMPLIANT" in sts:
            state = "FAIL"
        elif any(s in ("UNKNOWN", "ERROR") for s in sts):
            state = "UNDETERMINED"
        else:
            state = "PASS"
        controls[ctl] = {"state": state, "checks": sorted(cids)}
    passed = sum(1 for c in controls.values() if c["state"] == "PASS")
    failed = sum(1 for c in controls.values() if c["state"] == "FAIL")
    undetermined = len(controls) - passed - failed
    pct = round(100.0 * passed / (passed + failed), 1) if passed + failed else None
    return {"framework": FRAMEWORKS[framework], "controls_total": len(controls), "passed": passed, "failed": failed,
            "undetermined": undetermined, "percent": pct, "controls": dict(sorted(controls.items()))}


def all_frameworks(statuses: dict[str, str]) -> dict[str, dict[str, Any]]:
    return {fw: framework_compliance(statuses, fw) for fw in FRAMEWORKS}

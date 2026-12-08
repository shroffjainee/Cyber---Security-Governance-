"""PKG-001 — no security updates waiting to be installed.

UPD-001 checks that automatic updating is *configured*; PKG-001 checks the
*outcome*: are there security fixes available that have not been applied?

Evidence: ``apt-get -s upgrade`` (simulation only — it prints what it would
do and changes nothing).  Lines starting with ``Inst`` whose origin
mentions ``-security`` are counted as pending security updates.  The
result depends on how fresh the local package lists are, so their age is
recorded too.
"""
from __future__ import annotations

import os
import time
from typing import Any

from collector.common import Context, make_check


def parse_apt_simulation(text: str) -> tuple[list[str], int]:
    security, total = [], 0
    for line in text.splitlines():
        if not line.startswith("Inst "):
            continue
        total += 1
        if "-security" in line:
            security.append(line.split()[1])
    return sorted(set(security)), total


def collect_pending_updates(ctx: Context) -> dict[str, Any]:
    res = ctx.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"])
    lists_age_days = None
    try:
        mtimes = [os.path.getmtime(ctx.path(p)) for p in ctx.glob("/var/lib/apt/lists/*_InRelease")]
        if mtimes:
            lists_age_days = round((time.time() - max(mtimes)) / 86400, 1)
    except OSError:
        pass
    if not res.ok:
        return make_check("PKG-001", "No pending security updates", "ERROR",
                          {"pending_security": None, "lists_age_days": lists_age_days}, [],
                          [f"apt-get -s upgrade failed: {res.error or res.stderr.strip()[:160]}"], [])
    security, total = parse_apt_simulation(res.stdout)
    ev = {"pending_security": len(security), "pending_security_packages": security[:50],
          "pending_total": total, "lists_age_days": lists_age_days}
    lim = ["Accuracy depends on how recently 'apt update' refreshed the package lists."]
    if lists_age_days is None:
        lim.append("No downloaded package lists: pending updates cannot be known until 'apt update' has run.")
    return make_check("PKG-001", "No pending security updates", "OK", ev, ["apt-get -s upgrade (simulation)"], [], lim)

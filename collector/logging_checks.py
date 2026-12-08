"""Accountability checks: audit, logging and time.

AUD-001   auditd installed, enabled and running
LOG-001   journald running and logs kept persistently (journald Storage or rsyslog)
TIME-001  exactly one time-synchronisation daemon active

Accurate time and persistent logs are what make every other piece of
evidence usable in an investigation, so they are treated as controls in
their own right.
"""
from __future__ import annotations

from typing import Any

from collector.common import Context, dpkg_installed, make_check, parse_key_value_file, systemd_state

TIME_DAEMONS = ("systemd-timesyncd", "chrony", "ntp", "ntpsec")


def _no_systemd(*states: bool | None) -> bool:
    return all(s is None for s in states)


def collect_auditd(ctx: Context) -> dict[str, Any]:
    pkg = dpkg_installed(ctx, "auditd")
    enabled, active = systemd_state(ctx, "auditd")
    ev = {"auditd_installed": pkg, "auditd_enabled": enabled, "auditd_active": active}
    errors = ["systemd unavailable: service state unknown"] if _no_systemd(enabled, active) else []
    status = "ERROR" if pkg is None and errors else ("PARTIAL" if errors else "OK")
    return make_check("AUD-001", "Audit daemon (auditd) installed and running", status, ev,
                      ["dpkg-query auditd", "systemctl is-enabled/is-active auditd"], errors,
                      ["Audit rule content is not evaluated, only that the daemon runs."])


def journald_storage(ctx: Context) -> tuple[str | None, list[str]]:
    """Effective Storage= value: last setting wins across journald.conf and drop-ins."""
    value = None
    files = ["/etc/systemd/journald.conf"] + ctx.glob("/etc/systemd/journald.conf.d/*.conf") \
        + ctx.glob("/usr/lib/systemd/journald.conf.d/*.conf")
    used = []
    for f in files:
        text, err = ctx.read_text(f)
        if err or text is None:
            continue
        used.append(f)
        v = parse_key_value_file(text).get("storage")
        if v:
            value = v.lower()
    return value, used


def collect_logging(ctx: Context) -> dict[str, Any]:
    j_enabled, j_active = systemd_state(ctx, "systemd-journald")
    r_enabled, r_active = systemd_state(ctx, "rsyslog")
    storage, files = journald_storage(ctx)
    # Storage=auto keeps logs on disk only if /var/log/journal exists.
    persistent_dir = ctx.exists("/var/log/journal")
    journald_persistent = storage == "persistent" or (storage in (None, "auto") and persistent_dir)
    persistent = None
    if r_active is not None or storage is not None or files:
        persistent = bool(journald_persistent or r_active)
    ev = {"journald_active": j_active, "journald_storage": storage or "auto (default)",
          "journal_dir_exists": persistent_dir, "rsyslog_active": r_active, "rsyslog_enabled": r_enabled,
          "persistent_logging": persistent}
    errors = ["systemd unavailable: service state unknown"] if _no_systemd(j_active, r_active) else []
    return make_check("LOG-001", "System logging active and persistent",
                      "PARTIAL" if errors else "OK", ev,
                      files + ["systemctl is-active systemd-journald/rsyslog"], errors, [])


def collect_time_sync(ctx: Context) -> dict[str, Any]:
    active: list[str] = []
    unknown = 0
    for d in TIME_DAEMONS:
        _, a = systemd_state(ctx, d)
        if a is None:
            unknown += 1
        elif a:
            active.append(d)
    synced = None
    res = ctx.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    if res.ok:
        synced = res.stdout.strip() == "yes"
    if unknown == len(TIME_DAEMONS):
        return make_check("TIME-001", "Time synchronisation active", "ERROR",
                          {"active_daemons": None, "active_count": None, "ntp_synchronized": synced},
                          [], ["systemd unavailable: time daemon state unknown"], [])
    ev = {"active_daemons": sorted(active), "active_count": len(active), "ntp_synchronized": synced}
    return make_check("TIME-001", "Time synchronisation active", "OK", ev,
                      ["systemctl is-active " + "/".join(TIME_DAEMONS), "timedatectl show"], [], [])

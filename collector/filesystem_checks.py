"""Filesystem checks.

FS-001    /tmp is a separate mount, and /tmp and /dev/shm carry nodev,nosuid,noexec
FILE-002  world-writable temporary directories have the sticky bit
CRON-001  cron configuration files and directories are owned by root and not group/world accessible

Mount options come from /proc/self/mounts (what is mounted now), not from
/etc/fstab (what will be mounted after a reboot).  Permissions use os.stat
metadata only.
"""
from __future__ import annotations

from typing import Any

from collector.common import Context, dpkg_installed, make_check, stat_path

MOUNT_POINTS = ("/tmp", "/dev/shm")
REQUIRED_OPTIONS = ("nodev", "nosuid", "noexec")
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
CRON_PATHS = {
    "/etc/crontab": "0600",
    "/etc/cron.hourly": "0700",
    "/etc/cron.daily": "0700",
    "/etc/cron.weekly": "0700",
    "/etc/cron.monthly": "0700",
    "/etc/cron.d": "0700",
}


def parse_mounts(text: str) -> dict[str, list[str]]:
    """mount point -> options of the last (top-most) mount at that point."""
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            out[parts[1].replace("\\040", " ")] = parts[3].split(",")
    return out


def collect_tmp_mounts(ctx: Context) -> dict[str, Any]:
    required = ctx.policy_params.get("tmp_required_options", list(REQUIRED_OPTIONS))
    text, err = ctx.read_text("/proc/self/mounts")
    if err or text is None:
        text, err = ctx.read_text("/proc/mounts")
    if err or text is None:
        return make_check("FS-001", "Temporary filesystems mounted with restrictive options", "ERROR",
                          {}, [], [f"mount table unreadable: {err}"], [])
    mounts = parse_mounts(text)
    ev: dict[str, Any] = {"tmp_separate": "/tmp" in mounts}
    for mp in MOUNT_POINTS:
        key = mp.strip("/").replace("/", "_")
        if mp in mounts:
            ev[f"{key}_missing_options"] = sorted(o for o in required if o not in mounts[mp])
        else:
            ev[f"{key}_missing_options"] = sorted(required) if mp == "/tmp" else None
    lim = ["Reflects current mounts; /etc/fstab changes take effect only after remount/reboot."]
    if ev["dev_shm_missing_options"] is None:
        lim.append("/dev/shm is not mounted.")
    return make_check("FS-001", "Temporary filesystems mounted with restrictive options", "OK", ev,
                      ["/proc/self/mounts"], [], lim)


def collect_sticky_bits(ctx: Context) -> dict[str, Any]:
    dirs: dict[str, Any] = {}
    missing: list[str] = []
    errors: list[str] = []
    for d in TEMP_DIRS:
        st = stat_path(ctx, d)
        if st.get("exists") is None:
            errors.append(f"{d}: {st.get('error')}")
            continue
        if not st.get("exists"):
            continue
        mode = int(st["mode_octal"], 8)
        world_writable = bool(mode & 0o002)
        sticky = bool(mode & 0o1000)
        dirs[d] = {"mode_octal": st["mode_octal"], "world_writable": world_writable, "sticky": sticky}
        if world_writable and not sticky:
            missing.append(d)
    ev = {"directories": dirs, "missing_sticky": None if errors and not dirs else sorted(missing)}
    return make_check("FILE-002", "Sticky bit on world-writable temporary directories",
                      "ERROR" if errors and not dirs else ("PARTIAL" if errors else "OK"), ev,
                      ["os.stat() of /tmp, /var/tmp, /dev/shm"], errors,
                      ["Only the standard temporary directories are inspected, not a full filesystem walk."])


def collect_cron_permissions(ctx: Context) -> dict[str, Any]:
    installed = dpkg_installed(ctx, "cron")
    if installed is None:
        installed = ctx.exists("/etc/crontab") or None
    if installed is False:
        return make_check("CRON-001", "Cron file and directory permissions", "OK",
                          {"applicable": False, "na_reason": "cron is not installed", "bad_paths": []},
                          ["dpkg-query cron"], [], [])
    bad: list[str] = []
    seen: dict[str, Any] = {}
    for path, max_mode in CRON_PATHS.items():
        st = stat_path(ctx, path)
        if not st.get("exists"):
            continue
        seen[path] = {k: st.get(k) for k in ("mode_octal", "owner", "group")}
        mode, limit = int(st["mode_octal"], 8), int(max_mode, 8)
        problems = []
        if mode & ~limit & 0o7777:
            problems.append(f"mode {st['mode_octal']} > {max_mode}")
        if st.get("uid") != 0:
            problems.append(f"owner uid {st.get('uid')}")
        if st.get("gid") != 0:
            problems.append(f"group gid {st.get('gid')}")
        if problems:
            bad.append(f"{path} ({', '.join(problems)})")
    ev = {"applicable": True, "na_reason": None, "paths": seen, "bad_paths": sorted(bad)}
    return make_check("CRON-001", "Cron file and directory permissions", "OK" if seen else "PARTIAL", ev,
                      ["os.stat() of /etc/crontab and /etc/cron.*"], [] if seen else ["no cron paths found"], [])

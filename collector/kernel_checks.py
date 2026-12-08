"""Kernel-level hardening checks.

KRN-001  network parameters (forwarding, redirects, source routing, rp_filter, SYN cookies)
KRN-002  memory/process protections (ASLR, ptrace scope, setuid core dumps)
MAC-001  AppArmor mandatory access control
FS-002   unused filesystem kernel modules not available

Values are read from /proc/sys and /sys, which show the *running* kernel
state (what is actually enforced right now), not only what a config file
asks for.  Nothing is written.
"""
from __future__ import annotations

import re
from typing import Any

from collector.common import Context, dpkg_installed, make_check, read_value, to_int

NET_SYSCTLS = {
    "ip_forward": "/proc/sys/net/ipv4/ip_forward",
    "all_send_redirects": "/proc/sys/net/ipv4/conf/all/send_redirects",
    "default_send_redirects": "/proc/sys/net/ipv4/conf/default/send_redirects",
    "all_accept_redirects": "/proc/sys/net/ipv4/conf/all/accept_redirects",
    "default_accept_redirects": "/proc/sys/net/ipv4/conf/default/accept_redirects",
    "all_secure_redirects": "/proc/sys/net/ipv4/conf/all/secure_redirects",
    "default_secure_redirects": "/proc/sys/net/ipv4/conf/default/secure_redirects",
    "all_accept_source_route": "/proc/sys/net/ipv4/conf/all/accept_source_route",
    "default_accept_source_route": "/proc/sys/net/ipv4/conf/default/accept_source_route",
    "all_rp_filter": "/proc/sys/net/ipv4/conf/all/rp_filter",
    "default_rp_filter": "/proc/sys/net/ipv4/conf/default/rp_filter",
    "tcp_syncookies": "/proc/sys/net/ipv4/tcp_syncookies",
}

KERNEL_SYSCTLS = {
    "randomize_va_space": "/proc/sys/kernel/randomize_va_space",
    "ptrace_scope": "/proc/sys/kernel/yama/ptrace_scope",
    "suid_dumpable": "/proc/sys/fs/suid_dumpable",
}

FS_MODULES_DEFAULT = ["cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf"]


def _read_sysctls(ctx: Context, table: dict[str, str]) -> tuple[dict[str, int | None], list[str], list[str]]:
    values: dict[str, int | None] = {}
    sources, errors = [], []
    for name, path in table.items():
        raw = read_value(ctx, path)
        values[name] = to_int(raw)
        if raw is None:
            errors.append(f"{path}: unreadable")
        else:
            sources.append(path)
    return values, sources, errors


def _status(values: dict[str, Any], errors: list[str]) -> str:
    known = [v for v in values.values() if v is not None]
    if not known:
        return "ERROR"
    return "PARTIAL" if errors else "OK"


def collect_network_sysctl(ctx: Context) -> dict[str, Any]:
    values, sources, errors = _read_sysctls(ctx, NET_SYSCTLS)
    return make_check("KRN-001", "Kernel network parameters hardened", _status(values, errors), values,
                      sources, errors, ["IPv4 parameters only; IPv6 equivalents are not evaluated."])


def collect_kernel_sysctl(ctx: Context) -> dict[str, Any]:
    values, sources, errors = _read_sysctls(ctx, KERNEL_SYSCTLS)
    lim = []
    if values.get("ptrace_scope") is None:
        lim.append("Yama LSM not present or not readable: ptrace scope unknown.")
    return make_check("KRN-002", "Kernel memory and process protections", _status(values, errors), values,
                      sources, errors, lim)


def collect_apparmor(ctx: Context) -> dict[str, Any]:
    sources, errors, lim = [], [], []
    enabled_raw = read_value(ctx, "/sys/module/apparmor/parameters/enabled")
    enabled = None if enabled_raw is None else enabled_raw.upper().startswith("Y")
    if enabled_raw is not None:
        sources.append("/sys/module/apparmor/parameters/enabled")
    else:
        errors.append("/sys/module/apparmor/parameters/enabled: unreadable")
    pkg = dpkg_installed(ctx, "apparmor")
    if pkg is not None:
        sources.append("dpkg-query apparmor")
    profiles_text, err = ctx.read_text("/sys/kernel/security/apparmor/profiles")
    profiles_loaded = enforce = complain = None
    unconfined_mode = None
    if not err and profiles_text is not None:
        sources.append("/sys/kernel/security/apparmor/profiles")
        modes = re.findall(r"\((\w+)\)\s*$", profiles_text, flags=re.M)
        profiles_loaded = len(modes)
        enforce = modes.count("enforce")
        complain = modes.count("complain")
        # Ubuntu 24.04 ships many profiles in the deliberate "unconfined" mode (they only
        # mediate unprivileged user namespaces), so those are counted separately, not as gaps.
        unconfined = modes.count("unconfined")
        unconfined_mode = len(modes) - enforce - complain - unconfined
    else:
        lim.append("Loaded profile list needs root (/sys/kernel/security/apparmor/profiles).")
    ev = {"apparmor_enabled": enabled, "apparmor_installed": pkg, "profiles_loaded": profiles_loaded,
          "profiles_enforce": enforce, "profiles_complain": complain,
          "profiles_unconfined_by_design": unconfined if profiles_text and not err else None,
          "profiles_other_mode": unconfined_mode}
    status = "ERROR" if enabled is None and pkg is None else ("PARTIAL" if errors else "OK")
    return make_check("MAC-001", "AppArmor mandatory access control enabled", status, ev, sources, errors, lim)


def _modprobe_rules(ctx: Context) -> tuple[dict[str, str], dict[str, bool], list[str]]:
    """install <mod> <cmd> and blacklist <mod> lines from modprobe.d."""
    install: dict[str, str] = {}
    blacklist: dict[str, bool] = {}
    files = ctx.glob("/etc/modprobe.d/*.conf") + ctx.glob("/lib/modprobe.d/*.conf") + ctx.glob("/usr/lib/modprobe.d/*.conf")
    for f in files:
        text, err = ctx.read_text(f)
        if err or text is None:
            continue
        for raw in text.splitlines():
            parts = raw.split("#", 1)[0].split()
            if len(parts) >= 3 and parts[0] == "install":
                install[parts[1].replace("-", "_")] = " ".join(parts[2:])
            elif len(parts) >= 2 and parts[0] == "blacklist":
                blacklist[parts[1].replace("-", "_")] = True
    return install, blacklist, files


def collect_fs_modules(ctx: Context) -> dict[str, Any]:
    wanted = [m.replace("-", "_") for m in ctx.policy_params.get("fs_unused_modules", FS_MODULES_DEFAULT)]
    sources, errors, lim = [], [], []
    install, blacklist, files = _modprobe_rules(ctx)
    sources += files
    loaded_text, err = ctx.read_text("/proc/modules")
    loaded = None
    if not err and loaded_text is not None:
        loaded = sorted({line.split()[0] for line in loaded_text.splitlines() if line.strip()} & set(wanted))
        sources.append("/proc/modules")
    else:
        errors.append("/proc/modules unreadable")
    release = read_value(ctx, "/proc/sys/kernel/osrelease")
    module_dir = f"/lib/modules/{release}" if release else None
    available: list[str] = []
    for mod in wanted:
        cmd = install.get(mod, "")
        blocked = cmd.endswith("/bin/false") or cmd.endswith("/bin/true")
        present: bool | None = None
        if module_dir and ctx.exists(module_dir):
            present = bool(ctx.glob(f"{module_dir}/kernel/fs/**/{mod}.ko*") or ctx.glob(f"{module_dir}/kernel/fs/{mod}/*.ko*"))
        if blocked:
            continue
        if present is False:
            continue  # not shipped with this kernel: cannot be loaded
        available.append(mod)
    if not module_dir or not ctx.exists(module_dir):
        lim.append("Kernel module tree not found; a module without an 'install ... /bin/false' rule is treated as available.")
    ev = {"modules_checked": wanted, "loadable_modules": sorted(available), "loaded_modules": loaded,
          "not_blacklisted": sorted(m for m in wanted if m in available and not blacklist.get(m))}
    return make_check("FS-002", "Unused filesystem kernel modules disabled", "PARTIAL" if errors else "OK", ev,
                      sources, errors, lim)

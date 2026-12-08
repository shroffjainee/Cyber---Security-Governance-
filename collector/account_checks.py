"""Account and privilege checks.

ACC-001   root is the only UID 0 account and the only GID 0 group; every
          account uses shadowed passwords ('x' in /etc/passwd)
SUDO-001  sudo uses a pty, keeps its own log, and no rule skips authentication
USR-001   default umask and idle shell timeout for interactive users
BAN-001   login banners do not reveal OS details; banner files are root-owned 0644

Privacy: /etc/shadow is never opened.  From /etc/passwd only the account
name, UID and whether the password field is 'x' are used; the field itself is
never stored.  Only names of *violating* accounts appear in evidence.
"""
from __future__ import annotations

import re
from typing import Any

from collector.common import Context, dpkg_installed, make_check, parse_key_value_file, stat_path, strip_comment


# ------------------------------------------------------------------ ACC-001
def collect_accounts(ctx: Context) -> dict[str, Any]:
    passwd, err = ctx.read_text("/etc/passwd")
    if err or passwd is None:
        return make_check("ACC-001", "Root is the only privileged account; passwords shadowed", "ERROR", {},
                          [], [f"/etc/passwd: {err}"], [])
    uid0, unshadowed, gid0_accounts = [], [], []
    accounts = 0
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) < 7 or line.startswith("#"):
            continue
        accounts += 1
        name, pw_field, uid, gid = parts[0], parts[1], parts[2], parts[3]
        if uid == "0":
            uid0.append(name)
        if gid == "0" and name not in ("root", "sync", "shutdown", "halt", "operator"):
            gid0_accounts.append(name)
        if pw_field != "x":
            unshadowed.append(name)
    errors, sources = [], ["/etc/passwd (name, uid, gid, shadow marker only)"]
    gid0_groups: list[str] | None = None
    group, gerr = ctx.read_text("/etc/group")
    if not gerr and group is not None:
        gid0_groups = sorted(p[0] for p in (line.split(":") for line in group.splitlines()) if len(p) >= 3 and p[2] == "0")
        sources.append("/etc/group")
    else:
        errors.append(f"/etc/group: {gerr}")
    ev = {"account_count": accounts, "uid0_accounts": sorted(uid0), "unshadowed_accounts": sorted(unshadowed),
          "gid0_accounts": sorted(gid0_accounts), "gid0_groups": gid0_groups}
    return make_check("ACC-001", "Root is the only privileged account; passwords shadowed",
                      "PARTIAL" if errors else "OK", ev, sources, errors, [])


# ----------------------------------------------------------------- SUDO-001
_DEFAULTS_RE = re.compile(r"^Defaults(?:[:@!>][^\s]+)?\s+(.*)$")


def parse_sudoers(text: str) -> dict[str, Any]:
    out = {"use_pty": False, "logfile": None, "nopasswd": [], "no_authenticate": []}
    for raw in text.splitlines():
        line = strip_comment(raw) if not raw.lstrip().startswith("#include") else ""
        if not line:
            continue
        m = _DEFAULTS_RE.match(line)
        if m:
            for opt in (o.strip() for o in m.group(1).split(",")):
                if opt == "use_pty":
                    out["use_pty"] = True
                elif opt == "!use_pty":
                    out["use_pty"] = False
                elif opt.startswith("logfile"):
                    out["logfile"] = opt.split("=", 1)[1].strip().strip('"') if "=" in opt else None
                elif opt == "!authenticate":
                    out["no_authenticate"].append(line)
            continue
        if "NOPASSWD:" in line:
            out["nopasswd"].append(line.split(None, 1)[0])
        if "!authenticate" in line:
            out["no_authenticate"].append(line.split(None, 1)[0])
    return out


def collect_sudo(ctx: Context) -> dict[str, Any]:
    installed = dpkg_installed(ctx, "sudo")
    if installed is None:
        installed = ctx.exists("/usr/bin/sudo") or None
    if installed is False:
        return make_check("SUDO-001", "sudo configured for accountability", "OK",
                          {"applicable": False, "na_reason": "sudo is not installed"}, ["dpkg-query sudo"], [], [])
    files = ["/etc/sudoers"] + ctx.glob("/etc/sudoers.d/*")
    merged = {"use_pty": False, "logfile": None, "nopasswd": [], "no_authenticate": []}
    sources, errors = [], []
    read_any = False
    for f in files:
        if f.endswith("~") or "." in f.rsplit("/", 1)[-1] and f != "/etc/sudoers":
            continue  # sudo ignores files with '.' or ending in '~' in sudoers.d
        text, err = ctx.read_text(f)
        if err:
            errors.append(f"{f}: {err}")
            continue
        read_any = True
        sources.append(f)
        p = parse_sudoers(text or "")
        merged["use_pty"] = merged["use_pty"] or p["use_pty"]
        merged["logfile"] = p["logfile"] or merged["logfile"]
        merged["nopasswd"] += [f"{u}@{f}" for u in p["nopasswd"]]
        merged["no_authenticate"] += [f"{u[:40]}@{f}" for u in p["no_authenticate"]]
    if not read_any:
        return make_check("SUDO-001", "sudo configured for accountability", "ERROR", {"applicable": True},
                          sources, errors or ["sudoers not readable"], ["/etc/sudoers is readable only by root."])
    ev = {"applicable": True, "na_reason": None, "use_pty": merged["use_pty"], "logfile_set": bool(merged["logfile"]),
          "logfile": merged["logfile"], "nopasswd_rules": sorted(merged["nopasswd"]),
          "no_authenticate_rules": sorted(merged["no_authenticate"])}
    return make_check("SUDO-001", "sudo configured for accountability", "PARTIAL" if errors else "OK", ev,
                      sources, errors, ["sudoers.d files unreadable without root are reported as errors."])


# ------------------------------------------------------------------ USR-001
_UMASK_RE = re.compile(r"^\s*umask\s+(0?[0-7]{3})\b", re.M)
_TMOUT_RE = re.compile(r"^\s*(?:readonly\s+|export\s+|declare\s+-[rx]+\s+)*TMOUT=(\d+)", re.M)


def collect_shell_defaults(ctx: Context) -> dict[str, Any]:
    sources: list[str] = []
    umasks: dict[str, str] = {}
    tmouts: dict[str, int] = {}
    logindefs, err = ctx.read_text("/etc/login.defs")
    if not err and logindefs is not None:
        sources.append("/etc/login.defs")
        v = parse_key_value_file(logindefs).get("umask")
        if v:
            umasks["/etc/login.defs"] = v.zfill(3)[-3:]
    for f in ["/etc/profile", "/etc/bash.bashrc"] + ctx.glob("/etc/profile.d/*.sh"):
        text, ferr = ctx.read_text(f)
        if ferr or text is None:
            continue
        sources.append(f)
        for m in _UMASK_RE.finditer(text):
            umasks[f] = m.group(1)[-3:]
        for m in _TMOUT_RE.finditer(text):
            tmouts[f] = int(m.group(1))
    # The most permissive configured umask is what some login paths will get.
    effective = None
    if umasks:
        effective = format(min(int(v, 8) for v in umasks.values()), "03o")
    elif sources:
        effective = "022"  # nothing configured: Ubuntu's built-in default applies
        umasks["(system default)"] = "022"
    # TMOUT not set anywhere means idle shells never time out -> reported as 0.
    tmout = min(tmouts.values()) if tmouts else (0 if sources else None)
    ev = {"umask_sources": umasks, "default_umask": effective, "tmout_sources": tmouts, "tmout": tmout}
    status = "OK" if sources else "ERROR"
    return make_check("USR-001", "Default user umask and idle shell timeout", status, ev, sources,
                      [] if sources else ["no login/profile files readable"],
                      ["Static analysis of shell start-up files; per-user overrides in home directories are not read."])


# ------------------------------------------------------------------ BAN-001
_ESCAPES = re.compile(r"\\[mrsv]")


def collect_banners(ctx: Context) -> dict[str, Any]:
    disclosures, bad_perms, sources = [], [], []
    files: dict[str, Any] = {}
    os_id = None
    osr, _ = ctx.read_text("/etc/os-release")
    if osr:
        os_id = parse_key_value_file(osr).get("id")
    for f in ("/etc/issue", "/etc/issue.net"):
        text, err = ctx.read_text(f)
        st = stat_path(ctx, f)
        if err == "missing" or not st.get("exists"):
            files[f] = {"exists": False}
            continue
        if err:
            files[f] = {"exists": True, "readable": False}
            continue
        sources.append(f)
        leaks = sorted(set(_ESCAPES.findall(text or "")))
        if os_id and re.search(rf"\b{re.escape(os_id)}\b", text or "", re.I):
            leaks.append(f"OS name '{os_id}'")
        if leaks:
            disclosures.append(f"{f}: {', '.join(leaks)}")
        mode = int(st["mode_octal"], 8)
        if mode & ~0o644 & 0o7777 or st.get("uid") != 0 or st.get("gid") != 0:
            bad_perms.append(f"{f} ({st['mode_octal']} uid={st.get('uid')} gid={st.get('gid')})")
        files[f] = {"exists": True, "length": len(text or ""), "mode_octal": st["mode_octal"]}
    ev = {"files": files, "disclosures": sorted(disclosures), "bad_permissions": sorted(bad_perms),
          "banner_present": any(v.get("exists") and v.get("length", 0) > 0 for v in files.values())}
    return make_check("BAN-001", "Login warning banners", "OK", ev, sources, [], [])

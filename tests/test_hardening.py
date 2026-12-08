"""Tests for the 17 hardening checks added in policy version 2.

Collector tests use fixture filesystem trees and a fake command runner.
Policy tests run the real OPA binary on SYNTHETIC evidence and cover
COMPLIANT, NON_COMPLIANT, UNKNOWN and ERROR for every new check.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from collector.account_checks import collect_accounts, collect_banners, collect_shell_defaults, collect_sudo, parse_sudoers
from collector.common import assert_no_secrets
from collector.filesystem_checks import collect_cron_permissions, collect_sticky_bits, collect_tmp_mounts, parse_mounts
from collector.kernel_checks import collect_apparmor, collect_fs_modules, collect_kernel_sysctl, collect_network_sysctl
from collector.logging_checks import collect_auditd, collect_logging, collect_time_sync
from collector.package_checks import collect_pending_updates, parse_apt_simulation
from collector.ssh_checks import collect_ssh, ssh_seconds
from core.catalog import CHECKS
from evaluation.synthetic import compliant_evidence

NEW_CHECKS = ["SSH-003", "SSH-004", "AUD-001", "LOG-001", "SUDO-001", "KRN-001", "KRN-002", "MAC-001", "FS-001",
              "FS-002", "CRON-001", "ACC-001", "FILE-002", "BAN-001", "TIME-001", "USR-001", "PKG-001"]
TS = "2026-09-01T08:00:00Z"


def dpkg(pkg: str, installed: bool):
    return (("dpkg-query", "-W", "-f=${Status}", pkg), (0, "install ok installed") if installed else (1, ""))


def svc(unit: str, enabled: bool, active: bool):
    return {("systemctl", "is-enabled", unit): (0 if enabled else 1, "enabled" if enabled else "disabled"),
            ("systemctl", "is-active", unit): (0 if active else 3, "active" if active else "inactive")}


# ============================================================== collectors
def test_all_new_checks_in_catalog():
    assert len(CHECKS) == 25 and all(c in CHECKS for c in NEW_CHECKS)


def test_ssh_seconds_parser():
    assert ssh_seconds("60") == 60 and ssh_seconds("2m") == 120 and ssh_seconds("1m30s") == 90
    assert ssh_seconds("bad") is None and ssh_seconds(None) is None


def test_ssh_session_defaults_and_file_stats(fs, ctx_factory):
    root = fs({"usr/sbin/sshd": "", "etc/ssh/sshd_config": "X11Forwarding yes\nMaxAuthTries 3\nLoginGraceTime 1m\n"})
    out = collect_ssh(ctx_factory(root))
    e3 = out["SSH-003"]["evidence"]
    assert e3["x11_forwarding"] == "yes" and e3["max_auth_tries"] == 3 and e3["login_grace_time"] == 60
    assert e3["client_alive_interval"] == 0                         # OpenSSH default
    assert e3["permit_empty_passwords"] == "no"
    assert "/etc/ssh/sshd_config" in out["SSH-004"]["evidence"]["files"]


def test_ssh_not_installed_marks_not_applicable(fs, ctx_factory):
    root = fs({"etc/hostname": "x"})
    out = collect_ssh(ctx_factory(root, {dpkg("openssh-server", False)[0]: (1, "")}))
    assert out["SSH-003"]["evidence"]["applicable"] is False
    assert out["SSH-004"]["evidence"]["applicable"] is False


def test_network_sysctl_reads_proc(fs, ctx_factory):
    files = {f"proc/sys/net/ipv4/{p}": "0\n" for p in ("ip_forward", "tcp_syncookies")}
    root = fs(files)
    c = collect_network_sysctl(ctx_factory(root))
    assert c["evidence"]["ip_forward"] == 0 and c["evidence"]["all_rp_filter"] is None
    assert c["collector_status"] == "PARTIAL"


def test_kernel_sysctl_missing_everything_is_error(fs, ctx_factory):
    assert collect_kernel_sysctl(ctx_factory(fs({"x": ""})))["collector_status"] == "ERROR"


def test_apparmor_profiles_counted(fs, ctx_factory):
    root = fs({"sys/module/apparmor/parameters/enabled": "Y\n",
               "sys/kernel/security/apparmor/profiles": "/usr/bin/man (enforce)\nlsb_release (complain)\nx (kill)\n"})
    e = collect_apparmor(ctx_factory(root, dict([dpkg("apparmor", True)])))["evidence"]
    assert e["apparmor_enabled"] is True and e["profiles_loaded"] == 3
    assert e["profiles_enforce"] == 1 and e["profiles_complain"] == 1 and e["profiles_other_mode"] == 1


def test_fs_modules_install_false_blocks_module(fs, ctx_factory):
    root = fs({"etc/modprobe.d/cis.conf": "install cramfs /bin/false\nblacklist cramfs\n",
               "proc/modules": "udf 1 0 - Live 0x0\n", "proc/sys/kernel/osrelease": "6.8.0\n",
               "lib/modules/6.8.0/kernel/fs/udf/udf.ko.zst": "", "lib/modules/6.8.0/kernel/fs/cramfs/cramfs.ko.zst": ""})
    e = collect_fs_modules(ctx_factory(root))["evidence"]
    assert "cramfs" not in e["loadable_modules"]          # blocked by install /bin/false
    assert "udf" in e["loadable_modules"]                 # shipped and not blocked
    assert "hfs" not in e["loadable_modules"]             # not shipped with this kernel
    assert e["loaded_modules"] == ["udf"]


def test_mount_parser_and_tmp_options(fs, ctx_factory):
    text = "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n"
    assert parse_mounts(text)["/tmp"] == ["rw", "nosuid", "nodev"]
    e = collect_tmp_mounts(ctx_factory(fs({"proc/self/mounts": text})))["evidence"]
    assert e["tmp_separate"] is True and e["tmp_missing_options"] == ["noexec"] and e["dev_shm_missing_options"] == []


def test_tmp_not_separate(fs, ctx_factory):
    e = collect_tmp_mounts(ctx_factory(fs({"proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\n"})))["evidence"]
    assert e["tmp_separate"] is False and e["tmp_missing_options"] == ["nodev", "noexec", "nosuid"]


def test_sticky_bit_detection(tmp_path, ctx_factory):
    (tmp_path / "tmp").mkdir()
    (tmp_path / "tmp").chmod(0o777)
    (tmp_path / "var" / "tmp").mkdir(parents=True)
    (tmp_path / "var" / "tmp").chmod(0o1777)
    e = collect_sticky_bits(ctx_factory(str(tmp_path)))["evidence"]
    assert e["missing_sticky"] == ["/tmp"]


def test_cron_permissions_flags_world_readable(tmp_path, ctx_factory):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "crontab").write_text("")
    (tmp_path / "etc" / "crontab").chmod(0o644)
    e = collect_cron_permissions(ctx_factory(str(tmp_path), dict([dpkg("cron", True)])))["evidence"]
    assert any(p.startswith("/etc/crontab (mode 0644 > 0600") for p in e["bad_paths"])


def test_cron_not_installed_not_applicable(fs, ctx_factory):
    e = collect_cron_permissions(ctx_factory(fs({"x": ""}), dict([dpkg("cron", False)])))["evidence"]
    assert e["applicable"] is False


def test_accounts_uid0_and_unshadowed_without_storing_hash(fs, ctx_factory):
    passwd = ("root:x:0:0:root:/root:/bin/bash\n"
              "toor:x:0:0::/root:/bin/bash\n"
              "old:$6$saltsalt$" + "h" * 40 + ":1001:1001::/home/old:/bin/sh\n")
    root = fs({"etc/passwd": passwd, "etc/group": "root:x:0:\nwheel:x:0:\n"})
    c = collect_accounts(ctx_factory(root))
    e = c["evidence"]
    assert e["uid0_accounts"] == ["root", "toor"] and e["unshadowed_accounts"] == ["old"]
    assert e["gid0_groups"] == ["root", "wheel"]
    assert "$6$" not in json.dumps(c)                      # hash never copied into evidence
    assert_no_secrets(c)


def test_sudoers_parser():
    p = parse_sudoers('Defaults use_pty\nDefaults logfile="/var/log/sudo.log"\n'
                      "deploy ALL=(ALL) NOPASSWD: ALL\n# comment NOPASSWD:\n")
    assert p["use_pty"] and p["logfile"] == "/var/log/sudo.log" and p["nopasswd"] == ["deploy"]


def test_sudo_collector_skips_dotted_dropins(fs, ctx_factory):
    root = fs({"etc/sudoers": "Defaults use_pty\n", "etc/sudoers.d/README": "x ALL=(ALL) NOPASSWD: ALL\n",
               "etc/sudoers.d/ignored.bak": "y ALL=(ALL) NOPASSWD: ALL\n"})
    e = collect_sudo(ctx_factory(root, dict([dpkg("sudo", True)])))["evidence"]
    assert e["nopasswd_rules"] == ["x@/etc/sudoers.d/README"]   # .bak ignored, as sudo does


def test_shell_defaults_most_permissive_umask_and_tmout(fs, ctx_factory):
    root = fs({"etc/login.defs": "UMASK 027\n", "etc/profile": "umask 022\n",
               "etc/profile.d/tmout.sh": "readonly TMOUT=600\nexport TMOUT\n"})
    e = collect_shell_defaults(ctx_factory(root))["evidence"]
    assert e["default_umask"] == "022" and e["tmout"] == 600


def test_shell_defaults_unset_tmout_is_zero(fs, ctx_factory):
    e = collect_shell_defaults(ctx_factory(fs({"etc/profile": "# nothing\n"})))["evidence"]
    assert e["tmout"] == 0 and e["default_umask"] == "022"


def test_banner_disclosure(fs, ctx_factory):
    root = fs({"etc/os-release": "ID=ubuntu\n", "etc/issue": "Ubuntu 24.04 \\n \\l\n", "etc/issue.net": "Authorised use only\n"})
    e = collect_banners(ctx_factory(root))["evidence"]
    assert e["banner_present"] is True
    assert any("issue:" in d and "ubuntu" in d for d in e["disclosures"])
    assert not any("issue.net" in d for d in e["disclosures"])


def test_auditd_and_logging_and_time(fs, ctx_factory):
    responses = {**dict([dpkg("auditd", True)]), **svc("auditd", True, True), **svc("systemd-journald", True, True),
                 **svc("rsyslog", False, False), **svc("systemd-timesyncd", True, True), **svc("chrony", False, False),
                 **svc("ntp", False, False), **svc("ntpsec", False, False)}
    root = fs({"etc/systemd/journald.conf": "[Journal]\nStorage=persistent\n"})
    ctx = ctx_factory(root, responses)
    assert collect_auditd(ctx)["evidence"] == {"auditd_installed": True, "auditd_enabled": True, "auditd_active": True}
    lg = collect_logging(ctx)["evidence"]
    assert lg["journald_active"] is True and lg["persistent_logging"] is True
    assert collect_time_sync(ctx)["evidence"]["active_count"] == 1


def test_time_sync_without_systemd_is_error(fs, ctx_factory):
    assert collect_time_sync(ctx_factory(fs({"x": ""})))["collector_status"] == "ERROR"


def test_apt_simulation_parser():
    out = ("Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n"
           "Inst vim [2:9.1] (2:9.1.1 Ubuntu:24.04/noble-updates [amd64])\n"
           "Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n")
    assert parse_apt_simulation(out) == (["openssl"], 2)


def test_pending_updates_collector(fs, ctx_factory):
    out = "Inst openssl [1] (2 Ubuntu:24.04/noble-security [amd64])\n"
    root = fs({"var/lib/apt/lists/archive_InRelease": ""})
    e = collect_pending_updates(ctx_factory(root, {("apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"): (0, out)}))["evidence"]
    assert e["pending_security"] == 1 and e["lists_age_days"] is not None and e["lists_age_days"] < 1


# ================================================================= policy
@pytest.fixture
def base(params):
    return compliant_evidence("syn-hardening", TS, params)


def statuses(opa, doc):
    return {cid: r["status"] for cid, r in opa.evaluate(doc).items()}


def set_ev(doc, cid, **changes):
    d = copy.deepcopy(doc)
    d["checks"][cid]["evidence"].update(changes)
    return d


def test_all_25_compliant(opa, base):
    st = statuses(opa, base)
    assert len(st) == 25 and set(st.values()) == {"COMPLIANT"}


VIOLATIONS = {
    "SSH-003": {"x11_forwarding": "yes"},
    "SSH-004": {"files": {"/etc/ssh/sshd_config": {"mode_octal": "0644", "owner": "root", "group": "root", "uid": 0, "gid": 0}}},
    "AUD-001": {"auditd_active": False},
    "LOG-001": {"persistent_logging": False},
    "SUDO-001": {"nopasswd_rules": ["deploy@/etc/sudoers"]},
    "KRN-001": {"ip_forward": 1},
    "KRN-002": {"randomize_va_space": 0},
    "MAC-001": {"apparmor_enabled": False},
    "FS-001": {"tmp_missing_options": ["noexec"]},
    "FS-002": {"loaded_modules": ["udf"]},
    "CRON-001": {"bad_paths": ["/etc/crontab (mode 0644 > 0600)"]},
    "ACC-001": {"uid0_accounts": ["root", "toor"]},
    "FILE-002": {"missing_sticky": ["/tmp"]},
    "BAN-001": {"disclosures": ["/etc/issue: \\r"]},
    "TIME-001": {"active_count": 0},
    "USR-001": {"default_umask": "022"},
    "PKG-001": {"pending_security": 3},
}

UNKNOWNS = {
    "SSH-003": {"max_auth_tries": None},
    "SSH-004": {"files": None},
    "AUD-001": {"auditd_enabled": None},
    "LOG-001": {"journald_active": None},
    "SUDO-001": {"use_pty": None},
    "KRN-001": {"tcp_syncookies": None},
    "KRN-002": {"ptrace_scope": None},
    "MAC-001": {"apparmor_installed": None},
    "FS-001": {"tmp_separate": None},
    "FS-002": {"loaded_modules": None},
    "CRON-001": {"bad_paths": None},
    "ACC-001": {"gid0_groups": None},
    "FILE-002": {"missing_sticky": None},
    "BAN-001": {"disclosures": None},
    "TIME-001": {"active_count": None},
    "USR-001": {"tmout": None},
    "PKG-001": {"lists_age_days": None},
}


@pytest.mark.parametrize("cid", NEW_CHECKS)
def test_each_new_check_non_compliant(opa, base, cid):
    res = opa.evaluate(set_ev(base, cid, **VIOLATIONS[cid]))
    assert res[cid]["status"] == "NON_COMPLIANT", res[cid]
    assert res[cid]["violations"]
    others = {c: r["status"] for c, r in res.items() if c != cid}
    assert set(others.values()) == {"COMPLIANT"}               # no collateral changes


@pytest.mark.parametrize("cid", NEW_CHECKS)
def test_each_new_check_unknown(opa, base, cid):
    res = opa.evaluate(set_ev(base, cid, **UNKNOWNS[cid]))
    assert res[cid]["status"] == "UNKNOWN", res[cid]


@pytest.mark.parametrize("cid", NEW_CHECKS)
def test_each_new_check_error_and_missing(opa, base, cid):
    d = copy.deepcopy(base)
    d["checks"][cid].update(collector_status="ERROR", evidence={}, errors=["boom"])
    assert statuses(opa, d)[cid] == "ERROR"
    d2 = copy.deepcopy(base)
    del d2["checks"][cid]
    assert statuses(opa, d2)[cid] == "UNKNOWN"                  # missing evidence is never compliant


def test_not_applicable_and_ssh_absent_policy(opa, base):
    d = set_ev(base, "SSH-003", applicable=False, na_reason="openssh-server is not installed", max_auth_tries=None)
    assert statuses(opa, d)["SSH-003"] == "COMPLIANT"
    d["policy_params"]["ssh_absent_is_compliant"] = False
    assert statuses(opa, d)["SSH-003"] == "UNKNOWN"


def test_ip_forward_exception_param(opa, base):
    d = set_ev(base, "KRN-001", ip_forward=1)
    d["policy_params"]["kernel_ip_forward_allowed"] = True
    assert statuses(opa, d)["KRN-001"] == "COMPLIANT"


def test_umask_comparison(opa, base):
    assert statuses(opa, set_ev(base, "USR-001", default_umask="077"))["USR-001"] == "COMPLIANT"
    assert statuses(opa, set_ev(base, "USR-001", default_umask="007"))["USR-001"] == "NON_COMPLIANT"


def test_optional_requirement_skipped_when_null(opa, base):
    d = set_ev(base, "MAC-001", profiles_loaded=None, profiles_other_mode=None)
    assert statuses(opa, d)["MAC-001"] == "COMPLIANT"           # profile list needs root; optional


def test_control_mapping_covers_every_check():
    m = json.loads((Path(__file__).resolve().parent.parent / "config" / "control_mappings.json").read_text())
    assert set(m["checks"]) == set(CHECKS)
    for cid, row in m["checks"].items():
        assert row["iso_27001_2022"], cid
        assert row["nist_800_53"] or row["nist_author_mapped"], cid
        assert row["cis"] or row["beyond_cis"], cid


def test_framework_rollup():
    from core.frameworks import all_frameworks
    st = {c: "COMPLIANT" for c in CHECKS}
    fw = all_frameworks(st)
    assert fw["cis"]["percent"] == 100.0 and fw["cis"]["controls_total"] >= 60
    st["SSH-001"] = "NON_COMPLIANT"
    st["AUD-001"] = "UNKNOWN"
    fw = all_frameworks(st)
    assert fw["cis"]["controls"]["5.1.20"]["state"] == "FAIL"
    assert fw["cis"]["controls"]["6.2.1.1"]["state"] == "UNDETERMINED"
    assert fw["iso"]["percent"] < 100 and fw["nist"]["undetermined"] >= 1


def test_sudo_documented_exception(opa, base):
    d = set_ev(base, "SUDO-001", nopasswd_rules=["vagrant@/etc/sudoers.d/vagrant"])
    assert statuses(opa, d)["SUDO-001"] == "NON_COMPLIANT"
    d["policy_params"]["sudo_nopasswd_allowed"] = ["vagrant"]
    assert statuses(opa, d)["SUDO-001"] == "COMPLIANT"
    d["checks"]["SUDO-001"]["evidence"]["nopasswd_rules"].append("labuser@/etc/sudoers.d/99-lab")
    assert statuses(opa, d)["SUDO-001"] == "NON_COMPLIANT"


def test_apparmor_unconfined_by_design_is_not_a_gap(fs, ctx_factory):
    root = fs({"sys/module/apparmor/parameters/enabled": "Y\n",
               "sys/kernel/security/apparmor/profiles": "a (enforce)\nb (unconfined)\nc (unconfined)\n"})
    e = collect_apparmor(ctx_factory(root, dict([dpkg("apparmor", True)])))["evidence"]
    assert e["profiles_unconfined_by_design"] == 2 and e["profiles_other_mode"] == 0

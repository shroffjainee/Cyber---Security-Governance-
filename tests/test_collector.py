"""Collector unit tests against fixture filesystem trees and a fake command runner (no host changes)."""
from __future__ import annotations

import os

import pytest

from collector import EvidenceValidationError, collect_evidence, validate_evidence
from collector.account_lockout_checks import collect_account_lockout
from collector.common import CommandResult, SecretInEvidenceError, assert_no_secrets, parse_pam_file, run_command
from collector.file_permission_checks import collect_file_permissions
from collector.firewall_checks import collect_firewall, parse_ufw_status
from collector.password_policy_checks import collect_password_policy
from collector.service_checks import collect_services, parse_unit_list
from collector.ssh_checks import collect_ssh
from collector.update_checks import collect_updates, parse_apt_conf_files, parse_apt_config_dump

DPKG_SSH = ("dpkg-query", "-W", "-f=${Status}", "openssh-server")
DPKG_UU = ("dpkg-query", "-W", "-f=${Status}", "unattended-upgrades")


# ------------------------------------------------------------------ common
def test_run_command_missing_binary():
    r = run_command(["definitely-not-a-binary-xyz"], 5)
    assert r.error == "not_found" and not r.ok


def test_run_command_timeout():
    r = run_command(["sleep", "5"], 0.2)
    assert r.error == "timeout"


def test_run_command_rejects_non_list():
    with pytest.raises(ValueError):
        run_command([], 1)


def test_secret_guard_rejects_hash_and_key():
    with pytest.raises(SecretInEvidenceError):
        assert_no_secrets({"x": "$6$saltsalt$" + "a" * 40})
    with pytest.raises(SecretInEvidenceError):
        assert_no_secrets({"k": "-----BEGIN OPENSSH PRIVATE KEY-----"})
    with pytest.raises(SecretInEvidenceError):
        assert_no_secrets({"password_hash": "x"})
    assert_no_secrets({"password_authentication": "no"})  # setting names are fine


def test_pam_parser_bracket_control():
    lines = parse_pam_file("auth [success=1 default=ignore] pam_unix.so nullok\n"
                           "auth required pam_faillock.so authfail deny=4\n# comment\n", "f")
    assert lines[0].control == "[success=1 default=ignore]" and lines[0].module == "pam_unix.so"
    assert lines[1].args == {"deny": "4"} and "authfail" in lines[1].flags


# --------------------------------------------------------------------- SSH
def test_ssh_include_first_value_wins_and_defaults(fs, ctx_factory):
    root = fs({
        "usr/sbin/sshd": "",
        "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
        "etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
    })
    out = collect_ssh(ctx_factory(root))
    e1, e2 = out["SSH-001"]["evidence"], out["SSH-002"]["evidence"]
    assert e1["method"] == "config_parse" and e1["permit_root_login"] == "no"
    assert e2["password_authentication"] == "yes"                 # include overrides later main-file default
    assert e2["value_origin"]["password_authentication"].startswith("/etc/ssh/sshd_config.d/50-cloud-init.conf")
    assert e2["kbd_interactive_authentication"] == "yes"           # OpenSSH default when unset
    assert e2["value_origin"]["kbd_interactive_authentication"] == "openssh_default"
    assert out["SSH-001"]["limitations"]                           # not verified with sshd -T


def test_ssh_match_block_reported(fs, ctx_factory):
    root = fs({"usr/sbin/sshd": "",
               "etc/ssh/sshd_config": "PermitRootLogin no\nMatch Address 10.0.0.0/8\n  PermitRootLogin yes\n"})
    e = collect_ssh(ctx_factory(root))["SSH-001"]["evidence"]
    assert e["permit_root_login"] == "no"
    assert e["match_overrides"] and e["match_overrides"][0].startswith("yes@")


def test_ssh_effective_config_preferred(fs, ctx_factory):
    root = fs({"usr/sbin/sshd": "", "etc/ssh/sshd_config": "PermitRootLogin yes\n"})
    ctx = ctx_factory(root, {("sshd", "-T"): (0, "permitrootlogin no\npasswordauthentication no\n"
                                                 "kbdinteractiveauthentication no\n")})
    e = collect_ssh(ctx)["SSH-001"]["evidence"]
    assert e["method"] == "sshd -T" and e["permit_root_login"] == "no"


def test_ssh_not_installed(fs, ctx_factory):
    root = fs({"etc/hostname": "x"})
    out = collect_ssh(ctx_factory(root, {DPKG_SSH: (1, "dpkg-query: no packages found")}))
    assert out["SSH-001"]["evidence"]["sshd_installed"] is False
    assert out["SSH-001"]["collector_status"] == "OK"


def test_ssh_unknown_install_state_without_config_is_error(fs, ctx_factory):
    root = fs({"etc/hostname": "x"})
    out = collect_ssh(ctx_factory(root))
    assert out["SSH-001"]["collector_status"] == "ERROR"


def test_ssh_include_loop_guard(fs, ctx_factory):
    root = fs({"usr/sbin/sshd": "", "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\nPermitRootLogin no\n"})
    out = collect_ssh(ctx_factory(root))
    assert any("loop" in e for e in out["SSH-001"]["errors"])


# ---------------------------------------------------------------- firewall
UFW_ACTIVE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
"""


def test_parse_ufw_status():
    p = parse_ufw_status(UFW_ACTIVE)
    assert p["active"] is True and p["default_incoming"] == "deny" and p["rules"] == ["22/tcp | ALLOW IN | Anywhere"]
    assert parse_ufw_status("Status: inactive\n")["active"] is False


def test_firewall_runtime(fs, ctx_factory):
    root = fs({"usr/sbin/ufw": ""})
    c = collect_firewall(ctx_factory(root, {("ufw", "status", "verbose"): (0, UFW_ACTIVE)}))
    assert c["evidence"]["active"] is True and c["collector_status"] == "OK"


def test_firewall_config_fallback(fs, ctx_factory):
    root = fs({"usr/sbin/ufw": "", "etc/ufw/ufw.conf": "ENABLED=no\n", "etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\n'})
    c = collect_firewall(ctx_factory(root, {("ufw", "status", "verbose"): (1, "ERROR: You need to be root")}))
    assert c["evidence"]["active"] is False and c["evidence"]["default_incoming"] == "deny"
    assert c["collector_status"] == "PARTIAL" and c["limitations"]


def test_firewall_not_installed(fs, ctx_factory):
    c = collect_firewall(ctx_factory(fs({"etc/hostname": "x"})))
    assert c["evidence"]["installed"] is False and c["evidence"]["active"] is False


# ---------------------------------------------------------------- services
def test_parse_unit_list():
    out = "ssh.service loaded active running OpenBSD Secure Shell\ncups.socket loaded active listening CUPS\n"
    assert parse_unit_list(out) == ["cups", "ssh"]


def test_services_no_systemd_is_error(fs, ctx_factory):
    c = collect_services(ctx_factory(fs({"x": ""})))
    assert c["collector_status"] == "ERROR" and c["evidence"]["running_units"] is None


# -------------------------------------------------------------------- files
def test_file_permissions_modes(fs, ctx_factory):
    root = fs({"etc/passwd": "root:x:0:0::/root:/bin/bash\n", "etc/shadow": "",
               "etc/group": "root:x:0:\nshadow:x:42:\n", "etc/gshadow": ""})
    os.chmod(os.path.join(root, "etc/shadow"), 0o604)
    c = collect_file_permissions(ctx_factory(root))
    f = c["evidence"]["files"]
    assert f["/etc/shadow"]["mode_octal"] == "0604" and f["/etc/shadow"]["exists"] is True
    assert "content" not in str(f)  # metadata only


def test_file_missing_shadow(fs, ctx_factory):
    c = collect_file_permissions(ctx_factory(fs({"etc/passwd": ""})))
    assert c["evidence"]["files"]["/etc/shadow"]["exists"] is False
    assert any("shadow" in e for e in c["errors"])


# ----------------------------------------------------------------- password
def test_password_pam_args_override_conf(fs, ctx_factory):
    root = fs({"etc/pam.d/common-password": "password requisite pam_pwquality.so retry=3 minlen=16\n",
               "etc/security/pwquality.conf": "minlen = 10\nminclass = 3\n",
               "etc/login.defs": "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\n"})
    e = collect_password_policy(ctx_factory(root))["evidence"]
    assert e["pwquality_enabled"] and e["minlen"] == 16 and e["minclass"] == 3
    assert e["value_origin"]["minlen"].startswith("pam_args")


def test_password_module_absent(fs, ctx_factory):
    root = fs({"etc/pam.d/common-password": "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n",
               "etc/login.defs": "PASS_MAX_DAYS 99999\n"})
    e = collect_password_policy(ctx_factory(root))["evidence"]
    assert e["pwquality_enabled"] is False and e["minlen"] is None and e["pass_max_days"] == 99999


# ------------------------------------------------------------------ lockout
def test_faillock_configured(fs, ctx_factory):
    root = fs({"etc/pam.d/common-auth": "auth requisite pam_faillock.so preauth\n"
                                        "auth [success=1 default=ignore] pam_unix.so\n"
                                        "auth [default=die] pam_faillock.so authfail\n",
               "etc/pam.d/common-account": "account required pam_faillock.so\n",
               "etc/security/faillock.conf": "deny = 4\nunlock_time = 1200\n"})
    e = collect_account_lockout(ctx_factory(root))["evidence"]
    assert e["faillock_preauth"] and e["faillock_authfail"] and e["faillock_account"]
    assert e["deny"] == 4 and e["unlock_time"] == 1200 and e["fail_interval"] == 900


def test_faillock_missing_files_error(fs, ctx_factory):
    c = collect_account_lockout(ctx_factory(fs({"x": ""})))
    assert c["collector_status"] == "ERROR"


# ------------------------------------------------------------------ updates
APT_DUMP = '''APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
'''


def test_parse_apt_config_dump():
    p = parse_apt_config_dump(APT_DUMP)
    assert p["scalars"]["unattended_upgrade"] == "1" and any("security" in o for o in p["origins"])


def test_parse_apt_conf_files_later_wins_and_comments():
    files = ['APT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Allowed-Origins {\n'
             '  "${distro_id}:${distro_codename}-security";\n//  "${distro_id}:${distro_codename}-updates";\n};\n',
             'APT::Periodic::Unattended-Upgrade "0";\n']
    p = parse_apt_conf_files(files)
    assert p["scalars"]["unattended_upgrade"] == "0"
    assert p["origins"] == ["${distro_id}:${distro_codename}-security"]


def test_updates_full(fs, ctx_factory):
    ctx = ctx_factory(fs({"x": ""}), {
        DPKG_UU: (0, "install ok installed"), ("apt-config", "dump"): (0, APT_DUMP),
        ("systemctl", "is-enabled", "apt-daily-upgrade.timer"): (0, "enabled\n"),
        ("systemctl", "is-active", "apt-daily-upgrade.timer"): (0, "active\n"),
        ("systemctl", "is-enabled", "apt-daily.timer"): (0, "enabled\n")})
    c = collect_updates(ctx)
    e = c["evidence"]
    assert c["collector_status"] == "OK" and e["package_installed"] and e["security_origin"] and e["upgrade_timer_enabled"]


def test_updates_timer_disabled(fs, ctx_factory):
    ctx = ctx_factory(fs({"x": ""}), {
        DPKG_UU: (0, "install ok installed"), ("apt-config", "dump"): (0, APT_DUMP),
        ("systemctl", "is-enabled", "apt-daily-upgrade.timer"): CommandResult((), 1, "disabled\n"),
        ("systemctl", "is-enabled", "apt-daily.timer"): (0, "enabled\n")})
    assert collect_updates(ctx)["evidence"]["upgrade_timer_enabled"] is False


# ---------------------------------------------------------------- document
def test_collect_evidence_document_valid_and_isolates_crash(fs, ctx_factory, monkeypatch):
    import collector as col
    root = fs({"etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n', "etc/hostname": "fixture"})

    def boom(ctx):
        raise RuntimeError("simulated crash")
    monkeypatch.setattr(col, "SINGLE_COLLECTORS", [("FW-001", boom)] + col.SINGLE_COLLECTORS[1:])
    doc = collect_evidence(ctx_factory(root), "fixture-asset", "SYNTHETIC")
    from core.catalog import CHECKS
    assert set(doc["checks"]) == set(CHECKS)
    assert doc["checks"]["FW-001"]["collector_status"] == "ERROR"
    assert doc["asset"]["os_release"]["version_id"] == "24.04"


def test_schema_rejects_bad_documents():
    with pytest.raises(EvidenceValidationError):
        validate_evidence({"schema_version": "1.0"})
    with pytest.raises(EvidenceValidationError):
        validate_evidence({"schema_version": "1.0", "data_origin": "HOST", "collector_version": "x",
                           "collected_at": "2026-01-01T00:00:00Z", "asset": {"asset_id": "bad id!"},
                           "policy_params": {}, "checks": {}})

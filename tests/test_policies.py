"""OPA/Rego policy tests via the real `opa eval` CLI — every check, all four statuses (SYNTHETIC evidence)."""
from __future__ import annotations

import copy
import json
import subprocess

import pytest

from core.catalog import CHECKS
from evaluation.synthetic import collector_error, compliant_evidence, mutate
from policy_engine.opa_runner import OPAError, OPARunner, find_opa

pytestmark = pytest.mark.opa
TS = "2026-09-01T08:00:00Z"


@pytest.fixture
def base(params):
    return compliant_evidence("syn-pol", TS, params)


def status(opa, doc, cid):
    return opa.evaluate(doc)[cid]["status"]


def test_all_compliant(opa, base):
    res = opa.evaluate(base)
    assert {c: r["status"] for c, r in res.items()} == {c: "COMPLIANT" for c in CHECKS}


NON_COMPLIANT_CASES = {
    "SSH-001": {"permit_root_login": "yes"},
    "SSH-002": {"kbd_interactive_authentication": "yes"},
    "FW-001": {"default_incoming": "allow"},
    "SVC-001": {"running_units": ["vsftpd", "ssh"]},
    "PWD-001": {"pass_max_days": 99999},
    "LOCK-001": {"deny": 10},
    "UPD-001": {"package_installed": False},
}
UNKNOWN_CASES = {
    "SSH-001": {"permit_root_login": None},
    "SSH-002": {"password_authentication": None},
    "FW-001": {"active": None},
    "SVC-001": {"enabled_units": None},
    "PWD-001": {"pwquality_enabled": None},
    "LOCK-001": {"faillock_account": None},
    "UPD-001": {"security_origin": None},
}


@pytest.mark.parametrize("cid", sorted(NON_COMPLIANT_CASES))
def test_non_compliant(opa, base, cid):
    r = opa.evaluate(mutate(base, cid, **NON_COMPLIANT_CASES[cid]))[cid]
    assert r["status"] == "NON_COMPLIANT" and r["violations"] and r["reason"]


@pytest.mark.parametrize("cid", sorted(UNKNOWN_CASES))
def test_unknown_on_null_evidence(opa, base, cid):
    assert status(opa, mutate(base, cid, **UNKNOWN_CASES[cid]), cid) == "UNKNOWN"


@pytest.mark.parametrize("cid", sorted(CHECKS))
def test_error_on_collector_failure(opa, base, cid):
    r = opa.evaluate(collector_error(base, cid))[cid]
    assert r["status"] == "ERROR" and "simulated" in r["reason"]


@pytest.mark.parametrize("cid", sorted(CHECKS))
def test_missing_check_is_unknown_never_compliant(opa, base, cid):
    doc = copy.deepcopy(base)
    del doc["checks"][cid]
    assert status(opa, doc, cid) == "UNKNOWN"


@pytest.mark.parametrize("cid", sorted(CHECKS))
def test_empty_evidence_is_not_compliant(opa, base, cid):
    doc = copy.deepcopy(base)
    doc["checks"][cid]["evidence"] = {}
    assert status(opa, doc, cid) in ("UNKNOWN", "NON_COMPLIANT")


def test_file_permission_cases(opa, base):
    files = copy.deepcopy(base["checks"]["FILE-001"]["evidence"]["files"])
    files["/etc/shadow"].update(mode=0o644, mode_octal="0644")
    assert status(opa, mutate(base, "FILE-001", files=files), "FILE-001") == "NON_COMPLIANT"
    files = copy.deepcopy(base["checks"]["FILE-001"]["evidence"]["files"])
    files["/etc/passwd"].update(owner="www-data", uid=33)
    assert status(opa, mutate(base, "FILE-001", files=files), "FILE-001") == "NON_COMPLIANT"
    files = copy.deepcopy(base["checks"]["FILE-001"]["evidence"]["files"])
    files["/etc/shadow"].update(group=None)
    assert status(opa, mutate(base, "FILE-001", files=files), "FILE-001") == "UNKNOWN"
    files = copy.deepcopy(base["checks"]["FILE-001"]["evidence"]["files"])
    files["/etc/shadow"].update(mode=0o600, mode_octal="0600")  # stricter than baseline is fine
    assert status(opa, mutate(base, "FILE-001", files=files), "FILE-001") == "COMPLIANT"


def test_ssh_absent_policy_switch(opa, base):
    doc = mutate(base, "SSH-001", sshd_installed=False, permit_root_login=None, method="not_installed")
    assert status(opa, doc, "SSH-001") == "COMPLIANT"
    doc["policy_params"]["ssh_absent_is_compliant"] = False
    assert status(opa, doc, "SSH-001") == "UNKNOWN"


def test_password_auth_policy_exception(opa, base):
    doc = mutate(base, "SSH-002", password_authentication="yes")
    doc["policy_params"]["ssh_password_authentication_allowed"] = True
    assert status(opa, doc, "SSH-002") == "COMPLIANT"


def test_allowlist_mode(opa, base):
    doc = copy.deepcopy(base)
    doc["policy_params"].update(services_allowlist_mode=True, services_allowlist=["cron", "ssh"])
    assert status(opa, doc, "SVC-001") == "NON_COMPLIANT"  # rsyslog/journald not allowlisted


def test_policy_version_and_runner_errors(opa, tmp_path):
    assert opa.policy_version() == "rdf-policy-2.0"
    assert opa.version()
    bad = tmp_path / "bad.rego"
    bad.write_text("package compliance\nresults := {\n")
    with pytest.raises(OPAError):
        OPARunner(policy_dir=tmp_path).evaluate({})


def test_rego_unit_tests_pass():
    opa_bin = find_opa()
    if not opa_bin:
        pytest.skip("opa not installed")
    proc = subprocess.run([opa_bin, "test", "policies/", "--format", "json"], capture_output=True, text=True, timeout=120)
    results = json.loads(proc.stdout)
    assert proc.returncode == 0, [r["name"] for r in results if r.get("fail")]
    assert len(results) >= 20

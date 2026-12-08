"""Lab misconfiguration engine: safety guard, reproducible plans, exact revert, ground-truth log."""
from __future__ import annotations

import csv
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from core.catalog import CHECKS
from lab.campaign import BENIGN, actions, make_plan, tick
from lab.misconfig import INJECTIONS, Host, LabGuardError, guard

T0 = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def lab_root(tmp_path):
    (tmp_path / "etc" / "ssh" / "sshd_config.d").mkdir(parents=True)
    (tmp_path / "etc" / "ssh" / "sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\n")
    os.chmod(tmp_path / "etc" / "ssh" / "sshd_config", 0o600)
    (tmp_path / "etc" / "shadow").write_text("root:*:1::::::\n")
    os.chmod(tmp_path / "etc" / "shadow", 0o640)
    (tmp_path / "etc" / "issue.net").write_text("Authorised use only.\n")
    (tmp_path / "etc" / "rdf-lab-target").write_text("lab-web\n")
    return tmp_path


def test_every_injection_targets_a_real_check():
    assert len(INJECTIONS) >= 20
    assert all(i.check_id in CHECKS for i in INJECTIONS.values())
    assert all(c in CHECKS for c, _, _ in BENIGN.values())


def test_guard_refuses_unmarked_or_wrong_host(tmp_path):
    with pytest.raises(LabGuardError):
        guard(Host(root=str(tmp_path)), "lab-web")
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "rdf-lab-target").write_text("lab-db\n")
    with pytest.raises(LabGuardError):
        guard(Host(root=str(tmp_path)), "lab-web")


def test_plan_is_reproducible_and_inside_window():
    a = make_plan("lab-web", T0, 6, seed=7)
    b = make_plan("lab-web", T0, 6, seed=7)
    c = make_plan("lab-web", T0, 6, seed=8)
    assert a == b and a != c
    assert len(a["episodes"]) >= 15
    end = T0 + timedelta(days=6)
    for e in a["episodes"]:
        assert T0 < datetime.strptime(e["apply_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) < end
        assert e["revert_at"] > e["apply_at"]
    kinds = {e["kind"] for e in a["episodes"]}
    assert "FAULT" in kinds


def test_perm_injection_reverts_exact_mode(lab_root):
    h = Host(root=str(lab_root), run_commands=False)
    inj = INJECTIONS["shadow_world_readable"]
    inj.apply(h)
    assert oct(os.stat(lab_root / "etc" / "shadow").st_mode & 0o777) == "0o644"
    inj.revert(h)
    assert oct(os.stat(lab_root / "etc" / "shadow").st_mode & 0o777) == "0o640"


def test_file_swap_restores_original_content(lab_root):
    h = Host(root=str(lab_root), run_commands=False)
    inj = INJECTIONS["banner_os_leak"]
    inj.apply(h)
    assert "\\S" in (lab_root / "etc" / "issue.net").read_text()
    inj.revert(h)
    assert (lab_root / "etc" / "issue.net").read_text() == "Authorised use only.\n"


def test_tick_executes_due_actions_once_and_logs_truth(lab_root, tmp_path):
    plan = {"asset_id": "lab-web", "episodes": [
        {"episode_id": "lab-web-E001", "injection_id": "ssh_root_login", "kind": "FAULT",
         "apply_at": "2026-12-10T01:00:00Z", "revert_at": "2026-12-10T03:00:00Z"},
        {"episode_id": "lab-web-E002", "injection_id": "benign_sshd_comment", "kind": "BENIGN",
         "apply_at": "2026-12-10T04:00:00Z", "revert_at": "2026-12-10T05:00:00Z"}]}
    pp, sp, tp = tmp_path / "plan.json", tmp_path / "state.json", tmp_path / "truth.csv"
    pp.write_text(json.dumps(plan))
    h = Host(root=str(lab_root), run_commands=False)
    dropin = lab_root / "etc" / "ssh" / "sshd_config.d" / "00-lab-rootlogin.conf"

    assert tick(pp, sp, tp, T0 + timedelta(hours=2), h)[0]["action"] == "APPLY"
    assert dropin.read_text() == "PermitRootLogin yes\n"
    assert tick(pp, sp, tp, T0 + timedelta(hours=2), h) == []           # idempotent
    rows = tick(pp, sp, tp, T0 + timedelta(hours=6), h)
    assert [r["action"] for r in rows] == ["REVERT", "APPLY", "REVERT"]
    assert not dropin.exists()

    truth = list(csv.DictReader(tp.open()))
    assert [(r["action"], r["expected_status_after"]) for r in truth] == [
        ("APPLY", "NON_COMPLIANT"), ("REVERT", "COMPLIANT"), ("APPLY", "COMPLIANT"), ("REVERT", "COMPLIANT")]
    assert truth[0]["check_id"] == "SSH-001" and truth[2]["kind"] == "BENIGN"


def test_actions_sorted_with_reverts_first_at_same_time():
    plan = {"episodes": [{"episode_id": "a", "injection_id": "aslr_off", "kind": "FAULT", "apply_at": "2026-01-01T02:00:00Z",
                          "revert_at": "2026-01-01T03:00:00Z"},
                         {"episode_id": "b", "injection_id": "aslr_off", "kind": "FAULT", "apply_at": "2026-01-01T03:00:00Z",
                          "revert_at": "2026-01-01T04:00:00Z"}]}
    seq = [(a["episode_id"], a["action"]) for a in actions(plan)]
    assert seq == [("a", "APPLY"), ("a", "REVERT"), ("b", "APPLY"), ("b", "REVERT")]


def test_tick_creates_state_dir_and_never_repeats(lab_root, tmp_path):
    plan = {"asset_id": "lab-web", "episodes": [
        {"episode_id": "E1", "injection_id": "banner_os_leak", "kind": "FAULT",
         "apply_at": "2026-12-10T01:00:00Z", "revert_at": "2026-12-10T03:00:00Z"}]}
    pp, tp = tmp_path / "plan.json", tmp_path / "truth.csv"
    sp = tmp_path / "missing" / "dir" / "state.json"            # parent does not exist yet
    pp.write_text(json.dumps(plan))
    h = Host(root=str(lab_root), run_commands=False)
    for minutes in (61, 62, 63):
        tick(pp, sp, tp, T0 + timedelta(minutes=minutes), h)
    assert len(list(csv.DictReader(tp.open()))) == 1

#!/usr/bin/env python3
"""Misconfiguration campaign: plan, execute on schedule, log ground truth.

LAB USE ONLY (see lab/misconfig.py for the safety guard).

  plan    build a reproducible random schedule (seeded) of episodes:
          an injection is applied at time t and reverted after a hold time.
          Some episodes overlap (two faults at once) and some are BENIGN
          changes that must NOT be reported as non-compliance.
  tick    run from root's cron every few minutes: executes every action whose
          time has come and appends it to ground_truth.csv.
  status  show what is currently applied.
  revert-all  emergency undo of everything still applied.

The ground-truth CSV is the reference the framework's detections are scored
against (evaluation/real_eval.py).  It records what was *done* and when, not
what the framework saw, so the two are independent.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lab.misconfig import INJECTIONS, Host, LabGuardError, guard, preflight  # noqa: E402

TRUTH_FIELDS = ["action_time_utc", "asset_id", "episode_id", "action", "injection_id", "check_id", "kind",
                "expected_status_after", "executed_ok", "note"]


def _benign_sshd_comment_apply(h: Host) -> None:
    h.write("/etc/ssh/sshd_config.d/10-lab-note.conf", "# maintenance note: reviewed by admin\n", 0o600)


def _benign_sshd_comment_revert(h: Host) -> None:
    h.remove("/etc/ssh/sshd_config.d/10-lab-note.conf")


def _benign_ufw_rule_apply(h: Host) -> None:
    h.sh("ufw", "allow", "8080/tcp", check=False)


def _benign_ufw_rule_revert(h: Host) -> None:
    h.sh("ufw", "delete", "allow", "8080/tcp", check=False)


# Changes an administrator might make that keep the host compliant.
BENIGN: dict[str, tuple[str, Callable[[Host], None], Callable[[Host], None]]] = {
    "benign_sshd_comment": ("SSH-001", _benign_sshd_comment_apply, _benign_sshd_comment_revert),
    "benign_ufw_rule": ("FW-001", _benign_ufw_rule_apply, _benign_ufw_rule_revert),
}


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(t: str) -> datetime:
    return datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------ plan
def make_plan(asset_id: str, start: datetime, days: float, seed: int, warmup_h: float = 3.0,
              hold_h: tuple[float, float] = (1.0, 4.0), gap_h: tuple[float, float] = (0.5, 2.0),
              overlap_p: float = 0.2, benign_p: float = 0.15, exclude: list[str] | None = None) -> dict[str, Any]:
    rng = random.Random(f"{seed}:{asset_id}")
    pool = [i for i in INJECTIONS if i not in (exclude or [])]
    end = start + timedelta(days=days)
    t = start + timedelta(hours=warmup_h)
    order: list[str] = []
    episodes = []
    n = 0
    while True:
        if not order:
            order = pool[:]
            rng.shuffle(order)
        if rng.random() < benign_p:
            inj, kind = rng.choice(sorted(BENIGN)), "BENIGN"
        else:
            inj, kind = order.pop(), "FAULT"
        hold = timedelta(hours=rng.uniform(*hold_h))
        if t + hold > end - timedelta(hours=min(1.0, days * 24 * 0.05)):
            break
        n += 1
        episodes.append({"episode_id": f"{asset_id}-E{n:03d}", "injection_id": inj, "kind": kind,
                         "apply_at": iso(t), "revert_at": iso(t + hold)})
        if kind == "FAULT" and rng.random() < overlap_p and order:
            # a second, different fault starts while the first is active
            inj2 = order.pop()
            t2 = t + hold * rng.uniform(0.2, 0.6)
            n += 1
            episodes.append({"episode_id": f"{asset_id}-E{n:03d}", "injection_id": inj2, "kind": "FAULT",
                             "apply_at": iso(t2), "revert_at": iso(min(t + hold + hold * rng.uniform(0.2, 0.8),
                                                                       end - timedelta(minutes=1)))})
        t = parse(episodes[-1]["revert_at"]) + timedelta(hours=rng.uniform(*gap_h))
    return {"asset_id": asset_id, "seed": seed, "start": iso(start), "end": iso(end), "episodes": episodes,
            "generator": "lab/campaign.py make_plan v1"}


def actions(plan: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for e in plan["episodes"]:
        out.append({**e, "action": "APPLY", "at": e["apply_at"]})
        out.append({**e, "action": "REVERT", "at": e["revert_at"]})
    return sorted(out, key=lambda a: (a["at"], a["action"] != "REVERT"))


def check_of(inj: str) -> str:
    return INJECTIONS[inj].check_id if inj in INJECTIONS else BENIGN[inj][0]


# ------------------------------------------------------------------ tick
def _append_truth(path: Path, row: dict[str, Any]) -> None:
    new = not path.exists()
    with path.open("a", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=TRUTH_FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)


def run_action(h: Host, a: dict[str, Any]) -> tuple[bool, str]:
    inj = a["injection_id"]
    try:
        if inj in INJECTIONS:
            fn = INJECTIONS[inj].apply if a["action"] == "APPLY" else INJECTIONS[inj].revert
        else:
            fn = BENIGN[inj][1] if a["action"] == "APPLY" else BENIGN[inj][2]
        fn(h)
        return True, ""
    except Exception as exc:  # noqa: BLE001 - record the failure in the ground truth instead of crashing cron
        return False, f"{type(exc).__name__}: {exc}"[:200]


def tick(plan_path: Path, state_path: Path, truth_path: Path, now: datetime, h: Host) -> list[dict[str, Any]]:
    plan = json.loads(plan_path.read_text())
    guard(h, plan["asset_id"])
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(state_path.read_text()) if state_path.exists() else {"done": []}
    done = set(state["done"])
    executed = []
    for a in actions(plan):
        key = f"{a['episode_id']}:{a['action']}"
        if key in done or parse(a["at"]) > now:
            continue
        ok, note = run_action(h, a)
        when = iso(datetime.now(timezone.utc)) if h.root == "/" else iso(now)
        expected = "NON_COMPLIANT" if (a["action"] == "APPLY" and a["kind"] == "FAULT") else "COMPLIANT"
        row = {"action_time_utc": when, "asset_id": plan["asset_id"], "episode_id": a["episode_id"],
               "action": a["action"], "injection_id": a["injection_id"], "check_id": check_of(a["injection_id"]),
               "kind": a["kind"], "expected_status_after": expected, "executed_ok": ok, "note": note}
        # Mark the action done *before* logging it: if anything fails afterwards, the
        # action is never executed twice (a repeated fault would corrupt the ground truth).
        done.add(key)
        state["done"] = sorted(done)
        state_path.write_text(json.dumps(state, indent=1))
        _append_truth(truth_path, row)
        executed.append(row)
    return executed


def active(plan: dict[str, Any], state: dict[str, Any]) -> list[str]:
    done = set(state.get("done", []))
    return [e["episode_id"] + " " + e["injection_id"] for e in plan["episodes"]
            if f"{e['episode_id']}:APPLY" in done and f"{e['episode_id']}:REVERT" not in done]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("plan")
    s.add_argument("--asset-id", required=True)
    s.add_argument("--start", help="UTC start, default now (YYYY-MM-DDTHH:MM:SSZ)")
    s.add_argument("--days", type=float, default=6)
    s.add_argument("--seed", type=int, default=2026)
    s.add_argument("--exclude", nargs="*", default=[], help="injection ids to leave out (e.g. not supported on this VM)")
    s.add_argument("--out", required=True)
    s.add_argument("--no-preflight", action="store_true", help="plan for another machine: skip local support checks")
    s.add_argument("--hold-min", type=float, default=60, help="minimum fault duration, minutes")
    s.add_argument("--hold-max", type=float, default=240)
    s.add_argument("--gap-min", type=float, default=30, help="minimum pause between episodes, minutes")
    s.add_argument("--gap-max", type=float, default=120)
    s.add_argument("--warmup-min", type=float, default=180, help="compliant period before the first fault, minutes")
    for name in ("tick", "status", "revert-all"):
        s = sub.add_parser(name)
        s.add_argument("--plan", required=True)
        s.add_argument("--state", required=True)
        s.add_argument("--truth", required=True)
        s.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    if args.cmd == "plan":
        start = parse(args.start) if args.start else datetime.now(timezone.utc).replace(microsecond=0)
        skipped = {} if args.no_preflight else preflight(Host())
        for k, why in skipped.items():
            print(f"excluded {k}: {why}")
        plan = make_plan(args.asset_id, start, args.days, args.seed, warmup_h=args.warmup_min / 60,
                         hold_h=(args.hold_min / 60, args.hold_max / 60), gap_h=(args.gap_min / 60, args.gap_max / 60),
                         exclude=list(args.exclude) + list(skipped))
        plan["excluded"] = {**{k: "excluded by operator" for k in args.exclude}, **skipped}
        Path(args.out).write_text(json.dumps(plan, indent=1))
        print(f"{len(plan['episodes'])} episodes from {plan['start']} to {plan['end']} -> {args.out}")
        return 0
    plan_path, state_path, truth_path = Path(args.plan), Path(args.state), Path(args.truth)
    h = Host(dry_run=args.dry_run)
    try:
        if args.cmd == "tick":
            for row in tick(plan_path, state_path, truth_path, datetime.now(timezone.utc), h):
                print(f"{row['action_time_utc']} {row['action']:6} {row['injection_id']:28} ok={row['executed_ok']} {row['note']}")
        elif args.cmd == "status":
            plan = json.loads(plan_path.read_text())
            state = json.loads(state_path.read_text()) if state_path.exists() else {}
            print("\n".join(active(plan, state)) or "nothing applied")
        else:  # revert-all
            plan = json.loads(plan_path.read_text())
            guard(h, plan["asset_id"])
            state = json.loads(state_path.read_text()) if state_path.exists() else {"done": []}
            for e in plan["episodes"]:
                if f"{e['episode_id']}:APPLY" in state["done"] and f"{e['episode_id']}:REVERT" not in state["done"]:
                    a = {**e, "action": "REVERT", "at": iso(datetime.now(timezone.utc))}
                    ok, note = run_action(h, a)
                    _append_truth(truth_path, {"action_time_utc": a["at"], "asset_id": plan["asset_id"],
                                               "episode_id": e["episode_id"], "action": "REVERT",
                                               "injection_id": e["injection_id"], "check_id": check_of(e["injection_id"]),
                                               "kind": e["kind"], "expected_status_after": "COMPLIANT",
                                               "executed_ok": ok, "note": "revert-all " + note})
                    state["done"].append(f"{e['episode_id']}:REVERT")
            state_path.write_text(json.dumps(state, indent=1))
    except LabGuardError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())

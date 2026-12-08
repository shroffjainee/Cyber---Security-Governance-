#!/usr/bin/env python3
"""Command-line entry point for the Risk Drift Framework.

Examples (run from the project directory):
  python cli.py init-db
  sudo -E python cli.py assess --asset-id ubuntu-vm-01          # live, read-only collection
  python cli.py collect --asset-id ubuntu-vm-01 --out evidence.json
  python cli.py evaluate --evidence evidence.json
  python cli.py import-greenbone --asset-id ubuntu-vm-01 --file report.xml
  python cli.py fetch-intel                                     # CISA KEV + FIRST EPSS (needs internet)
  python cli.py import-intel --kind kev --file known_exploited_vulnerabilities.json
  python cli.py score --asset-id ubuntu-vm-01
  python cli.py set-criticality --asset-id ubuntu-vm-01 --level Critical
  python cli.py demo                                             # SYNTHETIC demo DB
  python cli.py evaluate-scenarios && python cli.py evaluate-baselines
  streamlit run app.py
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from core.config import DEFAULT_DB_PATH, PROJECT_ROOT, ConfigError, find_asset, load_asset_policy, load_risk_model


def _db(args):
    from storage.database import Database
    db = Database(args.db)
    db.init_schema()
    return db


def _runner():
    from policy_engine.opa_runner import OPAError, OPARunner
    try:
        return OPARunner()
    except OPAError as exc:
        print(f"WARNING: {exc} — assessment will be stored as FAILED.", file=sys.stderr)
        return None


def cmd_init_db(args) -> int:
    from assessment.pipeline import register_asset
    cfg = load_asset_policy()
    db = _db(args)
    for asset in cfg["assets"]:
        register_asset(db, asset, "HOST")
    print(f"Database ready at {args.db}; {len(cfg['assets'])} asset(s) registered.")
    return 0


def cmd_collect(args) -> int:
    from collector import collect_evidence
    from collector.common import Context
    cfg = load_asset_policy()
    find_asset(cfg, args.asset_id)
    ctx = Context(root=args.root, timeout=float(cfg["collector"]["command_timeout_seconds"]),
                  max_bytes=int(cfg["collector"]["max_file_bytes"]), policy_params=cfg["policy_params"])
    doc = collect_evidence(ctx, args.asset_id, "HOST")
    text = json.dumps(doc, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text)
        print(f"Evidence written to {args.out}")
    else:
        print(text)
    return 0


def cmd_evaluate(args) -> int:
    from collector import load_evidence
    from policy_engine.opa_runner import OPARunner
    doc = load_evidence(args.evidence)
    results = OPARunner().evaluate(doc)
    for cid, r in results.items():
        print(f"{cid:9} {r['status']:14} {r['reason']}")
    return 0


def cmd_assess(args) -> int:
    from assessment.pipeline import assess_host, register_asset, store_evidence_assessment
    from collector import load_evidence
    from risk.risk_score import score_asset
    cfg, model = load_asset_policy(), load_risk_model()
    db = _db(args)
    runner = _runner()
    if os.geteuid() != 0 and not args.evidence:
        print("NOTE: not running as root — some evidence (sshd -T, ufw status) will be unavailable and reported "
              "as limitations/UNKNOWN, never as compliant.", file=sys.stderr)
    if args.evidence:
        doc = load_evidence(args.evidence)
        if doc["asset"]["asset_id"] != args.asset_id:
            raise SystemExit("evidence asset_id does not match --asset-id")
        register_asset(db, find_asset(cfg, args.asset_id), "HOST")
        run_id = store_evidence_assessment(db, doc, runner)
        score_id = None if args.no_score else score_asset(db, args.asset_id, model)
    else:
        out = assess_host(db, cfg, args.asset_id, runner, root="/", model=None if args.no_score else model)
        run_id, score_id = out["run_id"], out.get("score_id")
    run = db.get_run(run_id)
    print(f"Run {run_id}: {run['status']} {run.get('error_message') or ''}")
    for cid, r in db.check_results(run_id).items():
        print(f"  {cid:9} {r['status']:14} {r['reason']}")
    for ev in db.drift_events_for_run(run_id):
        print(f"  DRIFT {ev['category']:22} {ev['priority']:8} {ev['explanation'][:120]}")
    if score_id:
        s = db.get_score(score_id)
        print(f"Risk score: {s['score']} ({s['status']}, band {s['band']}, bounds {s['score_lower']}-{s['score_upper']})")
        for w in s["warnings"]:
            print(f"  ! {w}")
    return 0 if run["status"] != "FAILED" else 2


def cmd_import(args) -> int:
    from risk.risk_score import score_asset
    from storage.database import DuplicateImportError
    from vulnerability.greenbone_importer import ReportFormatError, import_report
    db = _db(args)
    try:
        summary = import_report(db, args.file, args.asset_id, "SYNTHETIC" if args.synthetic else "HOST",
                                filter_by_asset_host=not args.no_host_filter)
    except (ReportFormatError, DuplicateImportError, ValueError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    if not args.no_score:
        sid = score_asset(db, args.asset_id, load_risk_model())
        s = db.get_score(sid)
        print(f"Risk score: {s['score']} ({s['status']})")
    return 0


def cmd_import_intel(args) -> int:
    from vulnerability.threat_intel import FeedFormatError, import_feed
    db = _db(args)
    try:
        print(json.dumps(import_feed(db, args.kind, args.file), indent=2))
    except (FeedFormatError, ValueError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_fetch_intel(args) -> int:
    from vulnerability.threat_intel import download, import_feed
    db = _db(args)
    for kind in args.kind:
        path = download(kind, args.dir, args.url if len(args.kind) == 1 else None)
        print(f"downloaded {path}")
        print(json.dumps(import_feed(db, kind, path), indent=2))
    return 0


def cmd_ingest(args) -> int:
    from assessment.ingest import ingest
    db = _db(args)
    out = ingest(db, load_asset_policy(), load_risk_model(), args.data_dir, _runner(), args.asset_id or None,
                 score=not args.no_score)
    print(json.dumps(out, indent=2))
    return 0 if not out["errors"] else 1


def cmd_eval_lab(args) -> int:
    from evaluation.real_eval import evaluate, write_report
    db = _db(args)
    res = evaluate(db, args.truth_dir, args.interval, Path(args.truth_dir).parent)
    for f in write_report(res, args.out):
        print(f"wrote {f}")
    print((Path(args.out) / "real_eval.md").read_text())
    return 0


def cmd_ahp(args) -> int:
    from risk.ahp import AHPError, apply_to_model, group_weights, load_responses
    try:
        res = group_weights(load_responses(args.responses), args.max_cr)
    except AHPError as exc:
        print(f"AHP failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    out = PROJECT_ROOT / "evaluation" / "results" / "ahp_weights.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2))
    if args.apply or args.set_default:
        apply_to_model(res, PROJECT_ROOT / "config" / "risk_model.json", set_default=args.set_default)
        print("risk_model.json updated" + (" (AHP weights are now the default; model_version changed)" if args.set_default else ""))
    return 0


def cmd_expert_build(args) -> int:
    from evaluation.expert_ranking import build
    print(json.dumps(build(_db(args), args.out, args.cards, args.seed), indent=2))
    return 0


def cmd_expert_analyze(args) -> int:
    from evaluation.expert_ranking import analyze
    res = analyze(args.answers, args.key)
    print(json.dumps(res, indent=2))
    (Path(args.key).parent / "expert_ranking_result.json").write_text(json.dumps(res, indent=2))
    return 0


def cmd_import_oval(args) -> int:
    from vulnerability.oval_importer import import_oval
    print(json.dumps(import_oval(_db(args), args.file, args.asset_id), indent=2))
    return 0


def cmd_score(args) -> int:
    from risk.risk_score import score_asset
    db = _db(args)
    sid = score_asset(db, args.asset_id, load_risk_model())
    s = db.get_score(sid)
    print(json.dumps({k: s[k] for k in ("score_id", "status", "score", "score_lower", "score_upper", "band",
                                        "v_score", "c_score", "d_score", "a_score", "warnings")}, indent=2))
    return 0


def cmd_set_criticality(args) -> int:
    db = _db(args)
    if db.get_asset(args.asset_id) is None:
        raise SystemExit("unknown asset; run init-db first")
    db.upsert_asset(args.asset_id, args.level)
    print(f"{args.asset_id} criticality set to {args.level} (also update config/asset_policy.json to keep it).")
    return 0


def cmd_demo(args) -> int:
    from evaluation.demo import build_demo
    build_demo(args.db)
    print(f"SYNTHETIC demonstration database written to {args.db}\n"
          f"View it with:  RDF_DB={args.db} streamlit run app.py")
    return 0


def cmd_build_site(args) -> int:
    from dashboard.export import build_site
    out = build_site(args.db, args.out)
    print(f"Web console written to {out} (open it in a browser, or publish the folder with GitHub Pages)")
    return 0


def cmd_eval_scenarios(args) -> int:
    from evaluation.scenarios import run_all, write_results
    obs = run_all()
    m = write_results(obs)
    for o in obs:
        print(f"{'PASS' if o.passed else 'FAIL'}  {o.name}")
    print(json.dumps(m, indent=2))
    return 0 if m["scenarios_passed"] == m["scenarios"] else 1


def cmd_eval_baselines(args) -> int:
    from evaluation.baselines import run_comparison
    res = run_comparison()
    print((PROJECT_ROOT / "evaluation" / "results" / "baseline_comparison.md").read_text())
    return 0 if res else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Continuous Compliance Monitoring & Risk Drift Detection Framework")
    p.add_argument("--db", default=os.environ.get("RDF_DB", str(DEFAULT_DB_PATH)), help="SQLite database path")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db").set_defaults(fn=cmd_init_db)
    s = sub.add_parser("collect")
    s.add_argument("--asset-id", required=True)
    s.add_argument("--out")
    s.add_argument("--root", default="/", help="filesystem root (fixtures/testing only)")
    s.set_defaults(fn=cmd_collect)
    s = sub.add_parser("evaluate")
    s.add_argument("--evidence", required=True)
    s.set_defaults(fn=cmd_evaluate)
    s = sub.add_parser("assess")
    s.add_argument("--asset-id", required=True)
    s.add_argument("--evidence", help="use a previously collected evidence file instead of collecting")
    s.add_argument("--no-score", action="store_true")
    s.set_defaults(fn=cmd_assess)
    s = sub.add_parser("import-greenbone")
    s.add_argument("--asset-id", required=True)
    s.add_argument("--file", required=True)
    s.add_argument("--synthetic", action="store_true", help="label the import as SYNTHETIC test data")
    s.add_argument("--no-host-filter", action="store_true", help="attribute findings for all hosts to this asset")
    s.add_argument("--no-score", action="store_true")
    s.set_defaults(fn=cmd_import)
    s = sub.add_parser("import-intel", help="import a downloaded CISA KEV / FIRST EPSS / NVD file")
    s.add_argument("--kind", required=True, choices=["kev", "epss", "nvd"])
    s.add_argument("--file", required=True)
    s.set_defaults(fn=cmd_import_intel)
    s = sub.add_parser("fetch-intel", help="download official KEV/EPSS feeds and import them (needs internet)")
    s.add_argument("--kind", nargs="+", default=["kev", "epss"], choices=["kev", "epss"])
    s.add_argument("--dir", default=str(PROJECT_ROOT / "data" / "intel"))
    s.add_argument("--url", help="override the download URL (single --kind only)")
    s.set_defaults(fn=cmd_fetch_intel)
    s = sub.add_parser("ingest", help="replay lab_data/ (evidence + Greenbone reports) in time order")
    s.add_argument("--data-dir", required=True)
    s.add_argument("--asset-id", nargs="*")
    s.add_argument("--no-score", action="store_true")
    s.set_defaults(fn=cmd_ingest)
    s = sub.add_parser("evaluate-lab", help="score detections against the lab ground truth")
    s.add_argument("--truth-dir", required=True)
    s.add_argument("--interval", type=float, default=15.0, help="collection interval in minutes")
    s.add_argument("--out", default=str(PROJECT_ROOT / "evaluation" / "results" / "lab"))
    s.set_defaults(fn=cmd_eval_lab)
    s = sub.add_parser("ahp", help="derive component weights from expert pairwise comparisons")
    s.add_argument("--responses", required=True, help="CSV: expert_id,pair,value (see docs/AHP_QUESTIONNAIRE.md)")
    s.add_argument("--max-cr", type=float, default=0.10)
    s.add_argument("--apply", action="store_true", help="store as alternative weight set 'ahp'")
    s.add_argument("--set-default", action="store_true", help="make the AHP weights the model default")
    s.set_defaults(fn=cmd_ahp)
    s = sub.add_parser("expert-build", help="blind ranking questionnaire from lab scores")
    s.add_argument("--out", default=str(PROJECT_ROOT / "evaluation" / "expert_ranking"))
    s.add_argument("--cards", type=int, default=10)
    s.add_argument("--seed", type=int, default=1)
    s.set_defaults(fn=cmd_expert_build)
    s = sub.add_parser("expert-analyze", help="compare expert rankings with the framework")
    s.add_argument("--answers", required=True)
    s.add_argument("--key", required=True)
    s.set_defaults(fn=cmd_expert_analyze)
    s = sub.add_parser("import-oval", help="import Ubuntu OVAL results (oscap oval eval --results)")
    s.add_argument("--asset-id", required=True)
    s.add_argument("--file", required=True)
    s.set_defaults(fn=cmd_import_oval)
    s = sub.add_parser("score")
    s.add_argument("--asset-id", required=True)
    s.set_defaults(fn=cmd_score)
    s = sub.add_parser("set-criticality")
    s.add_argument("--asset-id", required=True)
    s.add_argument("--level", required=True, choices=["Low", "Medium", "High", "Critical"])
    s.set_defaults(fn=cmd_set_criticality)
    s = sub.add_parser("demo")
    s.set_defaults(fn=cmd_demo, db_override=True)
    s = sub.add_parser("build-site", help="export the database as a static web console (docs/index.html)")
    s.add_argument("--out", default=str(PROJECT_ROOT / "docs" / "index.html"))
    s.set_defaults(fn=cmd_build_site)
    sub.add_parser("evaluate-scenarios").set_defaults(fn=cmd_eval_scenarios)
    sub.add_parser("evaluate-baselines").set_defaults(fn=cmd_eval_baselines)
    args = p.parse_args(argv)
    if args.cmd == "demo" and "--db" not in (argv or sys.argv):
        args.db = str(PROJECT_ROOT / "data" / "demo_synthetic.sqlite3")
    try:
        return args.fn(args)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())

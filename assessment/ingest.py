"""Batch ingestion of lab data collected on the VMs.

Layout (what the lab cron jobs write):

    lab_data/
      evidence/<asset_id>/<YYYYmmddTHHMMSSZ>.json     collector output (cli.py collect)
      greenbone/<asset_id>/<anything>.xml|csv         exported Greenbone reports
      oval/<asset_id>/<YYYYmmddTHHMMSSZ>.xml          Ubuntu OVAL results (oscap oval eval --results)
      truth/<asset_id>.csv                            ground truth (lab/campaign.py)

Every file is processed once (its SHA-256 is remembered in the
``ingested_files`` table), and all files of an asset are processed in time
order: evidence by ``collected_at``, reports by scan end time (or file
modification time).  Each risk score is computed *as of* the evidence time,
so replaying a week of data gives the same results as if the framework had
run live during that week.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from assessment.pipeline import register_asset, store_evidence_assessment
from collector import EvidenceValidationError, load_evidence
from core.config import find_asset
from core.timeutil import parse_iso
from policy_engine.opa_runner import OPARunner
from risk.risk_score import score_asset
from storage.database import Database, DuplicateImportError

INGEST_TABLE = """CREATE TABLE IF NOT EXISTS ingested_files (
    file_sha256 TEXT PRIMARY KEY, path TEXT NOT NULL, kind TEXT NOT NULL, asset_id TEXT,
    ingested_at TEXT NOT NULL, result TEXT)"""


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _items(data_dir: Path, asset_id: str) -> list[tuple[datetime, str, Path]]:
    items: list[tuple[datetime, str, Path]] = []
    for f in sorted((data_dir / "evidence" / asset_id).glob("*.json")):
        try:
            ts = parse_iso(json.loads(f.read_text())["collected_at"])
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            ts = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc)
        items.append((ts, "evidence", f))
    for f in sorted((data_dir / "greenbone" / asset_id).glob("*")):
        if f.suffix.lower() in (".xml", ".csv"):
            items.append((datetime.fromtimestamp(f.stat().st_mtime, timezone.utc), "greenbone", f))
    for f in sorted((data_dir / "oval" / asset_id).glob("*.xml")):
        try:
            ts = datetime.strptime(f.stem[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc)
        items.append((ts, "oval", f))
    return sorted(items, key=lambda x: (x[0], x[1] == "evidence"))


def ingest(db: Database, cfg: dict[str, Any], model: dict[str, Any], data_dir: str | Path,
           runner: OPARunner | None, assets: list[str] | None = None, score: bool = True) -> dict[str, Any]:
    from vulnerability.greenbone_importer import ReportFormatError, import_report

    data_dir = Path(data_dir)
    db.conn.execute(INGEST_TABLE)
    seen = {r["file_sha256"] for r in db.query("SELECT file_sha256 FROM ingested_files")}
    summary: dict[str, Any] = {"evidence": 0, "greenbone": 0, "skipped_known": 0, "errors": []}
    targets = assets or sorted(p.name for p in (data_dir / "evidence").glob("*") if p.is_dir())
    for asset_id in targets:
        register_asset(db, find_asset(cfg, asset_id), "HOST")
        for ts, kind, path in _items(data_dir, asset_id):
            sha = _sha(path)
            if sha in seen:
                summary["skipped_known"] += 1
                continue
            result = "ok"
            try:
                if kind == "evidence":
                    doc = load_evidence(path)
                    if doc["asset"]["asset_id"] != asset_id:
                        raise ValueError(f"evidence is for {doc['asset']['asset_id']}, folder says {asset_id}")
                    store_evidence_assessment(db, doc, runner)
                    summary["evidence"] += 1
                elif kind == "oval":
                    from vulnerability.oval_importer import import_oval
                    import_oval(db, path, asset_id, "HOST")
                    summary["oval"] = summary.get("oval", 0) + 1
                else:
                    import_report(db, path, asset_id, "HOST")
                    summary["greenbone"] += 1
                if score:
                    score_asset(db, asset_id, model, now=ts)
            except (EvidenceValidationError, ReportFormatError, DuplicateImportError, ValueError) as exc:
                result = f"error: {exc}"[:300]
                summary["errors"].append(f"{path.name}: {exc}")
            db.conn.execute("INSERT OR REPLACE INTO ingested_files VALUES (?, ?, ?, ?, ?, ?)",
                            (sha, str(path), kind, asset_id, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), result))
            seen.add(sha)
    return summary


def evidence_filename(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}.json"

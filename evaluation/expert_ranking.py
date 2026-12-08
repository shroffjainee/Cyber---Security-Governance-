"""Compare the framework's risk ranking with independent expert judgement.

1. ``build``   picks N assessed host states from the lab database, spread
   over the score range, and writes a BLIND questionnaire: each card shows
   the facts an analyst would see (asset role and criticality, failing
   controls, open vulnerabilities with CVSS/KEV, recent configuration drift)
   but no framework score.  The card -> score mapping goes to a separate key
   file that is not shown to the experts.
2. Experts rank the cards (1 = fix first) independently.
3. ``analyze`` measures
   * expert agreement: Kendall's W (0 = none, 1 = perfect);
   * how close each method is to the expert consensus (mean rank):
     Spearman's rho and Kendall's tau for the proposed score, CVSS-only
     (max CVSS), compliance-only (C component) and, if present, each
     alternative weight set.
"""
from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from pathlib import Path
from typing import Any

from core.catalog import CHECKS
from risk.prioritization import kendall_tau
from storage.database import Database


def _rank(values: list[float], descending: bool = True) -> list[float]:
    """Average ranks (ties share the mean rank); rank 1 = highest value when descending."""
    order = sorted(range(len(values)), key=lambda i: -values[i] if descending else values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def spearman(a: list[float], b: list[float]) -> float | None:
    if len(a) < 3:
        return None
    ra, rb = _rank(a), _rank(b)
    ma, mb = sum(ra) / len(ra), sum(rb) / len(rb)
    num = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    den = (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** 0.5
    return round(num / den, 3) if den else None


def kendalls_w(rankings: list[list[float]]) -> float | None:
    """Kendall's coefficient of concordance for m raters ranking n items (no tie correction)."""
    m, n = len(rankings), len(rankings[0]) if rankings else 0
    if m < 2 or n < 2:
        return None
    totals = [sum(r[i] for r in rankings) for i in range(n)]
    mean = sum(totals) / n
    s = sum((t - mean) ** 2 for t in totals)
    return round(12 * s / (m ** 2 * (n ** 3 - n)), 3)


# ------------------------------------------------------------------ build
def _card(db: Database, score: dict[str, Any]) -> dict[str, Any]:
    comps = json.loads(score["components"]) if isinstance(score["components"], str) else score["components"]
    asset = db.get_asset(score["asset_id"])
    failing = []
    if score["run_id"]:
        for cid, r in db.check_results(score["run_id"]).items():
            if r["status"] == "NON_COMPLIANT":
                failing.append(f"{cid} {CHECKS[cid]['title']}" if cid in CHECKS else cid)
    vulns = [{"name": t["name"], "severity": t.get("base", t["s"]), "kev": bool(t.get("kev")),
              "epss": t.get("epss"), "cves": t.get("cves", [])}
             for t in comps.get("V", {}).get("details", {}).get("top", [])]
    drift = [c["category"] + (f" on {c['check_id']}" if c["check_id"] else "")
             for c in comps.get("D", {}).get("details", {}).get("counted", [])]
    return {"asset_role": asset.get("description") or asset["asset_id"], "criticality": score["criticality"],
            "failing_controls": sorted(failing), "open_vulnerabilities": vulns, "recent_drift": drift}


def build(db: Database, out_dir: str | Path, n: int = 10, seed: int = 1) -> dict[str, Any]:
    rows = db.query("SELECT * FROM risk_scores WHERE status='COMPLETE' AND data_origin='HOST' AND score IS NOT NULL "
                    "ORDER BY score")
    if len(rows) < n:
        raise ValueError(f"only {len(rows)} complete HOST scores available; need {n}")
    # stratified pick across the score range, then de-duplicate identical states
    picked, seen = [], set()
    for q in range(n * 3):
        r = rows[min(len(rows) - 1, round(q * (len(rows) - 1) / (n * 3 - 1)))]
        card = _card(db, r)
        sig = json.dumps(card, sort_keys=True)
        if sig not in seen:
            seen.add(sig)
            picked.append((r, card))
    rng = random.Random(seed)
    rng.shuffle(picked)
    picked = sorted(rng.sample(picked, min(n, len(picked))), key=lambda x: rng.random())
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = {}
    lines = ["# Risk prioritisation exercise", "",
             "Each card describes the security state of one server at one moment. Rank all cards from **1 = most urgent to fix** "
             f"to **{len(picked)} = least urgent**, using your own judgement. Work alone; do not discuss with other participants. "
             "Ties are not allowed. Write your answers in the answer sheet (expert_id, card_id, rank).", ""]
    for i, (r, card) in enumerate(picked, 1):
        cid = f"S{i:02d}"
        key[cid] = {"score_id": r["score_id"], "score": r["score"], "v": r["v_score"], "c": r["c_score"],
                    "d": r["d_score"], "a": r["a_score"],
                    "max_cvss": max([v["severity"] for v in card["open_vulnerabilities"]] or [0.0])}
        lines += [f"## Card {cid}", f"* **Server role:** {card['asset_role']} — business criticality **{card['criticality']}**",
                  f"* **Failing controls ({len(card['failing_controls'])}):** " + ("; ".join(card["failing_controls"]) or "none"),
                  "* **Open vulnerabilities:** " + ("; ".join(
                      f"{v['name']} (CVSS {v['severity']}{', actively exploited (CISA KEV)' if v['kev'] else ''}"
                      f"{', EPSS ' + format(v['epss'], '.2f') if v.get('epss') is not None else ''})"
                      for v in card["open_vulnerabilities"]) or "none found by the last scan"),
                  "* **Changes in the last 7 days that weakened security:** " + ("; ".join(card["recent_drift"]) or "none"), ""]
    (out / "questionnaire.md").write_text("\n".join(lines))
    with (out / "answers_template.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["expert_id", "card_id", "rank"])
        for cid in key:
            w.writerow(["E1", cid, ""])
    (out / "KEY_do_not_share.json").write_text(json.dumps(key, indent=1))
    return {"cards": len(key), "questionnaire": str(out / "questionnaire.md")}


# ---------------------------------------------------------------- analyze
def analyze(answers_csv: str | Path, key_json: str | Path, alt_scores: dict[str, dict[str, float]] | None = None) -> dict[str, Any]:
    key = json.loads(Path(key_json).read_text())
    by_expert: dict[str, dict[str, float]] = defaultdict(dict)
    with Path(answers_csv).open(newline="") as fh:
        for r in csv.DictReader(fh):
            if r.get("rank", "").strip():
                by_expert[r["expert_id"].strip()][r["card_id"].strip()] = float(r["rank"])
    cards = sorted(key)
    complete = {e: m for e, m in by_expert.items() if set(m) == set(cards)}
    if len(complete) < 1:
        raise ValueError("no expert ranked every card")
    rankings = [[m[c] for c in cards] for m in complete.values()]
    consensus = [sum(col) / len(col) for col in zip(*rankings)]          # lower = more urgent
    urgency = [-x for x in consensus]                                      # higher = more urgent
    methods = {"proposed": [key[c]["score"] for c in cards],
               "cvss_only": [key[c]["max_cvss"] for c in cards],
               "compliance_only": [key[c]["c"] if key[c]["c"] is not None else 0.0 for c in cards]}
    for name, vals in (alt_scores or {}).items():
        methods[name] = [vals[c] for c in cards]
    return {"experts": len(complete), "cards": len(cards), "kendalls_w": kendalls_w(rankings),
            "vs_expert_consensus": {name: {"spearman_rho": spearman(v, urgency), "kendall_tau": kendall_tau(v, urgency)}
                                    for name, v in methods.items()},
            "consensus_mean_rank": dict(zip(cards, [round(x, 2) for x in consensus]))}

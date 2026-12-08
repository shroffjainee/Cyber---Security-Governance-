"""Analytic Hierarchy Process (AHP) for the four risk-component weights.

Why: the default weights (V 0.45, C 0.25, D 0.20, A 0.10) were set by the
author.  AHP replaces that judgement with a documented group judgement.

Procedure (Saaty 1980; group aggregation by Aczel & Saaty 1983)
---------------------------------------------------------------
1. Each expert answers the 6 pairwise questions (V-C, V-D, V-A, C-D, C-A,
   D-A) on Saaty's 1-9 scale: 3 = "first is moderately more important",
   1/3 = "second is moderately more important", 1 = equal.
2. Each answer set becomes a reciprocal 4x4 matrix.  Its principal
   eigenvector gives that expert's weights; the consistency ratio
   CR = ((lambda_max - n) / (n - 1)) / RI(n) checks the answers are not
   self-contradictory.  CR <= 0.10 is accepted (Saaty's rule).
3. Accepted matrices are combined element-wise by geometric mean (AIJ),
   which keeps the reciprocal property, and the group weights are the
   principal eigenvector of the combined matrix.

Responses file (CSV): expert_id, pair, value   e.g.  E1,V-C,3   or  E2,C-A,1/5
"""
from __future__ import annotations

import csv
import json
from fractions import Fraction
from pathlib import Path
from typing import Any

import numpy as np

COMPONENTS = ("V", "C", "D", "A")
PAIRS = [("V", "C"), ("V", "D"), ("V", "A"), ("C", "D"), ("C", "A"), ("D", "A")]
RANDOM_INDEX = {1: 0.0, 2: 0.0, 3: 0.58, 4: 0.90, 5: 1.12, 6: 1.24, 7: 1.32, 8: 1.41, 9: 1.45}
SAATY = {Fraction(v) for v in range(1, 10)} | {Fraction(1, v) for v in range(2, 10)}


class AHPError(ValueError):
    pass


def parse_value(text: str) -> float:
    try:
        f = Fraction(str(text).strip())
    except (ValueError, ZeroDivisionError) as exc:
        raise AHPError(f"not a Saaty value: {text!r}") from exc
    if f not in SAATY:
        raise AHPError(f"{text!r} is outside the Saaty scale (1..9 or 1/2..1/9)")
    return float(f)


def matrix(answers: dict[tuple[str, str], float]) -> np.ndarray:
    n = len(COMPONENTS)
    m = np.ones((n, n))
    idx = {c: i for i, c in enumerate(COMPONENTS)}
    for a, b in PAIRS:
        if (a, b) not in answers:
            raise AHPError(f"missing comparison {a}-{b}")
        v = answers[(a, b)]
        m[idx[a], idx[b]] = v
        m[idx[b], idx[a]] = 1.0 / v
    return m


def priorities(m: np.ndarray) -> tuple[np.ndarray, float, float]:
    """(weights, lambda_max, consistency ratio)."""
    vals, vecs = np.linalg.eig(m)
    k = int(np.argmax(vals.real))
    w = np.abs(vecs[:, k].real)
    w = w / w.sum()
    lam = float(vals[k].real)
    n = m.shape[0]
    ci = (lam - n) / (n - 1)
    cr = ci / RANDOM_INDEX[n] if RANDOM_INDEX[n] else 0.0
    return w, lam, max(0.0, cr)


def load_responses(path: str | Path) -> dict[str, dict[tuple[str, str], float]]:
    out: dict[str, dict[tuple[str, str], float]] = {}
    with Path(path).open(newline="") as fh:
        for row in csv.DictReader(fh):
            eid = (row.get("expert_id") or "").strip()
            pair = (row.get("pair") or "").strip().upper().replace(" ", "")
            if not eid or not pair or (row.get("value") or "").strip() == "":
                continue
            a, _, b = pair.partition("-")
            if (a, b) in PAIRS:
                out.setdefault(eid, {})[(a, b)] = parse_value(row["value"])
            elif (b, a) in PAIRS:
                out.setdefault(eid, {})[(b, a)] = 1.0 / parse_value(row["value"])
            else:
                raise AHPError(f"unknown pair {pair!r} for expert {eid}")
    if not out:
        raise AHPError("no responses found")
    return out


def group_weights(responses: dict[str, dict[tuple[str, str], float]], max_cr: float = 0.10) -> dict[str, Any]:
    experts = []
    accepted = []
    for eid, ans in sorted(responses.items()):
        m = matrix(ans)
        w, lam, cr = priorities(m)
        ok = cr <= max_cr
        experts.append({"expert_id": eid, "weights": dict(zip(COMPONENTS, np.round(w, 4).tolist())),
                        "lambda_max": round(lam, 4), "cr": round(cr, 4), "accepted": ok})
        if ok:
            accepted.append(m)
    if not accepted:
        raise AHPError(f"no expert passed the consistency check (CR <= {max_cr}); ask them to review their answers")
    g = np.exp(np.mean([np.log(m) for m in accepted], axis=0))
    w, lam, cr = priorities(g)
    w_round = np.round(w, 3)
    w_round[int(np.argmax(w_round))] += round(1.0 - float(w_round.sum()), 3)   # make them sum to exactly 1
    indiv = np.array([[e["weights"][c] for c in COMPONENTS] for e in experts if e["accepted"]])
    return {"method": "AHP, principal eigenvector, AIJ geometric-mean aggregation",
            "experts_total": len(experts), "experts_accepted": len(accepted), "max_cr": max_cr,
            "group_weights": dict(zip(COMPONENTS, [round(float(x), 3) for x in w_round])),
            "group_cr": round(cr, 4),
            "spread_sd": dict(zip(COMPONENTS, np.round(indiv.std(axis=0), 4).tolist())) if len(indiv) > 1 else None,
            "experts": experts}


def apply_to_model(result: dict[str, Any], model_path: str | Path, set_default: bool) -> dict[str, Any]:
    """Store the AHP weights in risk_model.json (as an alternative set, or as the default)."""
    p = Path(model_path)
    model = json.loads(p.read_text())
    model.setdefault("alternative_weight_sets", {})["ahp"] = result["group_weights"]
    model["ahp"] = {k: result[k] for k in ("method", "experts_total", "experts_accepted", "group_cr")}
    if set_default:
        old = model["weights"]
        model["alternative_weight_sets"].setdefault("author_v1", old)
        model["weights"] = result["group_weights"]
        model["model_version"] = model["model_version"].split("+")[0] + "+ahp"
    p.write_text(json.dumps(model, indent=2) + "\n")
    return model

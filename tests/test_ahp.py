"""AHP weights: known consistent matrix, inconsistency rejection, group aggregation, file round-trip."""
from __future__ import annotations

import json

import pytest

from core.config import validate_weights
from risk.ahp import AHPError, apply_to_model, group_weights, load_responses, matrix, parse_value, priorities

CONSISTENT = {("V", "C"): 2, ("V", "D"): 4, ("V", "A"): 8, ("C", "D"): 2, ("C", "A"): 4, ("D", "A"): 2}


def test_parse_saaty_scale():
    assert parse_value("3") == 3 and parse_value("1/5") == 0.2
    for bad in ("10", "0", "2.5", "x"):
        with pytest.raises(AHPError):
            parse_value(bad)


def test_perfectly_consistent_matrix():
    w, lam, cr = priorities(matrix(CONSISTENT))
    assert w == pytest.approx([8 / 15, 4 / 15, 2 / 15, 1 / 15], abs=1e-6)
    assert lam == pytest.approx(4.0, abs=1e-6) and cr == pytest.approx(0.0, abs=1e-6)


def test_inconsistent_expert_is_rejected_and_group_uses_others():
    bad = {("V", "C"): 9, ("V", "D"): 1 / 9, ("V", "A"): 1 / 9, ("C", "D"): 9, ("C", "A"): 1 / 9, ("D", "A"): 9}
    res = group_weights({"E1": CONSISTENT, "E2": bad})
    e2 = next(e for e in res["experts"] if e["expert_id"] == "E2")
    assert not e2["accepted"] and e2["cr"] > 0.1
    assert res["experts_accepted"] == 1
    assert res["group_weights"]["V"] == pytest.approx(0.533, abs=0.002)
    validate_weights(res["group_weights"])                       # sums to exactly 1


def test_group_geometric_mean_between_experts():
    other = {("V", "C"): 1, ("V", "D"): 1, ("V", "A"): 1, ("C", "D"): 1, ("C", "A"): 1, ("D", "A"): 1}
    res = group_weights({"E1": CONSISTENT, "E2": other})
    assert 0.25 < res["group_weights"]["V"] < 0.533               # between equal and expert 1
    assert res["spread_sd"]["V"] > 0


def test_csv_round_trip_and_reverse_pairs(tmp_path):
    f = tmp_path / "r.csv"
    f.write_text("expert_id,pair,value\nE1,V-C,2\nE1,V-D,4\nE1,V-A,8\nE1,C-D,2\nE1,C-A,4\nE1,A-D,1/2\n")
    r = load_responses(f)
    assert r["E1"][("D", "A")] == 2.0


def test_apply_to_model_keeps_author_weights(tmp_path, model):
    p = tmp_path / "m.json"
    p.write_text(json.dumps(model))
    res = group_weights({"E1": CONSISTENT})
    m = apply_to_model(res, p, set_default=True)
    assert m["weights"] == res["group_weights"] and m["model_version"].endswith("+ahp")
    assert m["alternative_weight_sets"]["author_v1"] == model["weights"]


# ------------------------------------------------------- expert ranking stats
def test_rank_statistics():
    from evaluation.expert_ranking import kendalls_w, spearman
    assert spearman([1, 2, 3, 4], [10, 20, 30, 40]) == 1.0
    assert spearman([1, 2, 3, 4], [4, 3, 2, 1]) == -1.0
    assert kendalls_w([[1, 2, 3], [1, 2, 3], [1, 2, 3]]) == 1.0
    assert kendalls_w([[1, 2, 3], [3, 2, 1]]) == 0.0


def test_analyze_expert_answers(tmp_path):
    from evaluation.expert_ranking import analyze
    key = {"S01": {"score": 80, "max_cvss": 5, "c": 10}, "S02": {"score": 50, "max_cvss": 9, "c": 60},
           "S03": {"score": 20, "max_cvss": 7, "c": 30}}
    (tmp_path / "k.json").write_text(json.dumps(key))
    (tmp_path / "a.csv").write_text("expert_id,card_id,rank\nE1,S01,1\nE1,S02,2\nE1,S03,3\n"
                                    "E2,S01,1\nE2,S02,3\nE2,S03,2\nE3,S01,1\n")   # E3 incomplete -> ignored
    r = analyze(tmp_path / "a.csv", tmp_path / "k.json")
    assert r["experts"] == 2
    assert r["vs_expert_consensus"]["proposed"]["spearman_rho"] > r["vs_expert_consensus"]["cvss_only"]["spearman_rho"]

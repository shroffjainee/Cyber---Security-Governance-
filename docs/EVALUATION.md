# Evaluation methodology

## A. Pipeline correctness on synthetic scenarios (automated, reproducible)
`python cli.py evaluate-scenarios` runs 17 scenarios in isolated in-memory databases with real OPA.
Expected statuses, drift events and risk direction are declared before execution.

| # | Scenario | Expected |
|---|---|---|
| 1 | all checks compliant | 25 × COMPLIANT, BASELINE only |
| 2 | SSH root login violation | SSH-001 NON_COMPLIANT, NEW_NON_COMPLIANCE, risk ↑ |
| 3 | SSH password auth violation | SSH-002 NON_COMPLIANT, risk ↑ |
| 4 | firewall disabled | FW-001 NON_COMPLIANT, risk ↑ |
| 5 | /etc/shadow 0644 | FILE-001 NON_COMPLIANT, risk ↑ |
| 6 | prohibited service (telnet) | SVC-001 NON_COMPLIANT, risk ↑ |
| 7 | remediation | NEW_NON_COMPLIANCE then CORRECTED, risk ↓ |
| 8 | new imported vulnerability | risk ↑, explanation cites the finding |
| 9 | missing CVSS | NULL stored, label fallback flagged |
| 10 | criticality change | risk ↑, explanation cites criticality history |
| 11 | no meaningful change (timestamps/order/whitespace) | no drift, ΔR = 0 |
| 12 | missing evidence + collector failure | UNKNOWN / ERROR, MISSING_EVIDENCE, run PARTIAL, wider bounds |
| 13 | stale scan (60 days) | V stale, score PARTIAL |
| 14 | no scan | V NULL (not 0), bounds reflect V ∈ [0,100] |
| 15 | malformed / XXE report | rejected, nothing stored |
| 16 | database errors | duplicate refused, invalid row rolls back |
| 17 | OPA unavailable | run FAILED, no results, ASSESSMENT_FAILED |

Latest run (`evaluation/results/metrics.json`, 25 checks): 17/17 scenarios passed;
check-level TP 5, FP 0, FN 0, TN 343; drift TP 10, FP 0, FN 0; risk direction 10/10; mean
store-and-evaluate time ≈ 0.14 s per assessment (dominated by the `opa eval` subprocess).
**Interpretation:** these numbers show the implementation behaves as designed on scenarios written by
the author. They are not field detection accuracy and must not be presented as such.

## B. Lab evaluation against a ground-truth log (main result)

This replaces manual one-off testing with an automated, reproducible campaign (see `lab/README.md`).

* **Environment:** 3 Ubuntu 24.04 VMs (Critical / High / Medium) hardened to 25/25 compliant; collector every
  15 minutes; daily Greenbone scans; real CISA KEV + FIRST EPSS feeds.
* **Faults:** `lab/campaign.py` applies 23 reversible misconfiguration types (one per control, except AppArmor
  and pending updates, which are observed naturally) on a seeded random schedule: hold 1–4 h, gap 0.5–2 h,
  about 20 % overlapping faults and 15 % benign changes. Every action is logged with its time.
* **Ground truth:** the log written when each change was made, independent of the framework's database.
* **Commands:** `cli.py ingest --data-dir lab_data` then `cli.py evaluate-lab --truth-dir lab_data/truth`.

Metrics produced (`evaluation/results/lab/real_eval.md`):

| Metric | Definition |
|---|---|
| Episode recall | detected fault episodes / observable fault episodes (≥ 1 assessment inside the fault window) |
| Precision | NON_COMPLIANT results during a matching fault / all NON_COMPLIANT results |
| Detection latency | first NON_COMPLIANT assessment − injection time (median, p95) |
| Recovery latency | first COMPLIANT assessment after the revert − revert time |
| Benign-change specificity | benign changes that produced no false NON_COMPLIANT |
| Undetermined rate | UNKNOWN + ERROR results / all results |
| Risk response | detected faults where R rose compared with the last score before the fault |
| Collector cost | collector run time per assessment (median, p95) |

Expected detection latency is bounded by the collection interval (≤ 15 min plus the 5-minute campaign tick).
Report per-check tables, including misses and false positives, and explain each miss from
`real_eval_episodes.csv`.

## C. Baseline comparison and expert judgement
`python cli.py evaluate-baselines` ranks a constructed synthetic portfolio by CVSS-only,
compliance-only and the proposed score, reporting Kendall τ, top-2 overlap and weight sensitivity
(`evaluation/results/baseline_comparison.md`). On the synthetic portfolio, measured τ was 0.533
(proposed vs CVSS-only) and 0.267 (proposed vs compliance-only): the methods order assets differently.
That alone does not show which ordering is better. To argue usefulness you need a ground truth, e.g.
rankings by independent security practitioners. This is implemented:

1. `cli.py --db data/lab.sqlite3 expert-build` picks 10 real host states from the lab database spread over the
   score range and writes a **blind** questionnaire (facts only, no framework score) plus a private key file.
2. 3–5 practitioners rank the cards independently.
3. `cli.py expert-analyze --answers answers.csv --key KEY_do_not_share.json` reports Kendall's W (agreement
   between experts) and Spearman ρ / Kendall τ between the expert consensus and each method
   (proposed, CVSS-only, compliance-only).

## D. Weight derivation (AHP)
`docs/AHP_QUESTIONNAIRE.md` collects six pairwise comparisons per expert; `cli.py ahp --responses … --apply`
computes each expert's weights and consistency ratio (accepted if CR ≤ 0.10), aggregates accepted experts by
geometric mean and stores the group weights as the `ahp` weight set. Report the group weights next to the
author's default weights and the ranking agreement (section C) for both.

Threats to validity: injected rather than organic faults; three hosts and one OS family; the author designed
both the checks and the injections (mitigated by the independent ground-truth log and the blind expert
ranking); Greenbone results depend on feed version and credentials; small expert panels make ρ and W unstable.

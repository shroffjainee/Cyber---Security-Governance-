# Risk model (prototype, `rdf-risk-2.0`)

```
R_t = 0.45·V_t + 0.25·C_t + 0.20·D_t + 0.10·A_t        all components 0..100, higher = more risk
```

The score ranks assets for attention. It is **not** a probability of exploitation or loss and has not
been empirically calibrated. All constants are in `config/risk_model.json`; change `model_version`
whenever you change them.

## Components

| | Definition | Normalisation & aggregation | Missing / stale data |
|---|---|---|---|
| **V** vulnerability | Open findings of the **latest** imported scan for the asset | per finding `s_i` = CVSS base (0–10). `V = 0.7·10·max(s_i) + 0.3·100·min(1, Σ(s_i/10)/10)`. Excludes QoD < 30, status ≠ OPEN (false positives), `s_i < 0.1` (log). Findings are de-duplicated per (NVT, host, port) at import and only one scan is used, so repeated scans never double-count. | Missing CVSS → threat-label fallback (Critical 9.5, High 8.0, Medium 5.5, Low 2.5), else 5.0; counted in `estimated_cvss`. **No scan → V unavailable (NULL), not 0.** Scan older than 30 days → used but `stale`, score PARTIAL. |
| **C** compliance | Latest successful assessment | `C = 100·Σ w_i r_i / Σ w_i`; r = 1 NON_COMPLIANT, 0 COMPLIANT, 0.5 UNKNOWN/ERROR. Check weights (25 checks, by severity) in `compliance.check_weights`, e.g. SSH-001 1.0, ACC-001 1.0, FW-001 1.0, PKG-001 0.9, BAN-001 0.2 | Bounds use r ∈ [0,1] for undetermined checks. > 50 % undetermined → C unavailable. No run → unavailable. |
| **D** configuration drift | Drift events in the last 7 days | Latest event per check (run-level events once per category); ignore BASELINE, CORRECTED, EVIDENCE_RESTORED, ASSESSMENT_INCOMPLETE and events for checks now COMPLIANT. Points: CRITICAL 40, HIGH 25, MEDIUM 10, LOW 5, INFO 0. `D = min(100, Σ points)` | First assessment → D = 0 flagged "baseline". No run → unavailable. |
| **A** criticality | Asset criticality | Low 25, Medium 50, High 75, Critical 100 | Always set (schema constraint). |

Direction: all components increase with risk. Remediation lowers C immediately and removes the
check's drift points (resolved).

## Combination and uncertainty
* All four available, nothing stale/undetermined → **COMPLETE**.
* Available weight < 0.5 → **UNKNOWN**, no number is shown.
* Otherwise → **PARTIAL**: score renormalised over available components; `score_lower` / `score_upper`
  computed with each missing component at 0 / 100 and undetermined checks at r = 0 / 1. Warnings
  explain why.
* Bands: Low < 25 ≤ Medium < 50 ≤ High < 75 ≤ Critical.

## Risk drift
`ΔR = R_t − R_(t−1)` against the most recent **comparable** score (same asset, model version, weights
and available components; both valid). First comparable score → BASELINE; current UNKNOWN →
NOT_COMPARABLE. `|ΔR| ≥ 5` is *significant*. Because the model is linear, ΔR decomposes exactly into
`Σ w_k ΔX_k` (stored as `component_deltas`). Coinciding evidence (new/resolved findings, CVSS changes,
check transitions, drift events, criticality and policy changes) is listed with record references and
described as observed alongside the change — not as its cause.

## Sensitivity
Every score stores the result under alternative weight sets (equal, vulnerability-heavy,
compliance-heavy, drift-heavy). `python cli.py evaluate-baselines` reports Kendall τ between the
default ranking and each alternative.

## Threat intelligence in V (model 2.0)

CVSS describes how bad a vulnerability *could* be. Two public feeds add whether it is *actually* exploited:

| Source | Use in V | Rule |
|---|---|---|
| **CISA KEV** (Known Exploited Vulnerabilities) | floor | finding with any KEV-listed CVE: `s_i = max(s_i, 9.5)` |
| **FIRST EPSS** (probability of exploitation in 30 days, 0–1) | boost | `s_i = min(10, s_i + 1.5 · p)`, p = highest EPSS of the finding's CVEs |
| **NVD** CVSS base score | fill-in | when a finding has a CVE but no CVSS, use the NVD score before the label fallback |

Constants are in `risk_model.json → threat_intel` (`kev_floor`, `epss_max_boost`, `max_feed_age_days`). Feeds
are imported from files into SQLite (`threat_intel_feeds` records file hash and feed version), so scoring never
needs the network. Without imported feeds V is CVSS-only and the score carries a warning saying so. Each
explanation row shows the original CVSS, the KEV flag and the EPSS value.

## Weights from experts (AHP)

The default weights are the author's choice. `cli.py ahp` derives them from 3–5 experts' pairwise
comparisons (Saaty scale, principal eigenvector, consistency ratio ≤ 0.10, geometric-mean aggregation) and
stores them as the `ahp` weight set, or as the default with `--set-default` (the model version then changes,
so risk drift is never computed across the change). See `docs/AHP_QUESTIONNAIRE.md`.

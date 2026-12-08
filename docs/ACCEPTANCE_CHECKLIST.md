# Final acceptance checklist

Legend: ✅ verified by automated test/run in the development environment · 🟡 implemented, needs validation in
your lab environment.

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | All 25 collectors exist | ✅ | `collector/*_checks.py`; `tests/test_collector.py`, `tests/test_hardening.py` (fixture trees, fake runner) |
| 2 | All 25 policies evaluated by OPA | ✅ | `policies/compliance.rego`, `policies/compliance_hardening.rego`; `tests/test_policies.py`, `tests/test_hardening.py` (each check × 4 statuses), `opa test` 22/22 |
| 3 | Missing/failed evidence never compliant | ✅ | `test_missing_check_is_unknown_never_compliant`, `test_empty_evidence_is_not_compliant` |
| 4 | SQLite initialisation & persistence | ✅ | `tests/test_database.py::test_persistence_on_disk` |
| 5 | First assessment = baseline, not drift | ✅ | `test_first_assessment_is_baseline_not_drift` |
| 6 | Later assessments detect meaningful drift; no false drift from timestamps/order/whitespace | ✅ | `tests/test_drift.py` |
| 7 | Greenbone import of supported formats | ✅ synthetic / 🟡 real export | XML (modern + legacy) and CSV tests; validate with your own report |
| 8 | Duplicate, malformed, unsafe reports handled | ✅ | `tests/test_greenbone_importer.py` |
| 9 | Risk score handles missing/stale data honestly | ✅ | `test_no_scan_is_not_zero_risk`, `test_stale_scan_flagged`, `test_unknown_when_most_weight_missing` |
| 10 | Risk drift only between valid comparable scores | ✅ | `test_risk_drift_*`, `test_unknown_score_drift_not_computed` |
| 11 | Explanations reference stored evidence | ✅ | `evidence_ref` = `table:id`; resolvable on dashboard page 7; tested in scenarios 8 & 10 |
| 12 | Streamlit reads actual DB data (read-only) | ✅ | `tests/test_integration.py::test_dashboard_all_pages_render` (AppTest); not inspected visually in a browser |
| 13 | Automated tests run, reported truthfully | ✅ | 302 passed with OPA 1.4.2 (was 141 before v2); 171 skip when OPA is absent (131 run without it) |
| 14 | Installation & execution instructions | ✅ | README §2–4, docs/GREENBONE.md |
| 15 | Live collection on a full Ubuntu VM with sshd/ufw/systemd as root | 🟡 | Only run in a container without sshd/ufw/systemd-PID1 |
| 16 | Baseline comparison (CVSS-only / compliance-only / proposed) | ✅ synthetic | `evaluation/baselines.py`, dashboard page 9 |
| 17 | Field evaluation | 🟡 | automated lab campaign, docs/EVALUATION.md §B — fill with measured data |
| 18 | Checks mapped to CIS / NIST 800-53 / ISO 27001 | ✅ | `config/control_mappings.json` (from ComplianceAsCode), `tests/test_hardening.py::test_control_mapping_covers_every_check` |
| 19 | CISA KEV / FIRST EPSS / NVD used in V | ✅ code + real KEV snapshot / 🟡 EPSS download | `vulnerability/threat_intel.py`, `tests/test_threat_intel.py` |
| 20 | Lab campaign with ground-truth log | ✅ engine (tested on a real Linux host) / 🟡 full VM run | `lab/`, `tests/test_lab.py` |
| 21 | Detection metrics vs ground truth | ✅ code / 🟡 numbers after the lab run | `evaluation/real_eval.py`, `tests/test_real_eval.py` |
| 22 | AHP weights and blind expert ranking | ✅ code / 🟡 needs expert answers | `risk/ahp.py`, `evaluation/expert_ranking.py`, `tests/test_ahp.py` |
| 23 | Continuous integration | ✅ | `.github/workflows/ci.yml` |

## Dissertation objective → module → test

| Objective | Module(s) | Tests / evidence |
|---|---|---|
| Collect Linux security evidence | `collector/` | test_collector.py |
| Evaluate compliance with OPA/Rego | `policies/`, `policy_engine/` | test_policies.py, compliance_test.rego |
| Detect configuration drift | `drift/`, `assessment/` | test_drift.py |
| Import Greenbone findings | `vulnerability/` | test_greenbone_importer.py |
| Explainable risk score | `risk/risk_score.py` | test_risk.py |
| Risk drift + explanations | `risk/risk_explanation.py` | test_risk.py, scenarios 2–10 |
| Historical storage | `storage/` | test_database.py |
| Dashboard | `app.py` | test_integration.py |
| Threat-intelligence weighting | `vulnerability/threat_intel.py` | test_threat_intel.py |
| Framework mapping | `core/frameworks.py`, `config/control_mappings.json` | test_hardening.py |
| Lab evaluation with ground truth | `lab/`, `evaluation/real_eval.py` | test_lab.py, test_real_eval.py, test_ingest.py |
| Evaluation vs baselines | `evaluation/`, `risk/prioritization.py` | test_integration.py, results/ |

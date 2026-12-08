# Viva preparation

Read this with the code open. For every answer there is a file you can show. Examiners ask follow-up
questions, so the goal is to understand *why*, not to memorise the text.

---

## 1. The project in one minute

Organisations harden servers once, but configurations slowly drift: someone enables root login to fix
a problem, a firewall gets switched off for testing, a package update re-enables a service. Vulnerability
scanners report CVEs but do not watch configuration; compliance tools give a pass/fail list but do not say
which server to fix first.

This framework does both, continuously:

1. a **read-only collector** gathers evidence for 25 security controls on Ubuntu every 15 minutes;
2. **OPA/Rego** policies decide COMPLIANT / NON_COMPLIANT / UNKNOWN / ERROR for each control;
3. every assessment is stored in **SQLite** and compared with the previous one to detect **configuration drift**;
4. **Greenbone** scan results are imported and weighted with **CISA KEV** and **EPSS** (is it actually exploited?);
5. an explainable **risk score** `R = wV·V + wC·C + wD·D + wA·A` ranks servers, and its change over time
   (**risk drift**) is explained factor by factor;
6. results map to **CIS, NIST SP 800-53 and ISO 27001** and are shown in a dashboard.

It was evaluated in a lab of three Ubuntu VMs where misconfigurations were injected on a schedule and
logged as ground truth, and the framework's detections were scored against that log.

---

## 2. Walk through the code (what to open when asked "show me")

| Stage | File | What to say |
|---|---|---|
| Entry point | `cli.py` | All commands: collect, assess, ingest, score, import-greenbone, evaluate-lab, ahp, build-site |
| Collection | `collector/__init__.py` | Runs every check; a crash in one check becomes an ERROR entry, never a missing check |
| Safety helpers | `collector/common.py` | `run_command` (no shell, timeout, fixed environment), `assert_no_secrets`, `stat_path` |
| SSH checks | `collector/ssh_checks.py` | Prefers `sshd -T` (effective config); falls back to parsing files and OpenSSH defaults |
| Other checks | `collector/kernel_checks.py`, `filesystem_checks.py`, `account_checks.py`, `logging_checks.py`, `package_checks.py` | Each returns facts only, never a verdict |
| Policy | `policies/compliance.rego`, `policies/compliance_hardening.rego` | All pass/fail logic lives here; same decision order for every check |
| OPA call | `policy_engine/opa_runner.py` | Runs `opa eval`; if OPA fails, the run is stored as FAILED, never as compliant |
| Pipeline | `assessment/pipeline.py` | evidence → OPA → store (one transaction) → drift detection → score |
| Drift | `drift/drift_detector.py` | Normalises evidence (drops timestamps, sorts lists, strips line numbers) so only real changes count |
| Vulnerabilities | `vulnerability/greenbone_importer.py`, `threat_intel.py` | Safe XML parsing, de-duplication; KEV/EPSS/NVD from local files |
| Risk | `risk/risk_score.py`, `risk_explanation.py` | Components, missing-data bounds, explanations with evidence references |
| Frameworks | `core/frameworks.py`, `config/control_mappings.json` | A CIS/NIST/ISO control passes only if every mapped check passes |
| Weights | `risk/ahp.py` | Expert weights by AHP with a consistency check |
| Lab | `lab/campaign.py`, `lab/misconfig.py` | Scheduled fault injection and the ground-truth log |
| Evaluation | `evaluation/real_eval.py`, `expert_ranking.py` | Precision, recall, latency; agreement with experts |
| Dashboard | `app.py`, `dashboard/export.py` | Read-only database connection; static site for GitHub Pages |

**The decision order (identical for all 25 checks)** — be able to say it without notes:
1. no evidence for the check → UNKNOWN
2. the collector failed → ERROR
3. any definite violation → NON_COMPLIANT
4. a required value could not be determined → UNKNOWN
5. otherwise → COMPLIANT

Missing evidence can never become COMPLIANT. That is the most important design rule.

---

## 3. Dataset questions

**Where does your data come from? Is it real?**
Two kinds. Primary data was collected in my own lab: three Ubuntu 24.04 VMs assessed every 15 minutes over
several days, with scheduled, logged misconfigurations and daily Greenbone scans. Secondary data is public:
the CISA KEV catalogue, FIRST EPSS scores, and CIS/NIST identifiers from the ComplianceAsCode project.
Synthetic data exists only for unit tests and the public demo website, and it is labelled SYNTHETIC
everywhere (database column, dashboard banner).

**Why not use a public dataset?**
There is no public dataset of host security configurations over time. Organisations do not publish them,
because a server's configuration is a map for attackers. Published research on misconfiguration usually builds
its own dataset for the same reason. A controlled lab with a ground-truth log is the standard way to evaluate
configuration monitoring.

**Isn't injected data artificial?**
The faults are artificial in *timing*, but the configurations and the collection are real: real sshd, real
UFW, real file permissions, read by the same collector that would run in production. The benefit is a known
ground truth, which organic data does not have. The limitation is acknowledged in the thesis.

**How do you know your ground truth is independent?**
The campaign writes its log at the moment it changes the system, in a separate file. The framework never reads
that file; only the evaluation script compares the two afterwards.

**How many samples?** (fill in after the lab run)
Assessments: ____ · Fault episodes: ____ · Benign changes: ____ · Days: ____ · Greenbone reports: ____

---

## 4. Privacy questions

**Do you read passwords or password hashes?**
No. `/etc/shadow` is only `stat`-ed (owner, group, mode), never opened. From `/etc/passwd` only the account
name, UID, GID and whether the password field is `x` are used, and the field itself is never stored.
`assert_no_secrets` in `collector/common.py` rejects any evidence that looks like a password hash or a private
key before it can be stored. Show `tests/test_hardening.py::test_accounts_uid0_and_unshadowed_without_storing_hash`.

**Where is the data stored? Does it leave the machine?**
In a local SQLite file. No cloud service, no external API during assessment. Threat-intelligence feeds are
downloaded once and imported from files, so scoring never sends host data anywhere.

**What about personal data such as usernames?**
Only names of accounts that *violate* a control are recorded (for example a second UID 0 account), because the
administrator needs them to fix the problem. The public website contains only synthetic data.

**Who can see the dashboard?**
It runs locally. The database is opened read-only by the dashboard. Publishing a real host's results would
reveal its weaknesses, so the README says to publish synthetic data only.

---

## 5. Security of the tool itself

**Could the collector damage the system?**
It only reads. Commands are fixed argument lists run without a shell, with a timeout, a minimal environment and
no input. `apt-get -s` is a simulation that changes nothing. Files are read with a 1 MB size limit.

**What if someone uploads a malicious Greenbone report?**
XML is parsed with `defusedxml`, which blocks external entities and "billion laughs" expansion; files over
100 MB are refused; a report already imported (same hash or report id) is refused. See `tests/test_greenbone_importer.py`.

**SQL injection?**
Every query uses `?` placeholders. Table names are never taken from user input.

**What stops the lab scripts from being run on a real server?**
Every injection checks for `/etc/rdf-lab-target` containing the asset id and requires root; otherwise it refuses.
The marker is written only by the lab hardening script.

**What if OPA is missing or crashes?**
The run is stored as FAILED with the reason, and no compliance conclusion is drawn. Show scenario 17.

---

## 6. Method questions

**Why OPA/Rego and not Python if-statements?**
Policy is separated from collection: auditors can read and test the rules on their own, rules can change without
touching collector code, and OPA is a widely used policy engine (CNCF graduated project).

**Why these 25 checks?**
They cover the main areas of the CIS Ubuntu 24.04 benchmark that can be judged automatically and read-only:
remote access, network exposure, accounts and privilege, file permissions, kernel hardening, logging/audit, time,
and patching. Together they map to 79 CIS controls, 30 NIST 800-53 base controls and 16 ISO 27001 Annex A controls.

**Explain the risk formula.**
Four components on 0–100: V vulnerabilities (worst finding plus breadth, with KEV/EPSS adjustment), C weighted
share of failing checks, D recent weakening changes, A business criticality. The weighted sum ranks servers.
It is a prioritisation aid, not a probability of being hacked.

**Where do the weights come from?**
The defaults (0.45/0.25/0.20/0.10) were the author's starting point. They are then derived from experts with
AHP: each expert compares the factors in pairs, answers that contradict themselves (consistency ratio > 0.10)
are excluded, and the accepted answers are combined by geometric mean. A sensitivity analysis shows how much
the ranking changes with other weight sets.

**What happens when data is missing?**
Missing data is never treated as zero risk. If a component is missing, the score is re-normalised over what is
available, marked PARTIAL, and lower/upper bounds are stored. If less than half of the weight has data, no
score is given at all.

**What is risk drift?**
`ΔR = R_t − R_(t−1)`, computed only between comparable scores (same model version and weights, same
available components). Each change is split into component contributions, so the explanation says, for example,
"+12.0 because SSH-001 started failing".

**Why KEV and EPSS?**
CVSS says how severe a flaw could be; KEV says it is being exploited now; EPSS estimates the chance it will be.
Prioritising exploited vulnerabilities is what CISA itself recommends.

---

## 7. Evaluation questions

**How did you evaluate detection?**
Against the ground-truth log: a fault episode counts as detected if any assessment during the fault shows its
check NON_COMPLIANT. I report recall, precision, detection latency, recovery latency, false alarms on benign
changes, the share of UNKNOWN/ERROR results, and collector run time.

**Your precision/recall is very high. Isn't that suspicious?**
The checks are deterministic rules on exact configuration values, so high detection is expected when the
evidence can be read. The interesting results are the exceptions: misses, UNKNOWNs and latency. Explain each
miss from `real_eval_episodes.csv`.

**How do you show the ranking is useful, not just different?**
A blind questionnaire: experts rank real lab states without seeing the scores. I report agreement between
experts (Kendall's W) and how close each method (proposed, CVSS-only, compliance-only) comes to the expert
consensus (Spearman ρ, Kendall τ).

**What was not evaluated?**
Organic faults in a production network, other operating systems, and large fleets.

---

## 8. Limitations and future work (say these yourself before they are asked)

* Three lab hosts, one OS (Ubuntu 24.04), injected faults.
* Weights depend on a small expert panel.
* auditd rules, IPv6 kernel parameters and full-filesystem world-writable scans are not evaluated.
* The collector runs on each host; a fleet version would need secure transport and an agent.
* Future: Windows/RHEL collectors, automatic remediation suggestions as pull requests, learning weights from
  incident data, real-time event-driven collection instead of polling.

---

## 9. Live demo script (5 minutes)

```bash
python cli.py demo                                      # SYNTHETIC demo database
RDF_DB=data/demo_synthetic.sqlite3 streamlit run app.py # dashboard
python cli.py evaluate --evidence sample_data/synthetic/evidence_root_login_violation.json
pytest -q                                               # all tests
opa test policies/ -v
```

Show: one failing check with its evidence and remediation → the drift event it caused → the risk score rising
and the explanation naming SSH-001 → the CIS/NIST/ISO panel.

---

## 10. Numbers to know (fill in after the lab run)

| | Value |
|---|---|
| Checks / CIS controls / NIST controls / ISO controls | 25 / 79 / 30 / 16 |
| Automated tests | 302 |
| Assessments in the lab dataset | |
| Fault episodes / benign changes | |
| Recall / precision | |
| Median detection latency (min) | |
| Collector run time (median ms) | |
| Experts (AHP / ranking), Kendall's W | |
| Spearman ρ: proposed / CVSS-only / compliance-only | |

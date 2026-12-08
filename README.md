# Continuous Compliance Monitoring and Risk Drift Detection Framework for Proactive Cybersecurity Governance

M.Tech Cyber Security dissertation project. A local, zero-cost framework that:

1. collects Linux (Ubuntu) security-configuration evidence, read-only;
2. evaluates 25 controls with **Open Policy Agent / Rego**, each mapped to CIS Ubuntu 24.04, NIST SP 800-53
   and ISO/IEC 27001:2022;
3. stores every assessment in **SQLite** and detects **configuration drift** between snapshots;
4. imports **Greenbone Community Edition / OpenVAS** reports (XML or CSV) and weights them with public
   threat intelligence (**CISA KEV**, **FIRST EPSS**, **NVD**);
5. computes an **explainable 0–100 risk-priority score** `R = 0.45V + 0.25C + 0.20D + 0.10A`;
6. detects and explains **risk drift** `ΔR = R_t − R_(t−1)`;
7. shows real stored results and trends in a **Streamlit** dashboard.

```
Ubuntu asset ─► collector/ (read-only, 25 checks) ─► normalized JSON evidence (schema-validated)
   ─► policy_engine/ → `opa eval` → policies/compliance.rego ─► storage/ SQLite (run + snapshot + results)
   ─► drift/ (configuration drift) ─► vulnerability/ (Greenbone import) ─► risk/ (score, risk drift,
   explanations) ─► app.py (Streamlit, read-only DB connection)
```

> **Honesty rules built into the code:** missing or failed evidence is never COMPLIANT; a missing
> vulnerability scan never becomes "zero risk"; stale data is flagged; synthetic data is labelled
> `SYNTHETIC` everywhere; risk drift is only computed between comparable scores; explanations say
> "observed alongside", never "caused by". The score is a prioritisation aid, **not** a validated
> probability of exploitation or loss.

---

## 1. Requirements

| Component | Minimum | Notes |
|---|---|---|
| Assessed asset | Ubuntu 22.04 / 24.04 VM, 1 vCPU, 1 GB RAM | Only read access needed; `sudo` gives authoritative SSH/UFW evidence |
| Framework host (can be the same VM) | Python 3.10+, 2 GB RAM, 1 GB disk | Tested here on Python 3.13 |
| OPA | single static binary (~70 MB) | v0.60+ or v1.x; tested with **v1.4.2** |
| Greenbone Community Edition | separate VM recommended | Greenbone's community docs list roughly **2 CPU / 4 GB RAM / 20 GB disk minimum, 4 CPU / 8 GB RAM / 60 GB recommended** — verify against the current docs; the feed sync alone takes a long time on first start |

A practical laptop lab: 16 GB RAM host running two VMs — `greenbone-vm` (4 vCPU, 8 GB) and the
`ubuntu-vm-01` target (2 vCPU, 2 GB) on a host-only network (e.g. 192.168.56.0/24).

## 2. Installation (Ubuntu)

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip unzip
unzip risk_drift_framework.zip && cd risk_drift_framework
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### Install OPA (documented static binary release)

```bash
curl -L -o opa https://github.com/open-policy-agent/opa/releases/download/v1.4.2/opa_linux_amd64_static
chmod 755 opa && sudo mv opa /usr/local/bin/opa
opa version
opa check --strict policies/ && opa test policies/ -v      # Rego unit tests
```
Alternatively put the binary at `./bin/opa` or set `RDF_OPA_PATH=/path/to/opa`.

## 3. Configure

* `config/asset_policy.json` — your asset(s) (`asset_id`, `hostname`, `ip_address`, `criticality`
  Low/Medium/High/Critical) and the **policy parameters** (allowed `PermitRootLogin` values, service
  denylist, file baseline, password length/classes/ageing, lockout limits, update requirements).
  Set `ip_address` to the address Greenbone scans — imported findings for other hosts are not
  attributed to the asset.
* `config/risk_model.json` — weights, normalisation constants, thresholds, model version
  (see [docs/RISK_MODEL.md](docs/RISK_MODEL.md)).

## 4. Run

```bash
python cli.py init-db                                 # creates data/rdf.sqlite3, registers assets
sudo -E .venv/bin/python cli.py assess --asset-id ubuntu-vm-01   # collect → OPA → store → drift → score
python cli.py import-greenbone --asset-id ubuntu-vm-01 --file ~/report-ubuntu.xml   # then re-scores
python cli.py score --asset-id ubuntu-vm-01           # recompute score + risk drift
python cli.py set-criticality --asset-id ubuntu-vm-01 --level Critical
streamlit run app.py                                  # http://localhost:8501
```

### Web console (same design as a GitHub Pages site)

```bash
python cli.py build-site                      # data/rdf.sqlite3 → docs/index.html
python cli.py --db data/demo_synthetic.sqlite3 build-site   # SYNTHETIC demo console
```
`docs/index.html` is one self-contained file (no server, no internet needed): Mission Control,
Compliance Monitoring, Configuration Drift, Vulnerability Intake, Risk Prioritisation, Risk Drift,
Explanations, Scenario Evaluation, Baseline Comparison, History & Data Quality — dark/light theme,
mobile layout. Edit `config/project_meta.json` (name, enrolment, guide) before building.

**Publish it free with GitHub Pages:** push the project to GitHub → repository *Settings → Pages* →
*Source: Deploy from a branch* → branch `main`, folder `/docs` → Save. After a minute the console is live at
`https://<username>.github.io/<repo>/`. Re-run `build-site` and push again whenever you want to refresh it.
Publish only SYNTHETIC demo data or data you are allowed to share — a real host database reveals that host's
security configuration.

The Streamlit app (`streamlit run app.py`) uses the same colour theme (`.streamlit/config.toml`).

Other commands:

| Command | Purpose |
|---|---|
| `python cli.py collect --asset-id ID --out evidence.json` | Collect evidence only (inspect it before storing) |
| `python cli.py evaluate --evidence evidence.json` | Evaluate an evidence file with OPA, print statuses |
| `python cli.py assess --asset-id ID --evidence evidence.json` | Store a previously collected evidence file |
| `python cli.py demo` | Build the **SYNTHETIC** demo DB `data/demo_synthetic.sqlite3`; view with `RDF_DB=data/demo_synthetic.sqlite3 streamlit run app.py` |
| `python cli.py evaluate-scenarios` | Run the 17 reproducible evaluation scenarios → `evaluation/results/` |
| `python cli.py evaluate-baselines` | CVSS-only vs compliance-only vs proposed on a synthetic portfolio |
| `python cli.py fetch-intel` / `import-intel --kind kev\|epss\|nvd --file F` | Download or import CISA KEV, FIRST EPSS, NVD CVSS |
| `python cli.py ingest --data-dir lab_data` | Replay lab evidence and Greenbone reports in time order |
| `python cli.py evaluate-lab --truth-dir lab_data/truth` | Precision, recall and latency against the lab ground truth |
| `python cli.py ahp --responses F [--apply]` | Component weights from expert pairwise comparisons (AHP) |
| `python cli.py expert-build` / `expert-analyze` | Blind expert ranking questionnaire and its analysis |

Continuous monitoring: schedule the assessment, e.g. root's crontab
`0 */6 * * * cd /opt/risk_drift_framework && .venv/bin/python cli.py assess --asset-id ubuntu-vm-01 >> data/assess.log 2>&1`.

Running without root works, but `sshd -T` and `ufw status` are unavailable: the collector falls back to
configuration files, records a limitation, and anything it cannot establish becomes UNKNOWN.

## 5. The 25 checks

| Area | Checks |
|---|---|
| SSH | SSH-001 root login · SSH-002 password auth · SSH-003 session hardening (MaxAuthTries, empty passwords, X11, timeouts) · SSH-004 config file permissions |
| Network | FW-001 UFW default-deny · SVC-001 prohibited services · KRN-001 kernel network parameters |
| Accounts | ACC-001 single UID 0, shadowed passwords · PWD-001 password quality/ageing · LOCK-001 lockout · SUDO-001 sudo accountability · USR-001 umask and idle timeout |
| Files | FILE-001 account database permissions · FILE-002 sticky bit on temp dirs · CRON-001 cron permissions · FS-001 /tmp and /dev/shm mount options · FS-002 unused filesystem modules |
| System | KRN-002 ASLR, ptrace, core dumps · MAC-001 AppArmor · BAN-001 login banners |
| Accountability | AUD-001 auditd · LOG-001 persistent logging · TIME-001 time sync |
| Patching | UPD-001 automatic security updates · PKG-001 no pending security updates |

Purpose, remediation text and severities live in `core/catalog.py`; evidence, limitations and the full
CIS / NIST / ISO mapping table are in [docs/CHECKS.md](docs/CHECKS.md). The web console and the Streamlit app
show a compliance percentage per framework. Statuses: **COMPLIANT, NON_COMPLIANT, UNKNOWN** (evidence missing or
inconclusive), **ERROR** (collector failed). A stock Ubuntu install is normally NON_COMPLIANT on
PWD-001, LOCK-001 and often UPD-001/FW-001 — that is expected.

## 6. Real lab dataset

[lab/README.md](lab/README.md) builds the evaluation dataset: three hardened Ubuntu 24.04 VMs (Vagrant),
collection every 15 minutes, a seeded campaign of 23 reversible misconfigurations with a ground-truth log,
daily Greenbone scans, and the commands that turn it into precision / recall / latency tables.

## 7. Greenbone / OpenVAS

See [docs/GREENBONE.md](docs/GREENBONE.md): installation (Greenbone Community Containers), creating an
**authorized** scan of your own lab VM, exporting the report as **XML** (preferred) or **CSV Results**,
and importing. The importer never starts scans and never calls an API; it parses exported files with
`defusedxml`, de-duplicates by (NVT OID, host, port), keeps missing CVSS as NULL, marks false positives,
refuses duplicate files/report ids, and rejects malformed or unsafe XML.

## 8. Tests

```bash
pytest -q                     # 302 tests; OPA-dependent ones are skipped if opa is missing
opa test policies/ -v         # Rego unit tests
python cli.py evaluate-scenarios
```

Suites: `test_collector.py` (fixture filesystems + fake command runner, no host changes),
`test_policies.py` (real `opa eval`, every check × all four statuses), `test_drift.py`, `test_risk.py`,
`test_database.py`, `test_greenbone_importer.py`, `test_integration.py` (scenarios, CLI, every dashboard
page via Streamlit `AppTest`).

## 9. Project layout

```
app.py                     Streamlit dashboard (9 pages, read-only DB connection)
cli.py                     command-line interface
config/                    asset_policy.json, risk_model.json
core/                      config loading/validation, check catalogue, time helpers
collector/                 common.py (safe subprocess, parsers, secret guard) + 7 check modules,
                           evidence_schema.json, collect_evidence()
policies/                  compliance.rego (+ compliance_test.rego)
policy_engine/opa_runner.py  `opa eval` integration
assessment/pipeline.py     evidence → OPA → SQLite → drift (→ score)
drift/drift_detector.py    normalization, drift classification
vulnerability/greenbone_importer.py
risk/                      risk_score.py, risk_explanation.py (risk drift), prioritization.py
storage/                   schema.sql, database.py
evaluation/                synthetic.py (fixtures), scenarios.py, baselines.py, demo.py, results/
sample_data/               synthetic/ fixtures, threat_intel/ (CISA KEV snapshot), one real container collection
lab/                       Vagrantfile, hardening + cron provisioning, misconfiguration campaign, Greenbone export
tools/                     build_control_mappings.py (CIS/NIST mapping from ComplianceAsCode)
docs/                      CHECKS, RISK_MODEL, GREENBONE, EVALUATION, ACCEPTANCE_CHECKLIST
tests/
```

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `OPA binary not found` and run FAILED | Install OPA (§2) or `export RDF_OPA_PATH=...`. Runs are stored as FAILED, never as compliant. |
| SSH checks say "Effective config not verified" | Run the assessment with `sudo -E`; `sshd -T` needs root to load host keys. |
| FW-001 PARTIAL / config_files | `ufw status` needs root; the fallback reads configuration, not live rules. |
| SVC-001 UNKNOWN in a container | systemd is not PID 1 (`System has not been booted with systemd`); assess a real VM. |
| `Import failed: ... already imported` | Same file hash or same Greenbone report id — by design. Export a new report after a new scan. |
| `CSV is not a Greenbone 'CSV Results' export` | Choose the "CSV Results" report format, or prefer XML. |
| Findings skipped "for other hosts" | Set the asset's `ip_address`/`hostname` to the scanned address, or use `--no-host-filter`. |
| Score PARTIAL with wide bounds | A component is missing or stale (no/old scan, undetermined checks) — see warnings. |
| Risk drift NOT_COMPARABLE / new BASELINE | Model version, weights or available components changed; deltas are only computed between comparable scores. |
| Dashboard empty | Point it at the right DB (`RDF_DB=...` or the sidebar field). |
| `database is locked` | Another writer is running (cron + manual). SQLite waits 10 s; retry. |

## 11. Verification status

Verified in the development environment (Ubuntu 24.04 container, Python 3.13, OPA 1.4.2):
* `pytest`: **302 passed** with OPA; 131 passed / 171 skipped without OPA.
* `opa check --strict` and `opa test policies/`: all Rego tests pass.
* 17/17 synthetic evaluation scenarios pass.
* The collector runs on a real Linux system and gives sensible results for all 25 checks; checks that need
  systemd, sshd or UFW report UNKNOWN/ERROR there, never COMPLIANT.
* The misconfiguration engine was run for real on that system: injected faults were detected on the
  target check only, and reverting restored the original state.
* The web console renders without script errors on desktop and mobile widths.

Still to be done in the lab (see [lab/README.md](lab/README.md)): the multi-day run on full Ubuntu VMs with
systemd, OpenSSH and UFW; a real Greenbone export; EPSS download; expert answers for AHP and the ranking study.
Report only results you have reproduced yourself.

See [docs/ACCEPTANCE_CHECKLIST.md](docs/ACCEPTANCE_CHECKLIST.md) and [docs/EVALUATION.md](docs/EVALUATION.md).

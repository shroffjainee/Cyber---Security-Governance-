# Evaluation lab — how the real dataset is produced

This folder turns a laptop into a small, controlled test environment and
produces the dataset used in the evaluation chapter:

* **3 Ubuntu 24.04 VMs** (`lab-web` Critical, `lab-db` High, `lab-dev` Medium) hardened to a
  25/25 compliant baseline (`provision/harden_baseline.sh`);
* every **15 minutes** each VM runs the framework's read-only collector;
* a seeded **misconfiguration campaign** (`campaign.py`) weakens one control at a time
  (sometimes two at once, sometimes a harmless "benign" change), holds it for 1–4 h, then
  restores it — and writes every action to a **ground-truth log**;
* **Greenbone** scans the three VMs daily; reports are exported as XML;
* afterwards everything is replayed into SQLite (`cli.py ingest`) and scored against the
  ground truth (`cli.py evaluate-lab`).

The ground truth records what was *done*; the framework's database records what it
*concluded*. They are produced independently, which is what makes the evaluation valid.

> **Lab only.** The campaign deliberately weakens security. Every injection refuses to run
> unless `/etc/rdf-lab-target` exists and names the asset (written by the hardening script),
> and it must run as root. Never copy these scripts to a real server.

---

## 1. Requirements

| | Minimum |
|---|---|
| Laptop | 16 GB RAM (8 GB works without Greenbone on the same machine), 40 GB free disk, VT-x/AMD-V enabled |
| Software | VirtualBox 7.x, Vagrant 2.4+, Python 3.10+, OPA (see main README) |
| Greenbone | Greenbone Community Containers (Docker) on the laptop or another machine that can reach 192.168.56.0/24 |

## 2. Start the VMs (≈30 min the first time)

```bash
cd lab
RDF_LAB_DAYS=6 RDF_LAB_SEED=2026 vagrant up
```

Each VM is hardened, then `provision/install_lab_jobs.sh` takes a baseline collection,
creates the campaign plan in `lab_data/plans/<asset>.json` and installs two cron jobs
(collect every 15 min, campaign tick every 5 min). The campaign starts one hour after
provisioning. Check the baseline before it starts:

```bash
cd ..   # project root, on the host
python cli.py evaluate --evidence lab_data/evidence/lab-web/*-baseline.json
```

All 25 checks should be COMPLIANT. If one is not, fix the VM (or the script) **before** the
campaign starts, otherwise that control cannot be evaluated cleanly. Injections that cannot
work on a VM (for example the `udf` module not shipped with its kernel) are excluded
automatically by the preflight check and listed under `"excluded"` in the plan.

## 3. Greenbone (daily scans)

1. Install Greenbone Community Edition with the official container guide:
   <https://greenbone.github.io/docs/latest/22.4/container/> (wait for the feed sync to finish —
   the first sync takes hours).
2. In the web UI create a **Target** with hosts `192.168.56.11,192.168.56.12,192.168.56.13`,
   a **Schedule** (daily) and a **Task** "RDF lab" using "Full and fast".
3. Export finished reports into the lab folder (once a day, or at the end):
   ```bash
   pip install python-gvm
   GVM_USER=admin GVM_PASSWORD='…' python lab/greenbone/export_reports.py \
       --socket <gvmd socket> --out lab_data/greenbone
   ```
   Or download each report manually as **XML** and save it to `lab_data/greenbone/<asset>/`.

Only scan the lab VMs. Scanning networks you do not own is illegal in most countries.

## 4. Threat intelligence (once, any day)

```bash
python cli.py fetch-intel            # downloads CISA KEV + FIRST EPSS and imports them
```
If the download is blocked, fetch the two files in a browser and use
`python cli.py import-intel --kind kev|epss --file <file>`.
A CISA KEV snapshot is already included in `sample_data/threat_intel/`.

## 5. While it runs

Nothing to do. Keep the laptop on and plugged in (disable sleep). Useful commands:

```bash
vagrant ssh lab-web -c "sudo python3 /opt/rdf/lab/campaign.py status --plan /lab_data/plans/lab-web.json --state /var/lib/rdf-lab/state.json --truth /lab_data/truth/lab-web.csv"
ls lab_data/evidence/lab-web | wc -l        # grows by 4 per hour
tail lab_data/truth/lab-web.csv             # what has been injected so far
```

If the laptop sleeps, collection pauses; episodes that had no collection inside them are
reported as UNOBSERVABLE (not as misses), so a pause does not corrupt the results.

## 6. After the campaign: build the results

```bash
export RDF_ASSET_POLICY=lab/config/asset_policy.lab.json     # Windows PowerShell: $env:RDF_ASSET_POLICY="lab/config/asset_policy.lab.json"
python cli.py --db data/lab.sqlite3 init-db
python cli.py --db data/lab.sqlite3 fetch-intel
python cli.py --db data/lab.sqlite3 ingest --data-dir lab_data
python cli.py --db data/lab.sqlite3 evaluate-lab --truth-dir lab_data/truth
python cli.py --db data/lab.sqlite3 build-site
```

`evaluation/results/lab/` then contains `real_eval.md` (tables for the thesis),
`real_eval.json` and `real_eval_episodes.csv` (one row per injected fault).

Emergency undo on a VM: `sudo python3 /opt/rdf/lab/campaign.py revert-all --plan … --state … --truth …`.
Stop everything: `vagrant halt`. Delete the VMs: `vagrant destroy -f` (lab_data stays).

## 7. Describing the dataset (for the thesis)

* **Primary data**, collected by the author in a controlled lab: N assessments of 3 Ubuntu
  24.04 hosts every 15 minutes over D days, with E logged fault injections across 23
  injection types mapped to 25 controls, plus daily Greenbone vulnerability scans.
* **Ground truth**: the injection log written at the moment each change was made
  (independent of the framework under test). The campaign is reproducible from its seed.
* **Public secondary data**: CISA KEV catalogue and FIRST EPSS scores (feed versions are
  recorded in the database), CIS / NIST / ISO control identifiers via the ComplianceAsCode project.
* **Why a lab and not a public dataset**: organisations do not publish host security
  configurations — they are a map for attackers — so there is no public dataset of
  configuration snapshots over time. Controlled injection with a ground-truth log is
  the usual way to evaluate configuration monitoring.
* **Privacy**: the collector never reads `/etc/shadow` content, password hashes or private
  keys (rejected by `assert_no_secrets`); evidence stays on the lab machines; only synthetic
  data is published on the website.
* **Limitations**: three hosts, one OS, injected rather than organic faults, lab network.

Report the numbers you get, including misses and false positives. Do not edit lab_data by hand.

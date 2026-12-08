# Lab evaluation (HOST data, ground truth from lab/campaign.py)

Assets: lab-01, lab-02, lab-03, lab-04, lab-05, lab-06, lab-07, lab-08, lab-09, lab-10, lab-11, lab-12; assessments: 744; fault episodes: 133; benign changes: 24

| Metric | Value |
|---|---|
| Episode recall | 0.955 (127/133) |
| Precision (assessment level) | 0.866 |
| F1 | 0.908 |
| False-positive observations | 71 |
| Detection latency median / p95 (min) | 1.017 / 1.53 |
| Recovery latency median (min) | 0.533 |
| Benign changes without false alarm | 1.0 |
| Undetermined (UNKNOWN/ERROR) rate | 0.0 |
| Risk score rose on detection | 0.984 |
| Asset/check pairs not compliant at baseline (excluded) | 0 |
| Collector run time median / p95 (ms) | 969.65 / 1565.36 |

| Check | Episodes | Detected | Missed | Unobservable | Recall | Precision | Median latency (min) |
|---|---|---|---|---|---|---|---|
| SSH-001 | 6 | 6 | 0 | 0 | 1.0 | 1.0 | 1.025 |
| SSH-002 | 9 | 9 | 0 | 0 | 1.0 | 1.0 | 1.017 |
| FW-001 | 5 | 5 | 0 | 0 | 1.0 | 1.0 | 1.017 |
| SVC-001 | 4 | 4 | 0 | 0 | 1.0 | 1.0 | 0.767 |
| FILE-001 | 3 | 3 | 0 | 0 | 1.0 | 1.0 | 1.033 |
| PWD-001 | 9 | 9 | 0 | 0 | 1.0 | 1.0 | 1.517 |
| LOCK-001 | 6 | 6 | 0 | 0 | 1.0 | 1.0 | 1.275 |
| UPD-001 | 4 | 4 | 0 | 0 | 1.0 | 1.0 | 1.275 |
| SSH-003 | 6 | 6 | 0 | 0 | 1.0 | 1.0 | 1.033 |
| SSH-004 | 6 | 6 | 0 | 0 | 1.0 | 1.0 | 1.017 |
| AUD-001 | 8 | 8 | 0 | 0 | 1.0 | 1.0 | 1.267 |
| LOG-001 | 6 | 0 | 6 | 0 | 0.0 | None | None |
| SUDO-001 | 5 | 5 | 0 | 0 | 1.0 | 1.0 | 1.017 |
| KRN-001 | 4 | 4 | 0 | 0 | 1.0 | 0.211 | 1.017 |
| KRN-002 | 4 | 4 | 0 | 0 | 1.0 | 1.0 | 0.525 |
| FS-001 | 7 | 7 | 0 | 0 | 1.0 | 1.0 | 1.033 |
| FS-002 | 4 | 4 | 0 | 0 | 1.0 | 1.0 | 1.267 |
| CRON-001 | 6 | 6 | 0 | 0 | 1.0 | 1.0 | 1.025 |
| ACC-001 | 6 | 6 | 0 | 0 | 1.0 | 1.0 | 0.017 |
| FILE-002 | 8 | 8 | 0 | 0 | 1.0 | 1.0 | 0.767 |
| BAN-001 | 8 | 8 | 0 | 0 | 1.0 | 1.0 | 1.025 |
| TIME-001 | 5 | 5 | 0 | 0 | 1.0 | 1.0 | 0.517 |
| USR-001 | 4 | 4 | 0 | 0 | 1.0 | 1.0 | 0.767 |

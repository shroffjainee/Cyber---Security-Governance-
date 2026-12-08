# Expert questionnaire: weighting the four risk factors (AHP)

**Time needed:** about 10 minutes. **Who:** 3–5 people with security experience
(faculty, security analysts, system administrators, senior students who have
worked on security operations). Answer alone, without discussing with the others.

## What you are rating

The framework gives each server a risk-priority score from four factors:

| Code | Factor | Meaning |
|---|---|---|
| **V** | Vulnerabilities | Known software vulnerabilities found by a scanner (CVSS severity, whether actively exploited) |
| **C** | Compliance | Security configuration controls the server currently fails (SSH, firewall, permissions, logging, …) |
| **D** | Configuration drift | Recent changes that *weakened* a previously compliant configuration |
| **A** | Asset criticality | How important the server is to the organisation (Low / Medium / High / Critical) |

The question is: **when deciding which server to fix first, how much should each factor count?**

## How to answer

For each pair, decide which factor matters more for prioritisation and by how much:

| Value | Meaning |
|---|---|
| 1 | Both equally important |
| 3 | The **first** factor is moderately more important |
| 5 | The **first** is strongly more important |
| 7 | The **first** is very strongly more important |
| 9 | The **first** is extremely more important |
| 1/3, 1/5, 1/7, 1/9 | Same scale, but the **second** factor is more important |

2, 4, 6, 8 (and 1/2 … 1/8) may be used for values in between.

## The six comparisons

| # | Pair | Your value |
|---|---|---|
| 1 | **V** Vulnerabilities vs **C** Compliance | |
| 2 | **V** Vulnerabilities vs **D** Configuration drift | |
| 3 | **V** Vulnerabilities vs **A** Asset criticality | |
| 4 | **C** Compliance vs **D** Configuration drift | |
| 5 | **C** Compliance vs **A** Asset criticality | |
| 6 | **D** Configuration drift vs **A** Asset criticality | |

Example: if you think vulnerabilities matter moderately more than compliance, write **3** in row 1.
If you think criticality matters strongly more than drift, write **1/5** in row 6.

**Consistency:** try to keep your answers consistent — if V > C and C > D, then V should also be > D.
Answers that contradict themselves too much (consistency ratio above 0.10) are excluded
automatically and you may be asked to review them.

## Participant details (kept with the answers, not published by name)

* Participant code (E1, E2, …):
* Role and years of security experience:
* Date:

---

*For the researcher:* enter answers in `evaluation/ahp/responses_template.csv`
(`expert_id,pair,value`, e.g. `E1,V-C,3`), then run
`python cli.py ahp --responses evaluation/ahp/responses_template.csv --apply`.
Report every participant's consistency ratio, the group weights and how much
the ranking of assets changes compared with the author's default weights.

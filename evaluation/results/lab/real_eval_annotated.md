# Lab run: ground truth checked against evidence

| | Raw (campaign log trusted) | Corrected (evidence-checked) |
|---|---|---|
| Episode recall | 0.955 (127/133) | 1.0 (127/127) |
| False-positive observations | 71 | 0 |
| Precision | 0.866 | 1.0 |

**Ineffective injections (6):** lab-02-E011, lab-03-E005, lab-05-E003, lab-08-E009, lab-09-E011, lab-12-E006. The `logging_volatile` injection switched journald to volatile storage and stopped rsyslog, but Ubuntu's `syslog.socket` started rsyslog again, so logs stayed persistent. The stored evidence shows `rsyslog_active: true` and `persistent_logging: true` throughout, so COMPLIANT was the correct result.

**Revert side effects (77 observations):** after `ip_forwarding_on` was reverted with `sysctl -w net.ipv4.ip_forward=0`, the kernel reset `conf.all.accept_redirects` to 1. The host really was non-compliant, so the framework was right and the campaign log was wrong.

Both injections were corrected afterwards in lab/misconfig.py (stop syslog.socket; reload all sysctl files on revert). Report the raw and corrected figures together and explain the difference.

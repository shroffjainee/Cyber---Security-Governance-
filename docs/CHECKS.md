# The 25 security checks

Checks SSH-001 to UPD-001 (the original eight) are described first, then the 17 hardening checks added
in policy version 2. Every check is mapped to CIS Ubuntu 24.04, NIST SP 800-53 and ISO/IEC 27001:2022 in
`config/control_mappings.json` (see the table at the end).

Common rules
* Collection (Python, `collector/`) and evaluation (Rego, `policies/compliance.rego`) are separate.
  Collectors only gather normalized facts; all pass/fail logic is in Rego.
* Every check emits `{check_id, title, collected_at, collector_status (OK|PARTIAL|ERROR), evidence,
  sources, errors, limitations}`.
* Rego decision order: check missing → UNKNOWN; collector ERROR → ERROR; any violation →
  NON_COMPLIANT; any required value null → UNKNOWN; else COMPLIANT. A missing evidence *field* is read
  as `null` (helper `g()`), never "undefined", so it cannot silently pass.
* Commands run via `subprocess.run([...], shell=False, timeout, env LC_ALL=C)`; files are read with a
  1 MB cap. `assert_no_secrets` rejects crypt hashes, PEM private keys and forbidden keys before storage.
  `/etc/shadow` is only `stat`-ed, never read.

## SSH-001 — SSH root login disabled
*Purpose:* force named accounts and auditable privilege escalation.
*Evidence:* `sshd -T` (authoritative, needs root). Fallback parser follows `Include` globs in order
(relative paths resolve under /etc/ssh, loop/depth guarded); for these keywords sshd keeps the **first**
value read; unset → OpenSSH default `prohibit-password`. Directives inside `Match` blocks are reported in
`match_overrides` (`value@file`).
*Normalized output:* `sshd_installed, method, config_files, permit_root_login, value_origin, match_overrides`.
*Expected:* value ∈ `ssh_allowed_permit_root_login` (default `["no"]`), no Match override allowing root.
*openssh-server absent:* COMPLIANT if `ssh_absent_is_compliant` (no exposure, positively verified via
dpkg/binary), else UNKNOWN. Unknown install state + no config → ERROR.
*Limitations:* Match criteria are not evaluated by the fallback parser; `sshd -T` without `-C` shows the
global configuration.
*Remediation:* `PermitRootLogin no`, `sudo sshd -t && sudo systemctl reload ssh`.

## SSH-002 — Password authentication
Same evidence path. `KbdInteractiveAuthentication` (alias `ChallengeResponseAuthentication`) is also
required to be `no` because with PAM it can still accept passwords. Policy switch
`ssh_password_authentication_allowed: true` documents an exception. Ubuntu cloud images ship
`/etc/ssh/sshd_config.d/50-cloud-init.conf` with `PasswordAuthentication yes`, which wins because it is
included before the main-file setting — the parser reproduces this.

## FW-001 — UFW active with default-deny inbound
Runtime: `ufw status verbose` (Status / Default lines, rule table). Fallback (non-root): `ENABLED` in
`/etc/ufw/ufw.conf`, `DEFAULT_INPUT_POLICY` in `/etc/default/ufw` (DROP→deny, REJECT→reject,
ACCEPT→allow) and `systemctl is-active ufw`; flagged as configured-not-runtime. UFW not installed →
NON_COMPLIANT ("no supported host firewall"). Hosts using raw nftables or a perimeter firewall must be
handled as a documented policy exception (limitation).

## SVC-001 — Prohibited services
Running/listening and enabled **service and socket** units (suffix stripped, so `cups.socket` → `cups`).
NON_COMPLIANT if any name is in `services_denylist`; with `services_allowlist_mode` any running unit not
in `services_allowlist` also fails. If either list cannot be obtained (no systemd) → UNKNOWN unless a
prohibited unit was already seen. Processes started outside systemd are not detected.

## FILE-001 — Account database files
`os.stat` (no content read) of /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow and any path in
`file_baseline`. Baseline (Ubuntu defaults): passwd/group `root:root 0644`; shadow/gshadow
`root:shadow 0640` (root:root also accepted). A mode is a violation if it has any bit outside `max_mode`
(`bits.and(mode, 0o7777 - max) != 0`), so stricter modes (0600) pass. Unresolvable owner/group →
UNKNOWN; missing file → NON_COMPLIANT.

## PWD-001 — Password quality and ageing
Effective pwquality values: libpwquality defaults (minlen 8, minclass 0, credits 0) → pwquality.conf
→ pwquality.conf.d/*.conf → module arguments in common-password (highest). `pam_cracklib` recognised.
Effective classes = max(minclass, number of negative credits). Ageing from /etc/login.defs; note it
applies to accounts created afterwards (use `chage -l` for existing accounts — limitation).

## LOCK-001 — Account lockout (pam_faillock)
Requires `pam_faillock.so preauth` and `authfail` in common-auth and `pam_faillock.so` in
common-account. Values: defaults (deny 3, unlock_time 600, fail_interval 900) → faillock.conf → module
arguments. Policy: 1 ≤ deny ≤ `lockout_max_deny`; `unlock_time` 0 (admin unlock) or ≥
`lockout_min_unlock_time`. Ubuntu does not enable faillock by default. Only the common-* stacks are
inspected (service-specific PAM files may differ — limitation). **Test lockout changes in a second root
session before logging out.**

## UPD-001 — Automatic security updates
`dpkg-query` for unattended-upgrades; `apt-config dump` (APT's merged view) or, failing that, parsing
apt.conf.d files in lexical order (later scalars win, comments stripped); allowed origins/origin
patterns must include a `-security` pocket; `apt-daily-upgrade.timer` enabled (and `apt-daily.timer`
recorded). `APT::Periodic::Enable "0"` is a violation.

## Effective-configuration limitations (summary)
1. Without root, SSH and UFW results come from configuration files, not the running daemons.
2. sshd Match blocks are reported, not evaluated.
3. PAM: only common-auth/account/password are read; `@include` chains into other files are not followed.
4. login.defs ageing ≠ ageing of existing accounts.
5. Only UFW is supported as the firewall tool.

## Hardening checks added in policy version 2

All 17 are evaluated by one generic Rego evaluator (`policies/compliance_hardening.rego`): each check is a small table of
requirements `{field, comparison, required value}`. The decision order is the same as for the first eight checks.

### SSH-003 — SSH session hardening (auth tries, empty passwords, X11, timeouts)
*Purpose:* Limit guessing per connection, refuse empty passwords, avoid X11 tunnelling and drop idle or half-open sessions.  
*Evidence:* sshd -T, /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/*.conf  
*Expected:* MaxAuthTries <= ssh_max_auth_tries, PermitEmptyPasswords no, X11Forwarding no, 1 <= LoginGraceTime <= ssh_max_login_grace_time, 1 <= ClientAliveInterval <= ssh_max_client_alive_interval  
*Notes:* Same evidence path as SSH-001 (sshd -T, else config parse with OpenSSH defaults). Match-block overrides make the result UNKNOWN rather than guessing.  
*CIS Ubuntu 24.04:* 5.1.7, 5.1.13, 5.1.16, 5.1.19  
*Remediation:* Set MaxAuthTries 4, PermitEmptyPasswords no, X11Forwarding no, LoginGraceTime 60 and ClientAliveInterval 300 in sshd_config (Ubuntu ships X11Forwarding yes); validate with 'sudo sshd -t' and reload ssh.

### SSH-004 — sshd configuration file permissions
*Purpose:* Stop non-root users from reading or changing how the SSH server authenticates people.  
*Evidence:* os.stat() of /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf  
*Expected:* Every sshd config file owned by root:root with mode 0600 or stricter  
*Notes:* os.stat of sshd_config and every sshd_config.d/*.conf. Mode bits outside 0600, or non-root owner/group, are violations.  
*CIS Ubuntu 24.04:* 5.1.1  
*Remediation:* 'sudo chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf && sudo chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf'.

### AUD-001 — Audit daemon (auditd) installed and running
*Purpose:* Record security-relevant kernel events (logins, privilege use, file changes) so incidents can be reconstructed.  
*Evidence:* dpkg-query auditd, systemctl is-enabled/is-active auditd  
*Expected:* auditd installed, enabled at boot and active  
*Notes:* Checks that auditd runs; the audit rules themselves are not evaluated (future work).  
*CIS Ubuntu 24.04:* 6.2.1.1, 6.2.1.2  
*Remediation:* 'sudo apt install auditd audispd-plugins && sudo systemctl enable --now auditd'; then add audit rules for the events you need.

### LOG-001 — System logging active and persistent
*Purpose:* Keep system logs across reboots so evidence of an attack is not lost when the machine restarts.  
*Evidence:* systemctl is-active systemd-journald / rsyslog, /etc/systemd/journald.conf(.d), /var/log/journal  
*Expected:* journald active, and logs persisted on disk (journald Storage=persistent/auto with /var/log/journal, or rsyslog active)  
*Notes:* Storage=auto counts as persistent only when /var/log/journal exists, which is how journald behaves.  
*CIS Ubuntu 24.04:* 6.1.1.1, 6.1.2.4, 6.1.3.2  
*Remediation:* Set 'Storage=persistent' in /etc/systemd/journald.conf (or keep rsyslog enabled) and 'sudo systemctl restart systemd-journald'.

### SUDO-001 — sudo configured for accountability
*Purpose:* Make every privilege escalation authenticated and traceable to a person.  
*Evidence:* /etc/sudoers, /etc/sudoers.d/*, dpkg-query sudo  
*Expected:* Defaults use_pty and Defaults logfile set; no NOPASSWD rules and no !authenticate  
*Notes:* Files in sudoers.d containing a dot or ending in ~ are skipped, as sudo itself skips them. /etc/sudoers is root-readable only, so run as root. policy_params.sudo_nopasswd_allowed lists documented exceptions (the lab uses it for the vagrant account).  
*CIS Ubuntu 24.04:* 5.2.2, 5.2.3, 5.2.4, 5.2.5  
*Remediation:* Use 'sudo visudo -f /etc/sudoers.d/01-hardening' to add 'Defaults use_pty' and 'Defaults logfile="/var/log/sudo.log"'; remove NOPASSWD and !authenticate entries.

### KRN-001 — Kernel network parameters hardened
*Purpose:* Stop the host from routing traffic or accepting forged redirects and source-routed packets, and resist SYN floods.  
*Evidence:* /proc/sys/net/ipv4/*  
*Expected:* ip_forward 0; send_redirects, accept_redirects, secure_redirects, accept_source_route 0 (all/default); rp_filter 1; tcp_syncookies 1  
*Notes:* Reads /proc/sys (running kernel), not /etc/sysctl.d. IPv4 only. kernel_ip_forward_allowed documents routers/container hosts.  
*CIS Ubuntu 24.04:* 3.3.1, 3.3.2, 3.3.5, 3.3.6, 3.3.7, 3.3.8, 3.3.10  
*Remediation:* Put the values in /etc/sysctl.d/60-net-hardening.conf and run 'sudo sysctl --system'. Leave ip_forward on only for real routers/container hosts and record the exception.

### KRN-002 — Kernel memory and process protections
*Purpose:* Make memory-corruption exploits harder (ASLR), stop processes reading each other's memory, and keep setuid programs from dumping secrets.  
*Evidence:* /proc/sys/kernel/randomize_va_space, /proc/sys/kernel/yama/ptrace_scope, /proc/sys/fs/suid_dumpable  
*Expected:* randomize_va_space 2, ptrace_scope >= 1, suid_dumpable 0  
*Notes:* Without the Yama LSM ptrace_scope is unknown, so the check is UNKNOWN, not compliant.  
*CIS Ubuntu 24.04:* 1.5.1, 1.5.2, 1.5.3  
*Remediation:* Set kernel.randomize_va_space=2, kernel.yama.ptrace_scope=1, fs.suid_dumpable=0 in /etc/sysctl.d/60-kernel-hardening.conf; 'sudo sysctl --system'.

### MAC-001 — AppArmor mandatory access control enabled
*Purpose:* Confine services to what they need, so a compromised daemon cannot freely reach the rest of the system.  
*Evidence:* /sys/module/apparmor/parameters/enabled, dpkg-query apparmor, /sys/kernel/security/apparmor/profiles (root)  
*Expected:* AppArmor installed and enabled; profiles loaded, all in enforce or complain mode  
*Notes:* The loaded-profile list needs root; without it the profile requirements are skipped (optional) and only enablement is judged.  
*CIS Ubuntu 24.04:* 1.3.1.1, 1.3.1.2, 1.3.1.3  
*Remediation:* 'sudo apt install apparmor apparmor-utils', make sure the kernel command line does not contain apparmor=0, and 'sudo systemctl enable --now apparmor'.

### FS-001 — Temporary filesystems mounted with restrictive options
*Purpose:* Stop attackers from running dropped binaries, setuid files or device files from shared temporary space.  
*Evidence:* /proc/self/mounts  
*Expected:* /tmp is a separate mount; /tmp and /dev/shm mounted nodev,nosuid,noexec  
*Notes:* Reads /proc/self/mounts (current mounts). /dev/shm options are judged only when /dev/shm is mounted.  
*CIS Ubuntu 24.04:* 1.1.2.1.1, 1.1.2.1.2, 1.1.2.1.3, 1.1.2.1.4, 1.1.2.2.2, 1.1.2.2.3, 1.1.2.2.4  
*Remediation:* 'sudo systemctl enable tmp.mount' (or an fstab tmpfs entry) with options nodev,nosuid,noexec; add the same options for /dev/shm in /etc/fstab and remount.

### FS-002 — Unused filesystem kernel modules disabled
*Purpose:* Shrink kernel attack surface: rarely used filesystem drivers have a history of exploitable bugs.  
*Evidence:* /etc/modprobe.d/*.conf, /proc/modules, /lib/modules/<kernel>/kernel/fs  
*Expected:* Each module in fs_unused_modules either not shipped or has 'install <mod> /bin/false' and a blacklist line; none loaded  
*Notes:* A module with an 'install <mod> /bin/false' rule, or not shipped with the running kernel, is not loadable. Blacklisting alone does not count, matching CIS.  
*CIS Ubuntu 24.04:* 1.1.1.1, 1.1.1.2, 1.1.1.3, 1.1.1.4, 1.1.1.5, 1.1.1.8  
*Remediation:* For each module add 'install <mod> /bin/false' and 'blacklist <mod>' to /etc/modprobe.d/cis-fs.conf; unload with 'sudo modprobe -r <mod>'.

### CRON-001 — Cron file and directory permissions
*Purpose:* Prevent unprivileged users from reading or planting scheduled jobs that run as root.  
*Evidence:* os.stat() of /etc/crontab and /etc/cron.{hourly,daily,weekly,monthly,d}  
*Expected:* Owned by root:root; /etc/crontab 0600, cron directories 0700 or stricter  
*Notes:* Not applicable when cron is not installed.  
*CIS Ubuntu 24.04:* 2.4.1.2, 2.4.1.3, 2.4.1.4, 2.4.1.5, 2.4.1.6, 2.4.1.7  
*Remediation:* 'sudo chown root:root /etc/crontab /etc/cron.*' then 'sudo chmod 600 /etc/crontab' and 'sudo chmod 700 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d'.

### ACC-001 — Root is the only privileged account; passwords shadowed
*Purpose:* A second UID 0 account is a classic backdoor; unshadowed password hashes are readable by every user.  
*Evidence:* /etc/passwd (name, uid, gid, shadow marker), /etc/group  
*Expected:* Only 'root' has UID 0; only group 'root' has GID 0; every account has 'x' in the password field  
*Notes:* Privacy: /etc/shadow is never read. From /etc/passwd only name, UID, GID and whether the password field is 'x' are used; the field value is never stored.  
*CIS Ubuntu 24.04:* 5.4.2.1, 5.4.2.2, 7.2.1  
*Remediation:* Remove or renumber extra UID 0 accounts ('sudo usermod -u <new uid> <name>'); run 'sudo pwconv' to move hashes into /etc/shadow.

### FILE-002 — Sticky bit on world-writable temporary directories
*Purpose:* Without the sticky bit any user can delete or replace other users' temporary files.  
*Evidence:* os.stat() of /tmp, /var/tmp, /dev/shm  
*Expected:* Every world-writable temporary directory has the sticky bit (mode 1777)  
*Notes:* Only /tmp, /var/tmp and /dev/shm are inspected (a full filesystem walk is too slow for a 15-minute cycle).  
*CIS Ubuntu 24.04:* 7.1.11  
*Remediation:* 'sudo chmod +t /tmp /var/tmp /dev/shm'.

### BAN-001 — Login warning banners
*Purpose:* Show a legal warning before login without telling an attacker the exact OS and kernel version.  
*Evidence:* /etc/issue, /etc/issue.net, /etc/os-release, os.stat()  
*Expected:* A banner exists; no \m \r \s \v escapes or OS name in /etc/issue(.net); files root:root 0644 or stricter  
*Notes:* Flags \m \r \s \v escapes and the OS name from /etc/os-release.  
*CIS Ubuntu 24.04:* 1.6.2, 1.6.3, 1.6.5, 1.6.6  
*Remediation:* Replace /etc/issue and /etc/issue.net with an authorised-use warning (no OS details); 'sudo chown root:root /etc/issue /etc/issue.net && sudo chmod 644 /etc/issue /etc/issue.net'.

### TIME-001 — Time synchronisation active
*Purpose:* Correct, consistent clocks are needed to correlate logs and evidence across machines.  
*Evidence:* systemctl is-active systemd-timesyncd / chrony / ntp, timedatectl show  
*Expected:* Exactly one time-synchronisation daemon active  
*Notes:* Needs systemd; in a container without systemd the collector reports ERROR.  
*CIS Ubuntu 24.04:* 2.3.1.1  
*Remediation:* Keep one daemon: 'sudo systemctl enable --now systemd-timesyncd' (or chrony) and disable the others.

### USR-001 — Default user umask and idle shell timeout
*Purpose:* New files should not be readable by everyone by default, and abandoned root shells should close on their own.  
*Evidence:* /etc/login.defs, /etc/profile, /etc/bash.bashrc, /etc/profile.d/*.sh  
*Expected:* Most permissive configured umask at least as strict as user_min_umask (027); TMOUT set and <= shell_max_tmout  
*Notes:* The most permissive umask found in login.defs and shell start-up files is used. TMOUT not set anywhere is reported as 0 (violation).  
*CIS Ubuntu 24.04:* 5.4.3.2, 5.4.3.3  
*Remediation:* Set 'UMASK 027' in /etc/login.defs and add '/etc/profile.d/60-hardening.sh' with 'umask 027' and 'readonly TMOUT=900; export TMOUT'.

### PKG-001 — No pending security updates
*Purpose:* Checks the result of patching, not only the configuration: known-fixed vulnerabilities should not stay installed.  
*Evidence:* apt-get -s upgrade (simulation), /var/lib/apt/lists/*_InRelease (age)  
*Expected:* Pending security updates <= pkg_max_pending_security (default 0)  
*Notes:* apt-get -s (simulation, changes nothing). Package lists older than pkg_max_lists_age_days are a violation; missing lists make the result UNKNOWN.  
*CIS Ubuntu 24.04:* 1.2.2.1  
*Remediation:* 'sudo apt update && sudo apt upgrade' (or wait for unattended-upgrades) and reboot if a kernel update requires it.

## Framework mapping

| Check | CIS Ubuntu 24.04 v1.0.0 | NIST SP 800-53 | ISO/IEC 27001:2022 Annex A |
|---|---|---|---|
| SSH-001 | 5.1.20 | AC-17, AC-6, CM-6, CM-7, IA-2 | A.8.2, A.8.5 |
| SSH-002 | beyond CIS | AC-17, CM-6, CM-7, IA-2, IA-5 * | A.8.5 |
| FW-001 | 4.2.1, 4.2.3, 4.2.7 | SC-7 * | A.8.20, A.8.22 |
| SVC-001 | 2.1.2, 2.1.6, 2.1.11, 2.1.16 | CM-6, CM-7, CM-7.1, IA-5 | A.8.9, A.8.19 |
| FILE-001 | 7.1.1, 7.1.3, 7.1.5, 7.1.7 | AC-6, CM-6 | A.8.3, A.8.9 |
| PWD-001 | 5.3.1.3, 5.3.2.3, 5.3.3.2.2, 5.3.3.2.3, 5.4.1.1, 5.4.1.2 | CM-6, IA-5 | A.5.17, A.8.5 |
| LOCK-001 | 5.3.2.2, 5.3.3.1.1, 5.3.3.1.2 | AC-7, CM-6 | A.8.5 |
| UPD-001 | 1.2.2.1 | CM-6, SI-2 | A.8.8, A.8.19 |
| SSH-003 | 5.1.7, 5.1.13, 5.1.16, 5.1.19 | AC-12, AC-17, AC-2, CM-6, CM-7, SC-10 | A.8.5, A.8.9 |
| SSH-004 | 5.1.1 | AC-17, AC-6, CM-6 | A.8.9 |
| AUD-001 | 6.2.1.1, 6.2.1.2 | AC-2, AC-6, AC-7, AU-10, AU-12, AU-14, AU-2, AU-3, AU-7, CM-6, SI-4 | A.8.15, A.8.16 |
| LOG-001 | 6.1.1.1, 6.1.2.4, 6.1.3.2 | AU-4, CM-6, SC-24 | A.8.15 |
| SUDO-001 | 5.2.2, 5.2.3, 5.2.4, 5.2.5 | CM-6, IA-11 | A.8.2, A.8.18 |
| KRN-001 | 3.3.1, 3.3.2, 3.3.5, 3.3.6, 3.3.7, 3.3.8, 3.3.10 | CM-6, CM-6.1, CM-7, SC-5, SC-7 | A.8.20, A.8.9 |
| KRN-002 | 1.5.1, 1.5.2, 1.5.3 | CM-6, SC-30, SC-7, SI-11 | A.8.9 |
| MAC-001 | 1.3.1.1, 1.3.1.2, 1.3.1.3 | AC-3 * | A.8.9, A.8.7 |
| FS-001 | 1.1.2.1.1, 1.1.2.1.2, 1.1.2.1.3, 1.1.2.1.4, 1.1.2.2.2, 1.1.2.2.3, 1.1.2.2.4 | AC-6, CM-6, CM-7, MP-7, SC-5 | A.8.9 |
| FS-002 | 1.1.1.1, 1.1.1.2, 1.1.1.3, 1.1.1.4, 1.1.1.5, 1.1.1.8 | CM-6, CM-7 | A.8.9, A.8.19 |
| CRON-001 | 2.4.1.2, 2.4.1.3, 2.4.1.4, 2.4.1.5, 2.4.1.6, 2.4.1.7 | AC-6, CM-6 | A.8.3, A.8.9 |
| ACC-001 | 5.4.2.1, 5.4.2.2, 7.2.1 | AC-6, CM-6, IA-2, IA-4, IA-5 | A.8.2, A.5.18 |
| FILE-002 | 7.1.11 | AC-6, CM-6 | A.8.3 |
| BAN-001 | 1.6.2, 1.6.3, 1.6.5, 1.6.6 | AC-8 | A.5.10 |
| TIME-001 | 2.3.1.1 | AU-8, CM-6 | A.8.17 |
| USR-001 | 5.4.3.2, 5.4.3.3 | AC-12, AC-2, AC-6, CM-6, SC-10 | A.8.5, A.8.9 |
| PKG-001 | 1.2.2.1 | CM-6, SI-2 | A.8.8 |

CIS IDs and NIST references come from the ComplianceAsCode project (`controls/cis_ubuntu2404.yml` and each rule's
`references.nist`), regenerated with `tools/build_control_mappings.py`. Entries marked * add NIST controls chosen by the
author where ComplianceAsCode gives none. The ISO 27001 column is the author's mapping. CIS benchmark text is not reproduced.

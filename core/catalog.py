"""Catalogue of the security checks (25 controls).

Stable IDs are used everywhere: evidence JSON, Rego results, SQLite rows,
risk weights and the dashboard.  Never renumber an ID; add a new one.
"""
from __future__ import annotations

from typing import TypedDict


class CheckInfo(TypedDict):
    check_id: str
    title: str
    purpose: str
    severity: str  # drift priority when this check newly fails
    evidence_sources: list[str]
    expected: str
    remediation: str


CHECKS: dict[str, CheckInfo] = {
    "SSH-001": {
        "check_id": "SSH-001",
        "title": "SSH root login disabled",
        "purpose": "Prevent direct remote login as root, forcing named accounts and privilege escalation that can be audited.",
        "severity": "CRITICAL",
        "evidence_sources": ["sshd -T (effective config, needs root)", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf (Include)"],
        "expected": "PermitRootLogin is one of policy_params.ssh_allowed_permit_root_login (default: no)",
        "remediation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config (before any Include that overrides it, or in a file under sshd_config.d that sorts first), run 'sudo sshd -t' and 'sudo systemctl reload ssh'.",
    },
    "SSH-002": {
        "check_id": "SSH-002",
        "title": "SSH password authentication disabled",
        "purpose": "Require key-based authentication to resist password guessing and credential stuffing.",
        "severity": "HIGH",
        "evidence_sources": ["sshd -T", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf (e.g. 50-cloud-init.conf)"],
        "expected": "PasswordAuthentication no and KbdInteractiveAuthentication no (unless policy allows passwords)",
        "remediation": "Set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no'; check /etc/ssh/sshd_config.d/50-cloud-init.conf which often re-enables passwords; validate with 'sudo sshd -T | grep -i authentication'.",
    },
    "FW-001": {
        "check_id": "FW-001",
        "title": "Host firewall (UFW) active with default-deny inbound",
        "purpose": "Restrict inbound network exposure to explicitly permitted services.",
        "severity": "CRITICAL",
        "evidence_sources": ["ufw status verbose (needs root)", "/etc/ufw/ufw.conf", "/etc/default/ufw", "systemctl is-active ufw"],
        "expected": "UFW active; default incoming policy in policy_params.firewall_allowed_default_incoming (deny/reject)",
        "remediation": "Allow required ports first (e.g. 'sudo ufw allow OpenSSH'), then 'sudo ufw default deny incoming' and 'sudo ufw enable'.",
    },
    "SVC-001": {
        "check_id": "SVC-001",
        "title": "No prohibited network services running or enabled",
        "purpose": "Reduce attack surface by removing legacy or unnecessary services.",
        "severity": "HIGH",
        "evidence_sources": ["systemctl list-units --type=service --state=running", "systemctl list-unit-files --type=service --state=enabled"],
        "expected": "No running/enabled service matches policy_params.services_denylist (and, in allowlist mode, only allowlisted services run)",
        "remediation": "Stop and disable the service ('sudo systemctl disable --now <name>') or remove its package if not required.",
    },
    "FILE-001": {
        "check_id": "FILE-001",
        "title": "Account database file permissions and ownership",
        "purpose": "Protect password hashes and account data from unauthorized reading or modification.",
        "severity": "CRITICAL",
        "evidence_sources": ["os.stat() of /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow"],
        "expected": "Owner root; group in baseline list; mode no more permissive than baseline (passwd 0644, shadow 0640)",
        "remediation": "e.g. 'sudo chown root:shadow /etc/shadow && sudo chmod 0640 /etc/shadow'; 'sudo chown root:root /etc/passwd && sudo chmod 0644 /etc/passwd'.",
    },
    "PWD-001": {
        "check_id": "PWD-001",
        "title": "Password quality and ageing requirements",
        "purpose": "Ensure local passwords meet minimum length/complexity and are rotated per policy.",
        "severity": "MEDIUM",
        "evidence_sources": ["/etc/pam.d/common-password", "/etc/security/pwquality.conf(.d)", "/etc/login.defs"],
        "expected": "pam_pwquality enabled, minlen >= password_min_length, character classes >= password_min_classes, PASS_MAX_DAYS <= password_max_days, PASS_MIN_DAYS >= password_min_days",
        "remediation": "Install libpam-pwquality, set minlen/minclass in /etc/security/pwquality.conf, set PASS_MAX_DAYS / PASS_MIN_DAYS in /etc/login.defs (applies to new accounts; use chage for existing ones).",
    },
    "LOCK-001": {
        "check_id": "LOCK-001",
        "title": "Account lockout after failed logins (pam_faillock)",
        "purpose": "Slow down online password guessing against local accounts.",
        "severity": "MEDIUM",
        "evidence_sources": ["/etc/pam.d/common-auth", "/etc/pam.d/common-account", "/etc/security/faillock.conf"],
        "expected": "pam_faillock preauth+authfail in common-auth, 1 <= deny <= lockout_max_deny, unlock_time == 0 or >= lockout_min_unlock_time",
        "remediation": "Configure pam_faillock in common-auth (preauth before pam_unix, authfail after) and common-account, set deny/unlock_time in /etc/security/faillock.conf. Test in a second root session before logging out.",
    },
    "UPD-001": {
        "check_id": "UPD-001",
        "title": "Automatic security updates enabled",
        "purpose": "Ensure security patches are applied promptly without manual intervention.",
        "severity": "HIGH",
        "evidence_sources": ["dpkg-query unattended-upgrades", "apt-config dump", "/etc/apt/apt.conf.d/*", "systemctl is-enabled/is-active apt-daily-upgrade.timer"],
        "expected": "unattended-upgrades installed; APT::Periodic::Update-Package-Lists and ::Unattended-Upgrade >= 1; security origin allowed; apt-daily-upgrade.timer enabled",
        "remediation": "'sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades'; confirm '-security' origin in 50unattended-upgrades and 'systemctl enable --now apt-daily-upgrade.timer'.",
    },
    # ------------------------------------------------------------ added in v2
    "SSH-003": {
        "check_id": "SSH-003",
        "title": "SSH session hardening (auth tries, empty passwords, X11, timeouts)",
        "purpose": "Limit guessing per connection, refuse empty passwords, avoid X11 tunnelling and drop idle or half-open sessions.",
        "severity": "HIGH",
        "evidence_sources": ["sshd -T", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"],
        "expected": "MaxAuthTries <= ssh_max_auth_tries, PermitEmptyPasswords no, X11Forwarding no, 1 <= LoginGraceTime <= ssh_max_login_grace_time, 1 <= ClientAliveInterval <= ssh_max_client_alive_interval",
        "remediation": "Set MaxAuthTries 4, PermitEmptyPasswords no, X11Forwarding no, LoginGraceTime 60 and ClientAliveInterval 300 in sshd_config (Ubuntu ships X11Forwarding yes); validate with 'sudo sshd -t' and reload ssh.",
    },
    "SSH-004": {
        "check_id": "SSH-004",
        "title": "sshd configuration file permissions",
        "purpose": "Stop non-root users from reading or changing how the SSH server authenticates people.",
        "severity": "HIGH",
        "evidence_sources": ["os.stat() of /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf"],
        "expected": "Every sshd config file owned by root:root with mode 0600 or stricter",
        "remediation": "'sudo chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf && sudo chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf'.",
    },
    "AUD-001": {
        "check_id": "AUD-001",
        "title": "Audit daemon (auditd) installed and running",
        "purpose": "Record security-relevant kernel events (logins, privilege use, file changes) so incidents can be reconstructed.",
        "severity": "HIGH",
        "evidence_sources": ["dpkg-query auditd", "systemctl is-enabled/is-active auditd"],
        "expected": "auditd installed, enabled at boot and active",
        "remediation": "'sudo apt install auditd audispd-plugins && sudo systemctl enable --now auditd'; then add audit rules for the events you need.",
    },
    "LOG-001": {
        "check_id": "LOG-001",
        "title": "System logging active and persistent",
        "purpose": "Keep system logs across reboots so evidence of an attack is not lost when the machine restarts.",
        "severity": "MEDIUM",
        "evidence_sources": ["systemctl is-active systemd-journald / rsyslog", "/etc/systemd/journald.conf(.d)", "/var/log/journal"],
        "expected": "journald active, and logs persisted on disk (journald Storage=persistent/auto with /var/log/journal, or rsyslog active)",
        "remediation": "Set 'Storage=persistent' in /etc/systemd/journald.conf (or keep rsyslog enabled) and 'sudo systemctl restart systemd-journald'.",
    },
    "SUDO-001": {
        "check_id": "SUDO-001",
        "title": "sudo configured for accountability",
        "purpose": "Make every privilege escalation authenticated and traceable to a person.",
        "severity": "HIGH",
        "evidence_sources": ["/etc/sudoers", "/etc/sudoers.d/*", "dpkg-query sudo"],
        "expected": "Defaults use_pty and Defaults logfile set; no NOPASSWD rules and no !authenticate",
        "remediation": "Use 'sudo visudo -f /etc/sudoers.d/01-hardening' to add 'Defaults use_pty' and 'Defaults logfile=\"/var/log/sudo.log\"'; remove NOPASSWD and !authenticate entries.",
    },
    "KRN-001": {
        "check_id": "KRN-001",
        "title": "Kernel network parameters hardened",
        "purpose": "Stop the host from routing traffic or accepting forged redirects and source-routed packets, and resist SYN floods.",
        "severity": "MEDIUM",
        "evidence_sources": ["/proc/sys/net/ipv4/*"],
        "expected": "ip_forward 0; send_redirects, accept_redirects, secure_redirects, accept_source_route 0 (all/default); rp_filter 1; tcp_syncookies 1",
        "remediation": "Put the values in /etc/sysctl.d/60-net-hardening.conf and run 'sudo sysctl --system'. Leave ip_forward on only for real routers/container hosts and record the exception.",
    },
    "KRN-002": {
        "check_id": "KRN-002",
        "title": "Kernel memory and process protections",
        "purpose": "Make memory-corruption exploits harder (ASLR), stop processes reading each other's memory, and keep setuid programs from dumping secrets.",
        "severity": "MEDIUM",
        "evidence_sources": ["/proc/sys/kernel/randomize_va_space", "/proc/sys/kernel/yama/ptrace_scope", "/proc/sys/fs/suid_dumpable"],
        "expected": "randomize_va_space 2, ptrace_scope >= 1, suid_dumpable 0",
        "remediation": "Set kernel.randomize_va_space=2, kernel.yama.ptrace_scope=1, fs.suid_dumpable=0 in /etc/sysctl.d/60-kernel-hardening.conf; 'sudo sysctl --system'.",
    },
    "MAC-001": {
        "check_id": "MAC-001",
        "title": "AppArmor mandatory access control enabled",
        "purpose": "Confine services to what they need, so a compromised daemon cannot freely reach the rest of the system.",
        "severity": "MEDIUM",
        "evidence_sources": ["/sys/module/apparmor/parameters/enabled", "dpkg-query apparmor", "/sys/kernel/security/apparmor/profiles (root)"],
        "expected": "AppArmor installed and enabled; profiles loaded, all in enforce or complain mode",
        "remediation": "'sudo apt install apparmor apparmor-utils', make sure the kernel command line does not contain apparmor=0, and 'sudo systemctl enable --now apparmor'.",
    },
    "FS-001": {
        "check_id": "FS-001",
        "title": "Temporary filesystems mounted with restrictive options",
        "purpose": "Stop attackers from running dropped binaries, setuid files or device files from shared temporary space.",
        "severity": "MEDIUM",
        "evidence_sources": ["/proc/self/mounts"],
        "expected": "/tmp is a separate mount; /tmp and /dev/shm mounted nodev,nosuid,noexec",
        "remediation": "'sudo systemctl enable tmp.mount' (or an fstab tmpfs entry) with options nodev,nosuid,noexec; add the same options for /dev/shm in /etc/fstab and remount.",
    },
    "FS-002": {
        "check_id": "FS-002",
        "title": "Unused filesystem kernel modules disabled",
        "purpose": "Shrink kernel attack surface: rarely used filesystem drivers have a history of exploitable bugs.",
        "severity": "LOW",
        "evidence_sources": ["/etc/modprobe.d/*.conf", "/proc/modules", "/lib/modules/<kernel>/kernel/fs"],
        "expected": "Each module in fs_unused_modules either not shipped or has 'install <mod> /bin/false' and a blacklist line; none loaded",
        "remediation": "For each module add 'install <mod> /bin/false' and 'blacklist <mod>' to /etc/modprobe.d/cis-fs.conf; unload with 'sudo modprobe -r <mod>'.",
    },
    "CRON-001": {
        "check_id": "CRON-001",
        "title": "Cron file and directory permissions",
        "purpose": "Prevent unprivileged users from reading or planting scheduled jobs that run as root.",
        "severity": "HIGH",
        "evidence_sources": ["os.stat() of /etc/crontab and /etc/cron.{hourly,daily,weekly,monthly,d}"],
        "expected": "Owned by root:root; /etc/crontab 0600, cron directories 0700 or stricter",
        "remediation": "'sudo chown root:root /etc/crontab /etc/cron.*' then 'sudo chmod 600 /etc/crontab' and 'sudo chmod 700 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d'.",
    },
    "ACC-001": {
        "check_id": "ACC-001",
        "title": "Root is the only privileged account; passwords shadowed",
        "purpose": "A second UID 0 account is a classic backdoor; unshadowed password hashes are readable by every user.",
        "severity": "CRITICAL",
        "evidence_sources": ["/etc/passwd (name, uid, gid, shadow marker)", "/etc/group"],
        "expected": "Only 'root' has UID 0; only group 'root' has GID 0; every account has 'x' in the password field",
        "remediation": "Remove or renumber extra UID 0 accounts ('sudo usermod -u <new uid> <name>'); run 'sudo pwconv' to move hashes into /etc/shadow.",
    },
    "FILE-002": {
        "check_id": "FILE-002",
        "title": "Sticky bit on world-writable temporary directories",
        "purpose": "Without the sticky bit any user can delete or replace other users' temporary files.",
        "severity": "MEDIUM",
        "evidence_sources": ["os.stat() of /tmp, /var/tmp, /dev/shm"],
        "expected": "Every world-writable temporary directory has the sticky bit (mode 1777)",
        "remediation": "'sudo chmod +t /tmp /var/tmp /dev/shm'.",
    },
    "BAN-001": {
        "check_id": "BAN-001",
        "title": "Login warning banners",
        "purpose": "Show a legal warning before login without telling an attacker the exact OS and kernel version.",
        "severity": "LOW",
        "evidence_sources": ["/etc/issue", "/etc/issue.net", "/etc/os-release", "os.stat()"],
        "expected": "A banner exists; no \\m \\r \\s \\v escapes or OS name in /etc/issue(.net); files root:root 0644 or stricter",
        "remediation": "Replace /etc/issue and /etc/issue.net with an authorised-use warning (no OS details); 'sudo chown root:root /etc/issue /etc/issue.net && sudo chmod 644 /etc/issue /etc/issue.net'.",
    },
    "TIME-001": {
        "check_id": "TIME-001",
        "title": "Time synchronisation active",
        "purpose": "Correct, consistent clocks are needed to correlate logs and evidence across machines.",
        "severity": "LOW",
        "evidence_sources": ["systemctl is-active systemd-timesyncd / chrony / ntp", "timedatectl show"],
        "expected": "Exactly one time-synchronisation daemon active",
        "remediation": "Keep one daemon: 'sudo systemctl enable --now systemd-timesyncd' (or chrony) and disable the others.",
    },
    "USR-001": {
        "check_id": "USR-001",
        "title": "Default user umask and idle shell timeout",
        "purpose": "New files should not be readable by everyone by default, and abandoned root shells should close on their own.",
        "severity": "LOW",
        "evidence_sources": ["/etc/login.defs", "/etc/profile", "/etc/bash.bashrc", "/etc/profile.d/*.sh"],
        "expected": "Most permissive configured umask at least as strict as user_min_umask (027); TMOUT set and <= shell_max_tmout",
        "remediation": "Set 'UMASK 027' in /etc/login.defs and add '/etc/profile.d/60-hardening.sh' with 'umask 027' and 'readonly TMOUT=900; export TMOUT'.",
    },
    "PKG-001": {
        "check_id": "PKG-001",
        "title": "No pending security updates",
        "purpose": "Checks the result of patching, not only the configuration: known-fixed vulnerabilities should not stay installed.",
        "severity": "HIGH",
        "evidence_sources": ["apt-get -s upgrade (simulation)", "/var/lib/apt/lists/*_InRelease (age)"],
        "expected": "Pending security updates <= pkg_max_pending_security (default 0)",
        "remediation": "'sudo apt update && sudo apt upgrade' (or wait for unattended-upgrades) and reboot if a kernel update requires it.",
    },
}

CHECK_IDS: tuple[str, ...] = tuple(CHECKS)
STATUSES = ("COMPLIANT", "NON_COMPLIANT", "UNKNOWN", "ERROR")

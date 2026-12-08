#!/usr/bin/env bash
# Bring a fresh Ubuntu 24.04 LAB VM to a fully compliant baseline for all 25
# checks, so that every later NON_COMPLIANT result can be traced to a logged
# injection.  LAB USE ONLY — it changes SSH, PAM, firewall and mount settings.
#
#   sudo bash harden_baseline.sh <asset-id>
#
# Safe for Vagrant: SSH stays key-based on port 22 (allowed through UFW), and
# the vagrant user's NOPASSWD sudo rule is kept as a documented lab exception
# (policy_params.sudo_nopasswd_allowed in lab/config/asset_policy.lab.json).
set -uo pipefail
# Keep going if one step fails: the baseline check afterwards shows exactly
# which controls are not compliant, and those are left out of the campaign.
FAILED=0
trap 'echo "[harden] FAILED (line $LINENO): $BASH_COMMAND" >&2; FAILED=$((FAILED+1))' ERR
ASSET_ID="${1:?usage: harden_baseline.sh <asset-id>}"
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
. /etc/os-release
[ "${ID}" = "ubuntu" ] || { echo "Ubuntu only"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
log() { echo "[harden] $*"; }

log "packages"
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confold upgrade
apt-get -y -q install openssh-server ufw libpam-pwquality unattended-upgrades auditd audispd-plugins \
  apparmor apparmor-utils rsyslog cron sudo systemd-timesyncd python3 python3-jsonschema python3-defusedxml vsftpd
systemctl disable --now vsftpd            # installed but off: SVC-001 injection starts it
systemctl disable --now chrony 2>/dev/null || true

log "SSH-001..004"
cat > /etc/ssh/sshd_config.d/01-rdf-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
EOF
chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf
chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf
mkdir -p /run/sshd && chmod 755 /run/sshd   # socket-activated sshd creates it only on first connection
sshd -t
systemctl reload-or-restart ssh 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || true

log "FW-001"
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw --force enable

log "PWD-001"
mkdir -p /etc/security/pwquality.conf.d
printf 'minlen = 14\nminclass = 3\n' > /etc/security/pwquality.conf.d/01-rdf.conf
pam-auth-update --enable pwquality --force
sed -ri 's/^\s*PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS\t365/; s/^\s*PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS\t1/' /etc/login.defs

log "LOCK-001 (pam_faillock via pam-auth-update profiles)"
cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
EOF
cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
pam-auth-update --enable faillock faillock_notify --force
printf 'deny = 5\nunlock_time = 900\n' > /etc/security/faillock.conf

log "UPD-001 / PKG-001"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer

log "AUD-001 / LOG-001 / TIME-001"
systemctl enable --now auditd
mkdir -p /etc/systemd/journald.conf.d /var/log/journal
printf '[Journal]\nStorage=persistent\n' > /etc/systemd/journald.conf.d/01-rdf.conf
systemctl restart systemd-journald
systemctl enable --now rsyslog systemd-timesyncd

log "SUDO-001"
cat > /etc/sudoers.d/01-rdf <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
EOF
chmod 440 /etc/sudoers.d/01-rdf
# cloud-init grants the unused 'ubuntu' account passwordless sudo on cloud images
[ -f /etc/sudoers.d/90-cloud-init-users ] && sed -i 's/^\([^#].*NOPASSWD.*\)$/# disabled by RDF lab: \1/' /etc/sudoers.d/90-cloud-init-users
visudo -c
id labuser >/dev/null 2>&1 || useradd -m -s /bin/bash labuser    # referenced by the sudo injection

log "KRN-001 / KRN-002"
# Docker turns IP forwarding back on whenever it starts; lab hosts do not need it.
systemctl disable --now docker.socket docker.service containerd.service 2>/dev/null || true
cat > /etc/sysctl.d/99-zz-rdf-hardening.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
EOF
sysctl --system >/dev/null

log "MAC-001"
systemctl enable --now apparmor

log "FS-002"
: > /etc/modprobe.d/rdf-cis-fs.conf
for m in cramfs freevxfs hfs hfsplus jffs2 udf; do
  printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" >> /etc/modprobe.d/rdf-cis-fs.conf
  modprobe -r "$m" 2>/dev/null || true
done

log "CRON-001"
chown root:root /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
chmod 600 /etc/crontab
chmod 700 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d

log "FILE-002"
chmod 1777 /tmp /var/tmp

log "BAN-001"
for f in /etc/issue /etc/issue.net; do
  echo "Authorised use only. All activity may be monitored and reported." > "$f"
  chown root:root "$f"; chmod 644 "$f"
done

log "USR-001"
sed -ri 's/^\s*UMASK\s+.*/UMASK\t\t027/' /etc/login.defs
printf 'umask 027\nreadonly TMOUT=900\nexport TMOUT\n' > /etc/profile.d/60-rdf-hardening.sh

log "FS-001 (last: noexec /tmp)"
grep -qE '^\S+\s+/tmp\s' /etc/fstab || echo 'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=512M 0 0' >> /etc/fstab
grep -qE '^\S+\s+/dev/shm\s' /etc/fstab || echo 'tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' >> /etc/fstab
systemctl daemon-reload
mountpoint -q /tmp || mount /tmp
mount -o remount /tmp
mount -o remount /dev/shm
chmod 1777 /tmp

log "lab marker"
echo "${ASSET_ID}" > /etc/rdf-lab-target
chmod 644 /etc/rdf-lab-target
log "steps failed: ${FAILED}"
log "done: ${ASSET_ID} hardened (run 'python3 cli.py collect' to confirm 25/25 COMPLIANT)"

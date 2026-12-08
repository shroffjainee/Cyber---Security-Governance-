"""Reversible misconfigurations for the evaluation lab.

!! LAB USE ONLY !!  These actions deliberately weaken a machine.  They refuse
to run unless the target carries the lab marker file /etc/rdf-lab-target
(created by lab/provision/harden_baseline.sh) whose content equals the asset
id, so they cannot be pointed at a real server by accident.

Each injection weakens exactly one control and knows how to undo itself.
Before changing a file the original is copied to /var/lib/rdf-lab/backup/,
so a revert restores the exact previous content and mode.

Every apply/revert is appended to the ground-truth log by lab/campaign.py;
that log is what the framework's detections are later scored against.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

LAB_MARKER = "/etc/rdf-lab-target"
BACKUP_DIR = "/var/lib/rdf-lab/backup"


class LabGuardError(RuntimeError):
    pass


@dataclass
class Host:
    """Where actions are applied. root != '/' is used by the tests (fixture tree, no commands)."""
    root: str = "/"
    dry_run: bool = False
    log: list[str] = field(default_factory=list)
    run_commands: bool = True

    def p(self, path: str) -> Path:
        return Path(path) if self.root == "/" else Path(self.root) / path.lstrip("/")

    def sh(self, *args: str, check: bool = True) -> None:
        self.log.append("$ " + " ".join(args))
        if self.dry_run or not self.run_commands:
            return
        subprocess.run(list(args), check=check, timeout=120, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # ------------------------------------------------------------ file ops
    def backup(self, path: str) -> None:
        src = self.p(path)
        dst = self.p(BACKUP_DIR + path)
        if dst.exists() or not src.exists():
            return
        self.log.append(f"backup {path}")
        if not self.dry_run:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    def restore(self, path: str) -> None:
        bak = self.p(BACKUP_DIR + path)
        self.log.append(f"restore {path}")
        if self.dry_run:
            return
        if bak.exists():
            shutil.copy2(bak, self.p(path))
            bak.unlink()

    def write(self, path: str, text: str, mode: int = 0o644) -> None:
        self.log.append(f"write {path}")
        if self.dry_run:
            return
        f = self.p(path)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        os.chmod(f, mode)

    def remove(self, path: str) -> None:
        self.log.append(f"remove {path}")
        if not self.dry_run and self.p(path).exists():
            self.p(path).unlink()

    def chmod(self, path: str, mode: int) -> None:
        self.log.append(f"chmod {mode:o} {path}")
        if not self.dry_run:
            os.chmod(self.p(path), mode)

    def mode(self, path: str) -> int:
        return stat.S_IMODE(os.stat(self.p(path)).st_mode)

    def remember_mode(self, path: str) -> None:
        self.write(f"{BACKUP_DIR}/modes{path}.mode", format(self.mode(path), "o"), 0o600)

    def restore_mode(self, path: str) -> None:
        saved = self.p(f"{BACKUP_DIR}/modes{path}.mode")
        if saved.exists() or self.dry_run:
            mode = int(saved.read_text(), 8) if saved.exists() else 0
            self.chmod(path, mode)
            self.remove(f"{BACKUP_DIR}/modes{path}.mode")

    def drop_account_lines(self, name: str) -> None:
        """Remove one account from passwd/shadow/group/gshadow (userdel refuses for a duplicate UID 0)."""
        for f in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"):
            path = self.p(f)
            self.log.append(f"drop {name} from {f}")
            if self.dry_run or not path.exists():
                continue
            st = os.stat(path)
            lines = [ln for ln in path.read_text().splitlines(keepends=True) if ln.split(":", 1)[0] != name]
            path.write_text("".join(lines))
            os.chown(path, st.st_uid, st.st_gid) if os.geteuid() == 0 else None
            os.chmod(path, stat.S_IMODE(st.st_mode))


def _always(h: Host) -> tuple[bool, str]:
    return True, ""


@dataclass(frozen=True)
class Injection:
    injection_id: str
    check_id: str
    description: str
    apply: Callable[[Host], None]
    revert: Callable[[Host], None]
    supported: Callable[[Host], tuple[bool, str]] = _always


def _sshd_reload(h: Host) -> None:
    h.sh("systemctl", "reload", "ssh", check=False)


def _sshd_dropin(name: str, text: str) -> tuple[Callable[[Host], None], Callable[[Host], None]]:
    path = f"/etc/ssh/sshd_config.d/00-lab-{name}.conf"

    def apply(h: Host) -> None:
        h.write(path, text, 0o600)
        _sshd_reload(h)

    def revert(h: Host) -> None:
        h.remove(path)
        _sshd_reload(h)
    return apply, revert


def _file_swap(path: str, text: str, mode: int = 0o644) -> tuple[Callable[[Host], None], Callable[[Host], None]]:
    def apply(h: Host) -> None:
        h.backup(path)
        h.write(path, text, mode)

    def revert(h: Host) -> None:
        if h.p(BACKUP_DIR + path).exists() or h.dry_run:
            h.restore(path)
        else:
            h.remove(path)
    return apply, revert


def _dropin(path: str, text: str, mode: int = 0o644, after: tuple[str, ...] = ()) -> tuple[Callable[[Host], None], Callable[[Host], None]]:
    def apply(h: Host) -> None:
        h.write(path, text, mode)
        if after:
            h.sh(*after, check=False)

    def revert(h: Host) -> None:
        h.remove(path)
        if after:
            h.sh(*after, check=False)
    return apply, revert


def _perm(path: str, weak: int) -> tuple[Callable[[Host], None], Callable[[Host], None]]:
    def apply(h: Host) -> None:
        h.remember_mode(path)
        h.chmod(path, weak)

    def revert(h: Host) -> None:
        h.restore_mode(path)
    return apply, revert


def _cmds(apply_cmds: list[tuple[str, ...]], revert_cmds: list[tuple[str, ...]]) -> tuple[Callable[[Host], None], Callable[[Host], None]]:
    def apply(h: Host) -> None:
        for c in apply_cmds:
            h.sh(*c, check=False)

    def revert(h: Host) -> None:
        for c in revert_cmds:
            h.sh(*c, check=False)
    return apply, revert


def _uid0_apply(h: Host) -> None:
    h.sh("useradd", "-o", "-u", "0", "-g", "0", "-M", "-d", "/root", "-s", "/usr/sbin/nologin", "labtoor")


def _uid0_revert(h: Host) -> None:
    h.drop_account_lines("labtoor")


def _sysctl(key: str, bad: str, good: str) -> tuple[Callable[[Host], None], Callable[[Host], None]]:
    return _cmds([("sysctl", "-w", f"{key}={bad}")], [("sysctl", "-w", f"{key}={good}")])


SPECS: list[tuple[str, str, str, tuple[Callable[[Host], None], Callable[[Host], None]]]] = [
    ("ssh_root_login", "SSH-001", "sshd drop-in enables PermitRootLogin yes",
     _sshd_dropin("rootlogin", "PermitRootLogin yes\n")),
    ("ssh_password_auth", "SSH-002", "sshd drop-in enables PasswordAuthentication yes",
     _sshd_dropin("pwauth", "PasswordAuthentication yes\n")),
    ("ssh_x11_forwarding", "SSH-003", "sshd drop-in enables X11Forwarding and MaxAuthTries 10",
     _sshd_dropin("session", "X11Forwarding yes\nMaxAuthTries 10\n")),
    ("sshd_config_world_readable", "SSH-004", "chmod 644 /etc/ssh/sshd_config", _perm("/etc/ssh/sshd_config", 0o644)),
    ("ufw_disabled", "FW-001", "ufw disable", _cmds([("ufw", "disable")], [("ufw", "--force", "enable")])),
    ("prohibited_service", "SVC-001", "start the pre-installed vsftpd FTP server",
     _cmds([("systemctl", "enable", "--now", "vsftpd")], [("systemctl", "disable", "--now", "vsftpd")])),
    ("shadow_world_readable", "FILE-001", "chmod 644 /etc/shadow", _perm("/etc/shadow", 0o644)),
    ("weak_password_length", "PWD-001", "pwquality minlen lowered to 8",
     _dropin("/etc/security/pwquality.conf.d/99-lab.conf", "minlen = 8\n")),
    ("lockout_too_lenient", "LOCK-001", "faillock deny raised to 20 (pam_faillock has no .d directory)",
     _file_swap("/etc/security/faillock.conf", "deny = 20\nunlock_time = 900\n")),
    ("auto_updates_off", "UPD-001", "APT periodic unattended upgrades disabled",
     _dropin("/etc/apt/apt.conf.d/99-lab-noupdates", 'APT::Periodic::Unattended-Upgrade "0";\n')),
    ("auditd_disabled", "AUD-001", "auditd disabled and stopped",
     _cmds([("systemctl", "disable", "auditd"), ("service", "auditd", "stop")],
           [("systemctl", "enable", "auditd"), ("service", "auditd", "start")])),
    ("logging_volatile", "LOG-001", "journald Storage=volatile and rsyslog stopped",
     _cmds([("mkdir", "-p", "/etc/systemd/journald.conf.d"),
            ("sh", "-c", "printf '[Journal]\\nStorage=volatile\\n' > /etc/systemd/journald.conf.d/99-lab.conf"),
            # syslog.socket would start rsyslog again on the next log line, so stop both
            ("systemctl", "restart", "systemd-journald"), ("systemctl", "stop", "syslog.socket", "rsyslog")],
           [("rm", "-f", "/etc/systemd/journald.conf.d/99-lab.conf"),
            ("systemctl", "restart", "systemd-journald"), ("systemctl", "start", "syslog.socket", "rsyslog")])),
    ("sudo_nopasswd", "SUDO-001", "sudoers drop-in grants labuser NOPASSWD",
     _dropin("/etc/sudoers.d/99-lab", "labuser ALL=(ALL) NOPASSWD: ALL\n", 0o440)),
    # Writing ip_forward makes the kernel reset accept_redirects/send_redirects to host or router
    # defaults, so the revert reloads every sysctl file instead of only setting ip_forward back.
    ("ip_forwarding_on", "KRN-001", "net.ipv4.ip_forward=1",
     _cmds([("sysctl", "-w", "net.ipv4.ip_forward=1")], [("sysctl", "-w", "net.ipv4.ip_forward=0"), ("sysctl", "--system")])),
    ("aslr_off", "KRN-002", "kernel.randomize_va_space=0", _sysctl("kernel.randomize_va_space", "0", "2")),
    ("tmp_exec_allowed", "FS-001", "/tmp remounted with exec",
     _cmds([("mount", "-o", "remount,exec", "/tmp")], [("mount", "-o", "remount,noexec", "/tmp")])),
    ("fs_module_unblocked", "FS-002", "modprobe rule blocking udf removed",
     _file_swap("/etc/modprobe.d/rdf-cis-fs.conf",
                "".join(f"install {m} /bin/false\nblacklist {m}\n" for m in ("cramfs", "freevxfs", "hfs", "hfsplus", "jffs2")))),
    ("cron_dir_world_readable", "CRON-001", "chmod 755 /etc/cron.d", _perm("/etc/cron.d", 0o755)),
    ("uid0_backdoor", "ACC-001", "second UID 0 account 'labtoor' created", (_uid0_apply, _uid0_revert)),
    ("var_tmp_no_sticky", "FILE-002", "sticky bit removed from /var/tmp", _perm("/var/tmp", 0o777)),
    ("banner_os_leak", "BAN-001", "/etc/issue.net shows OS release", _file_swap("/etc/issue.net", "\\S \\r\n")),
    ("timesync_stopped", "TIME-001", "systemd-timesyncd stopped",
     _cmds([("systemctl", "stop", "systemd-timesyncd")], [("systemctl", "start", "systemd-timesyncd")])),
    ("umask_weak", "USR-001", "profile.d script sets umask 022",
     _dropin("/etc/profile.d/99-lab-umask.sh", "umask 022\n")),
]

def _udf_shipped(h: Host) -> tuple[bool, str]:
    rel = h.p("/proc/sys/kernel/osrelease")
    release = rel.read_text().strip() if rel.exists() else os.uname().release
    ok = any(h.p(f"/lib/modules/{release}/kernel/fs/udf").glob("udf.ko*"))
    return ok, "" if ok else f"udf module not shipped with kernel {release}: unblocking it changes nothing"


def _tmp_separate(h: Host) -> tuple[bool, str]:
    mounts = h.p("/proc/self/mounts")
    ok = mounts.exists() and any(line.split()[1:2] == ["/tmp"] for line in mounts.read_text().splitlines())
    return ok, "" if ok else "/tmp is not a separate mount: cannot remount it with exec"


def _has(binary: str) -> Callable[[Host], tuple[bool, str]]:
    def check(h: Host) -> tuple[bool, str]:
        ok = shutil.which(binary) is not None if h.root == "/" else True
        return ok, "" if ok else f"{binary} not installed"
    return check


SUPPORT: dict[str, Callable[[Host], tuple[bool, str]]] = {
    "fs_module_unblocked": _udf_shipped, "tmp_exec_allowed": _tmp_separate,
    "ufw_disabled": _has("ufw"), "prohibited_service": _has("vsftpd"), "auditd_disabled": _has("auditd"),
}

INJECTIONS: dict[str, Injection] = {i: Injection(i, c, d, a, r, SUPPORT.get(i, _always)) for i, c, d, (a, r) in SPECS}


def preflight(h: Host) -> dict[str, str]:
    """Injections that cannot have an effect on this machine -> reason (excluded from plans)."""
    out = {}
    for i, inj in INJECTIONS.items():
        ok, why = inj.supported(h)
        if not ok:
            out[i] = why
    return out


def guard(h: Host, asset_id: str) -> None:
    """Refuse to touch anything that is not a declared lab machine."""
    marker = h.p(LAB_MARKER)
    if not marker.exists():
        raise LabGuardError(f"{LAB_MARKER} not found: this machine is not marked as an RDF lab target. Refusing.")
    if marker.read_text().strip() != asset_id:
        raise LabGuardError(f"{LAB_MARKER} names '{marker.read_text().strip()}', not '{asset_id}'. Refusing.")
    if h.root == "/" and not h.dry_run and os.geteuid() != 0:
        raise LabGuardError("lab injections must run as root")

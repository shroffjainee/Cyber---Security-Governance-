# Hardening controls added in policy version 2 (17 checks).
#
# Instead of writing the same violation/unknown boilerplate seventeen times,
# each check is described as a small requirement table (hspec):
#
#   {"f": evidence field, "op": comparison, "v": required value, "label": text}
#
# and one generic evaluator turns the table into the usual
# {status, reason, expected, actual, violations} object.  The evaluation
# rules are the same as for the first eight checks:
#   missing check -> UNKNOWN, collector ERROR -> ERROR,
#   any violation -> NON_COMPLIANT, a required field is null -> UNKNOWN,
#   otherwise COMPLIANT.
# A requirement marked "optional" is skipped when its evidence is null.

package compliance

import rego.v1

hardening_default_params := {
	"ssh_max_auth_tries": 4,
	"ssh_max_login_grace_time": 60,
	"ssh_max_client_alive_interval": 900,
	"kernel_ip_forward_allowed": false,
	"user_min_umask": "027",
	"shell_max_tmout": 900,
	"pkg_max_pending_security": 0,
	"pkg_max_lists_age_days": 7,
	"banner_required": true,
	"sudo_nopasswd_allowed": [],
}

hp := object.union(hardening_default_params, object.get(input, "policy_params", {}))

ip_forward_req := [] if {
	hp.kernel_ip_forward_allowed == true
} else := [{"f": "ip_forward", "op": "eq", "v": 0, "label": "net.ipv4.ip_forward"}]

banner_req := [{"f": "banner_present", "op": "eq", "v": true, "label": "login banner present"}] if {
	hp.banner_required == true
} else := []

hspec := {
	"SSH-003": {
		"expected": sprintf("MaxAuthTries <= %v, PermitEmptyPasswords no, X11Forwarding no, LoginGraceTime 1-%v s, ClientAliveInterval 1-%v s", [hp.ssh_max_auth_tries, hp.ssh_max_login_grace_time, hp.ssh_max_client_alive_interval]),
		"ok": "SSH session settings meet policy",
		"reqs": [
			{"f": "max_auth_tries", "op": "le", "v": hp.ssh_max_auth_tries, "label": "MaxAuthTries"},
			{"f": "permit_empty_passwords", "op": "eq", "v": "no", "label": "PermitEmptyPasswords"},
			{"f": "x11_forwarding", "op": "eq", "v": "no", "label": "X11Forwarding"},
			{"f": "login_grace_time", "op": "range", "v": [1, hp.ssh_max_login_grace_time], "label": "LoginGraceTime (s)"},
			{"f": "client_alive_interval", "op": "range", "v": [1, hp.ssh_max_client_alive_interval], "label": "ClientAliveInterval (s)"},
		],
	},
	"SSH-004": {
		"expected": "sshd_config and drop-ins owned by root:root, mode 0600 or stricter",
		"ok": "sshd configuration files are root-owned and not readable by others",
		"reqs": [],
	},
	"AUD-001": {
		"expected": "auditd installed, enabled and active",
		"ok": "auditd is installed, enabled and running",
		"reqs": [
			{"f": "auditd_installed", "op": "eq", "v": true, "label": "auditd package installed"},
			{"f": "auditd_enabled", "op": "eq", "v": true, "label": "auditd enabled at boot"},
			{"f": "auditd_active", "op": "eq", "v": true, "label": "auditd running"},
		],
	},
	"LOG-001": {
		"expected": "journald active and logs persisted on disk (journald or rsyslog)",
		"ok": "Logging is active and persistent",
		"reqs": [
			{"f": "journald_active", "op": "eq", "v": true, "label": "systemd-journald running"},
			{"f": "persistent_logging", "op": "eq", "v": true, "label": "logs persisted on disk"},
		],
	},
	"SUDO-001": {
		"expected": "Defaults use_pty, Defaults logfile, no NOPASSWD, no !authenticate",
		"ok": "sudo requires authentication, uses a pty and keeps a log",
		"reqs": [
			{"f": "use_pty", "op": "eq", "v": true, "label": "Defaults use_pty"},
			{"f": "logfile_set", "op": "eq", "v": true, "label": "Defaults logfile"},
			{"f": "nopasswd_rules", "op": "empty_except", "v": hp.sudo_nopasswd_allowed, "label": "NOPASSWD rules (not in documented exceptions)"},
			{"f": "no_authenticate_rules", "op": "empty", "v": null, "label": "!authenticate rules"},
		],
	},
	"KRN-001": {
		"expected": "ip_forward 0 (unless allowed), redirects and source routing 0, rp_filter 1, tcp_syncookies 1",
		"ok": "Kernel network parameters meet policy",
		"reqs": array.concat(ip_forward_req, [
			{"f": "all_send_redirects", "op": "eq", "v": 0, "label": "conf.all.send_redirects"},
			{"f": "default_send_redirects", "op": "eq", "v": 0, "label": "conf.default.send_redirects"},
			{"f": "all_accept_redirects", "op": "eq", "v": 0, "label": "conf.all.accept_redirects"},
			{"f": "default_accept_redirects", "op": "eq", "v": 0, "label": "conf.default.accept_redirects"},
			{"f": "all_secure_redirects", "op": "eq", "v": 0, "label": "conf.all.secure_redirects"},
			{"f": "default_secure_redirects", "op": "eq", "v": 0, "label": "conf.default.secure_redirects"},
			{"f": "all_accept_source_route", "op": "eq", "v": 0, "label": "conf.all.accept_source_route"},
			{"f": "default_accept_source_route", "op": "eq", "v": 0, "label": "conf.default.accept_source_route"},
			{"f": "all_rp_filter", "op": "eq", "v": 1, "label": "conf.all.rp_filter"},
			{"f": "default_rp_filter", "op": "eq", "v": 1, "label": "conf.default.rp_filter"},
			{"f": "tcp_syncookies", "op": "eq", "v": 1, "label": "tcp_syncookies"},
		]),
	},
	"KRN-002": {
		"expected": "kernel.randomize_va_space 2, kernel.yama.ptrace_scope >= 1, fs.suid_dumpable 0",
		"ok": "ASLR, ptrace restriction and core-dump restriction are in force",
		"reqs": [
			{"f": "randomize_va_space", "op": "eq", "v": 2, "label": "kernel.randomize_va_space"},
			{"f": "ptrace_scope", "op": "ge", "v": 1, "label": "kernel.yama.ptrace_scope"},
			{"f": "suid_dumpable", "op": "eq", "v": 0, "label": "fs.suid_dumpable"},
		],
	},
	"MAC-001": {
		"expected": "AppArmor installed and enabled; loaded profiles all in enforce or complain mode",
		"ok": "AppArmor is enabled",
		"reqs": [
			{"f": "apparmor_installed", "op": "eq", "v": true, "label": "apparmor package installed"},
			{"f": "apparmor_enabled", "op": "eq", "v": true, "label": "AppArmor enabled in kernel"},
			{"f": "profiles_loaded", "op": "ge", "v": 1, "label": "loaded profiles", "optional": true},
			{"f": "profiles_other_mode", "op": "eq", "v": 0, "label": "profiles in kill/prompt or unknown mode", "optional": true},
		],
	},
	"FS-001": {
		"expected": "/tmp separate mount; /tmp and /dev/shm mounted nodev,nosuid,noexec",
		"ok": "/tmp and /dev/shm are mounted with restrictive options",
		"reqs": [
			{"f": "tmp_separate", "op": "eq", "v": true, "label": "/tmp separate mount"},
			{"f": "tmp_missing_options", "op": "empty", "v": null, "label": "/tmp missing mount options"},
			{"f": "dev_shm_missing_options", "op": "empty", "v": null, "label": "/dev/shm missing mount options", "optional": true},
		],
	},
	"FS-002": {
		"expected": "Unused filesystem modules not loadable and not loaded",
		"ok": "Unused filesystem modules are disabled",
		"reqs": [
			{"f": "loadable_modules", "op": "empty", "v": null, "label": "loadable unused filesystem modules"},
			{"f": "loaded_modules", "op": "empty", "v": null, "label": "loaded unused filesystem modules"},
		],
	},
	"CRON-001": {
		"expected": "cron files root:root; /etc/crontab 0600, cron directories 0700 or stricter",
		"ok": "Cron files and directories are restricted to root",
		"reqs": [{"f": "bad_paths", "op": "empty", "v": null, "label": "cron paths with weak ownership/permissions"}],
	},
	"ACC-001": {
		"expected": "Only root has UID 0; only group root has GID 0; all accounts shadowed",
		"ok": "root is the only UID 0 account and all passwords are shadowed",
		"reqs": [
			{"f": "uid0_accounts", "op": "eq", "v": ["root"], "label": "UID 0 accounts"},
			{"f": "unshadowed_accounts", "op": "empty", "v": null, "label": "accounts without shadowed password"},
			{"f": "gid0_groups", "op": "eq", "v": ["root"], "label": "GID 0 groups"},
		],
	},
	"FILE-002": {
		"expected": "World-writable /tmp, /var/tmp, /dev/shm carry the sticky bit",
		"ok": "Temporary directories have the sticky bit",
		"reqs": [{"f": "missing_sticky", "op": "empty", "v": null, "label": "world-writable directories without sticky bit"}],
	},
	"BAN-001": {
		"expected": "Banner present; no OS details in /etc/issue(.net); files root:root 0644 or stricter",
		"ok": "Login banners present and do not disclose OS details",
		"reqs": array.concat(banner_req, [
			{"f": "disclosures", "op": "empty", "v": null, "label": "banner discloses"},
			{"f": "bad_permissions", "op": "empty", "v": null, "label": "banner files with weak permissions"},
		]),
	},
	"TIME-001": {
		"expected": "Exactly one time-synchronisation daemon active",
		"ok": "One time-synchronisation daemon is active",
		"reqs": [{"f": "active_count", "op": "eq", "v": 1, "label": "active time-sync daemons"}],
	},
	"USR-001": {
		"expected": sprintf("Default umask at least as strict as %v; TMOUT 1-%v s", [hp.user_min_umask, hp.shell_max_tmout]),
		"ok": "Default umask and shell timeout meet policy",
		"reqs": [
			{"f": "default_umask", "op": "umask_min", "v": hp.user_min_umask, "label": "default umask"},
			{"f": "tmout", "op": "range", "v": [1, hp.shell_max_tmout], "label": "TMOUT (s, 0 = not set)"},
		],
	},
	"PKG-001": {
		"expected": sprintf("Pending security updates <= %v; package lists refreshed within %v days", [hp.pkg_max_pending_security, hp.pkg_max_lists_age_days]),
		"ok": "No security updates are waiting to be installed",
		"reqs": [
			{"f": "pending_security", "op": "le", "v": hp.pkg_max_pending_security, "label": "pending security updates"},
			{"f": "lists_age_days", "op": "le", "v": hp.pkg_max_lists_age_days, "label": "package list age (days)"},
		],
	},
}

# ------------------------------------------------------------ comparisons
sat("eq", v, w) if v == w

sat("le", v, w) if {
	is_number(v)
	v <= w
}

sat("ge", v, w) if {
	is_number(v)
	v >= w
}

sat("range", v, w) if {
	is_number(v)
	v >= w[0]
	v <= w[1]
}

sat("empty", v, _) if count(v) == 0

# list of "user@file" entries; users named in w are documented exceptions
sat("empty_except", v, w) if {
	is_array(v)
	count([x | some x in v; not split(x, "@")[0] in w]) == 0
}

# umask: every bit required by w must be set in v ("027" -> group write, other rwx masked)
sat("umask_min", v, w) if {
	is_string(v)
	bits.and(octal(v), octal(w)) == octal(w)
}

op_word := {"eq": "=", "le": "<=", "ge": ">=", "range": "within", "umask_min": "at least as strict as"}

vmsg(r, v) := sprintf("%s: %v", [r.label, v]) if {
	r.op in {"empty", "empty_except"}
} else := sprintf("%s is %v (required %s %v)", [r.label, v, op_word[r.op], r.v])

# ------------------------------------------------------- check-specific extras
# 0600 = 384; any permission bit outside it (4095 - 384) is too permissive
hextra_violations contains ["SSH-004", sprintf("%s: mode %s is more permissive than 0600", [f, st.mode_octal])] if {
	some f, st in object.get(ev("SSH-004"), "files", {})
	bits.and(octal(st.mode_octal), 4095 - 384) != 0
}

hextra_violations contains ["SSH-004", sprintf("%s: owner uid %v (expected root)", [f, st.uid])] if {
	some f, st in object.get(ev("SSH-004"), "files", {})
	st.uid != 0
}

hextra_violations contains ["SSH-004", sprintf("%s: group gid %v (expected root)", [f, st.gid])] if {
	some f, st in object.get(ev("SSH-004"), "files", {})
	st.gid != 0
}

hextra_unknowns contains ["SSH-004", "sshd configuration file metadata unavailable"] if {
	g("SSH-004", "applicable") != false
	g("SSH-004", "files") == null
}

hextra_unknowns contains ["SSH-003", sprintf("Match block may override %s", [o])] if {
	some o in as_list(g("SSH-003", "match_overrides"))
}

# --------------------------------------------------------- generic evaluator
h_violations(id) := {vmsg(r, v) |
	some r in hspec[id].reqs
	v := g(id, r.f)
	v != null
	not sat(r.op, v, r.v)
} | {m | some [i, m] in hextra_violations; i == id}

h_unknowns(id) := {sprintf("%s could not be determined", [r.label]) |
	some r in hspec[id].reqs
	g(id, r.f) == null
	not object.get(r, "optional", false)
} | {m | some [i, m] in hextra_unknowns; i == id}

h_actual(id) := {r.f: g(id, r.f) | some r in hspec[id].reqs}

ssh_family := {"SSH-003", "SSH-004"}

h_eval(id) := mk(id, "UNKNOWN", "openssh-server absent but policy requires explicit evaluation", hspec[id].expected, {"applicable": false}, []) if {
	g(id, "applicable") == false
	id in ssh_family
	hp.ssh_absent_is_compliant != true
} else := mk(id, "COMPLIANT", sprintf("Not applicable: %s", [g(id, "na_reason")]), hspec[id].expected, {"applicable": false}, []) if {
	g(id, "applicable") == false
} else := decide(id, h_violations(id), h_unknowns(id), hspec[id].expected, h_actual(id), hspec[id].ok)

hardening_results := {id: wrap(id, h_eval(id), spec.expected) | some id, spec in hspec}

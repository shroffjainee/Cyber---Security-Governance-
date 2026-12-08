"""Build control_mappings.json from ComplianceAsCode (CIS Ubuntu 24.04 control file + rule.yml NIST refs)."""
import json, sys, glob, os, yaml
cac, cis_file, out = sys.argv[1], sys.argv[2], sys.argv[3]
cis = {c["id"]: c for c in yaml.safe_load(open(cis_file))["controls"]}
rules = {}
for p in glob.glob(os.path.join(cac, "linux_os", "**", "rule.yml"), recursive=True):
    rules[os.path.basename(os.path.dirname(p))] = p
def nist(rule):
    p = rules.get(rule)
    if not p: return []
    txt = open(p, encoding="utf-8", errors="replace").read()
    try:
        d = yaml.safe_load(txt.replace("{{{", "'{{{").replace("}}}", "}}}'")) or {}
    except Exception:
        d = {}
        for line in txt.splitlines():
            if line.strip().startswith("nist:"):
                d = {"references": {"nist": line.split(":",1)[1].strip()}}
    n = (d.get("references") or {}).get("nist") or ""
    if isinstance(n, list): n = ",".join(n)
    return [x.strip() for x in str(n).split(",") if x.strip()]

# check -> (CIS ids, extra CaC rules for checks beyond CIS, ISO 27001:2022 Annex A, rationale)
M = {
 "SSH-001": (["5.1.20"], [], ["8.2", "8.5"]),
 "SSH-002": ([], ["sshd_disable_kerb_auth"], ["8.5"]),
 "FW-001": (["4.2.1", "4.2.3", "4.2.7"], [], ["8.20", "8.22"]),
 "SVC-001": (["2.1.2", "2.1.6", "2.1.11", "2.1.16"], [], ["8.9", "8.19"]),
 "FILE-001": (["7.1.1", "7.1.3", "7.1.5", "7.1.7"], [], ["8.3", "8.9"]),
 "PWD-001": (["5.3.1.3", "5.3.2.3", "5.3.3.2.2", "5.3.3.2.3", "5.4.1.1", "5.4.1.2"], [], ["5.17", "8.5"]),
 "LOCK-001": (["5.3.2.2", "5.3.3.1.1", "5.3.3.1.2"], [], ["8.5"]),
 "UPD-001": (["1.2.2.1"], ["security_patches_up_to_date"], ["8.8", "8.19"]),
 "SSH-003": (["5.1.7", "5.1.13", "5.1.16", "5.1.19"], ["sshd_disable_x11_forwarding"], ["8.5", "8.9"]),
 "SSH-004": (["5.1.1"], [], ["8.9"]),
 "AUD-001": (["6.2.1.1", "6.2.1.2"], [], ["8.15", "8.16"]),
 "LOG-001": (["6.1.1.1", "6.1.2.4", "6.1.3.2"], [], ["8.15"]),
 "SUDO-001": (["5.2.2", "5.2.3", "5.2.4", "5.2.5"], [], ["8.2", "8.18"]),
 "KRN-001": (["3.3.1", "3.3.2", "3.3.5", "3.3.6", "3.3.7", "3.3.8", "3.3.10"], [], ["8.20", "8.9"]),
 "KRN-002": (["1.5.1", "1.5.2", "1.5.3"], [], ["8.9"]),
 "MAC-001": (["1.3.1.1", "1.3.1.2", "1.3.1.3"], [], ["8.9", "8.7"]),
 "FS-001": (["1.1.2.1.1", "1.1.2.1.2", "1.1.2.1.3", "1.1.2.1.4", "1.1.2.2.2", "1.1.2.2.3", "1.1.2.2.4"], [], ["8.9"]),
 "FS-002": (["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.8"], [], ["8.9", "8.19"]),
 "CRON-001": (["2.4.1.2", "2.4.1.3", "2.4.1.4", "2.4.1.5", "2.4.1.6", "2.4.1.7"], [], ["8.3", "8.9"]),
 "ACC-001": (["5.4.2.1", "5.4.2.2", "7.2.1"], [], ["8.2", "5.18"]),
 "FILE-002": (["7.1.11"], ["dir_perms_world_writable_sticky_bits"], ["8.3"]),
 "BAN-001": (["1.6.2", "1.6.3", "1.6.5", "1.6.6"], ["banner_etc_issue"], ["5.10"]),
 "TIME-001": (["2.3.1.1"], ["service_timesyncd_enabled"], ["8.17"]),
 "USR-001": (["5.4.3.2", "5.4.3.3"], [], ["8.5", "8.9"]),
 "PKG-001": (["1.2.2.1"], ["security_patches_up_to_date"], ["8.8"]),
}
out_d = {"_source": "CIS IDs and rule names: ComplianceAsCode/content controls/cis_ubuntu2404.yml (CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0); NIST SP 800-53 references: ComplianceAsCode rule.yml 'references.nist'; ISO/IEC 27001:2022 Annex A: author's mapping. CIS benchmark text is not reproduced.",
         "cis_benchmark": "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0", "checks": {}}
AUTHOR_NIST = {"FW-001": ["SC-7", "SC-7(5)"], "MAC-001": ["AC-3(3)", "AC-3(4)"], "SSH-002": ["IA-2(1)", "IA-5"]}
missing = []
for cid, (cids, extra, iso) in M.items():
    cis_rows, rset = [], []
    for x in cids:
        c = cis.get(x)
        if not c: missing.append((cid, x)); continue
        cis_rows.append({"id": x, "title": c["title"].replace(" (Automated)", "").replace(" (Manual)", ""), "automated": "(Automated)" in c["title"]})
        rset += [r for r in c.get("rules", []) if "=" not in r]
    rset += extra
    n = sorted({v for r in rset for v in nist(r)})
    out_d["checks"][cid] = {"cis": cis_rows, "cac_rules": sorted(set(rset)), "nist_800_53": n, "iso_27001_2022": iso,
                            "beyond_cis": not cids, "nist_author_mapped": AUTHOR_NIST.get(cid, [])}
json.dump(out_d, open(out, "w"), indent=1)
print("missing:", missing)
for k, v in out_d["checks"].items(): print(k, len(v["cis"]), v["nist_800_53"][:8], [r for r in v["cac_rules"] if r not in rules])

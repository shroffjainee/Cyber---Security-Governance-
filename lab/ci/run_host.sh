#!/usr/bin/env bash
# One lab host inside a GitHub Actions job (GitHub-hosted Ubuntu 24.04 VM).
#   sudo -E bash lab/ci/run_host.sh <asset-id> <minutes> <seed>
# 1. harden to the compliant baseline   2. baseline collection
# 3. Ubuntu OVAL vulnerability scan      4. timed campaign: tick every 30 s, collect every 2 min
# 5. final OVAL scan.  Output: lab_data/{evidence,truth,plans,oval,meta}/
set -uo pipefail
ASSET="$1"; MINUTES="${2:-120}"; SEED="${3:-2026}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DATA="$ROOT/lab_data"
export RDF_ASSET_POLICY="$ROOT/lab/config/asset_policy.ci.json"
mkdir -p "$DATA/evidence/$ASSET" "$DATA/truth" "$DATA/plans" "$DATA/oval/$ASSET" "$DATA/meta" /var/lib/rdf-lab
cd "$ROOT"
stamp() { date -u +%Y%m%dT%H%M%SZ; }
log() { echo "[$(date -u +%H:%M:%S)] $*"; }

log "harden"
NEEDRESTART_MODE=a bash lab/provision/harden_baseline.sh "$ASSET" > "$DATA/meta/$ASSET-harden.log" 2>&1 \
  || { log "hardening failed"; tail -40 "$DATA/meta/$ASSET-harden.log"; }

log "baseline collection"
python3 cli.py collect --asset-id "$ASSET" --out "$DATA/evidence/$ASSET/$(stamp)-baseline.json"
python3 cli.py evaluate --evidence "$DATA/evidence/$ASSET/"*-baseline.json > "$DATA/meta/$ASSET-baseline.txt" 2>&1 || true
cat "$DATA/meta/$ASSET-baseline.txt"

oval_scan() {
  local out="$DATA/oval/$ASSET/$(stamp).xml"
  if command -v oscap >/dev/null && [ -f /tmp/oval.xml ]; then
    oscap oval eval --results "$out" /tmp/oval.xml > /dev/null 2>"$DATA/meta/$ASSET-oscap.err" \
      && python3 -m vulnerability.oval_importer --slim "$out" \
      && log "OVAL scan -> $out ($(stat -c %s "$out") bytes)" || log "oscap failed (see meta/$ASSET-oscap.err)"
  fi
}
log "OVAL feed + scanner"
apt-get install -y -q openscap-scanner bzip2 > /dev/null 2>&1 || apt-get install -y -q openscap-utils bzip2 > /dev/null 2>&1 || true
curl -sSfL -o /tmp/oval.xml.bz2 https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2 \
  && bunzip2 -f /tmp/oval.xml.bz2 || log "OVAL download failed"
oval_scan

# Checks already failing at baseline are left out of the campaign, so every
# later NON_COMPLIANT result can be traced to a logged injection.
EXCLUDE=$(python3 - "$DATA/meta/$ASSET-baseline.txt" <<'PY'
import re, sys
sys.path.insert(0, ".")
from lab.misconfig import INJECTIONS
bad = set(re.findall(r"^\s+([A-Z]+-\d{3})\s+(?:NON_COMPLIANT|UNKNOWN|ERROR)", open(sys.argv[1]).read(), re.M))
print(" ".join(i for i, inj in INJECTIONS.items() if inj.check_id in bad))
PY
)
[ -n "$EXCLUDE" ] && log "excluded (not compliant at baseline): $EXCLUDE"
DAYS=$(python3 -c "print($MINUTES/1440)")
START=$(date -u -d '+1 minute' +%Y-%m-%dT%H:%M:00Z)
python3 lab/campaign.py plan --asset-id "$ASSET" --start "$START" --days "$DAYS" --seed "$SEED" \
  --hold-min 4 --hold-max 10 --gap-min 1 --gap-max 3 --warmup-min 6 --exclude $EXCLUDE \
  --out "$DATA/plans/$ASSET.json"

END=$(( $(date +%s) + MINUTES * 60 + 60 ))
NEXT_COLLECT=0
while [ "$(date +%s)" -lt "$END" ]; do
  python3 lab/campaign.py tick --plan "$DATA/plans/$ASSET.json" --state /var/lib/rdf-lab/state.json \
    --truth "$DATA/truth/$ASSET.csv" || log "campaign tick failed"
  if [ "$(date +%s)" -ge "$NEXT_COLLECT" ]; then
    python3 cli.py collect --asset-id "$ASSET" --out "$DATA/evidence/$ASSET/$(stamp).json" > /dev/null 2>&1 \
      || log "collection failed"
    NEXT_COLLECT=$(( $(date +%s) + 120 ))
  fi
  sleep 30
done
python3 lab/campaign.py revert-all --plan "$DATA/plans/$ASSET.json" --state /var/lib/rdf-lab/state.json \
  --truth "$DATA/truth/$ASSET.csv" || true
python3 cli.py collect --asset-id "$ASSET" --out "$DATA/evidence/$ASSET/$(stamp)-final.json" > /dev/null 2>&1 || true
oval_scan
uname -a > "$DATA/meta/$ASSET-system.txt"; cat /etc/os-release >> "$DATA/meta/$ASSET-system.txt"
chmod -R a+rX "$DATA"
log "done: $(ls "$DATA/evidence/$ASSET" | wc -l) assessments, $(($(wc -l < "$DATA/truth/$ASSET.csv" 2>/dev/null || echo 1) - 1)) campaign actions"

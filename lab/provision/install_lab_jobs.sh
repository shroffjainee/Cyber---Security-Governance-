#!/usr/bin/env bash
# Install the collection and campaign cron jobs on one lab VM.
#   sudo bash install_lab_jobs.sh <asset-id>
# Collection: every 15 min (read-only).  Campaign tick: every 5 min.
# Data: /lab_data/{evidence,truth,plans}/  (shared with the host by Vagrant)
set -euo pipefail
ASSET_ID="${1:?usage: install_lab_jobs.sh <asset-id>}"
RDF=/opt/rdf
DATA=/lab_data
DAYS="${RDF_LAB_DAYS:-6}"
SEED="${RDF_LAB_SEED:-2026}"
START="${RDF_LAB_START:-$(date -u -d '+1 hour' +%Y-%m-%dT%H:00:00Z)}"
[ "$(cat /etc/rdf-lab-target 2>/dev/null)" = "$ASSET_ID" ] || { echo "run harden_baseline.sh first"; exit 1; }
mkdir -p "$DATA/evidence/$ASSET_ID" "$DATA/truth" "$DATA/plans" /var/lib/rdf-lab
export RDF_ASSET_POLICY="$RDF/lab/config/asset_policy.lab.json"

# One baseline collection now; it must be 25/25 COMPLIANT before the campaign starts.
cd "$RDF"
python3 cli.py collect --asset-id "$ASSET_ID" --out "$DATA/evidence/$ASSET_ID/$(date -u +%Y%m%dT%H%M%SZ)-baseline.json"
python3 cli.py evaluate --evidence "$(ls -1 "$DATA/evidence/$ASSET_ID/"*-baseline.json | tail -1)" 2>/dev/null \
  | tee /var/log/rdf-baseline.txt || echo "(OPA not installed on the VM: evaluate on the host instead)"

if [ ! -f "$DATA/plans/$ASSET_ID.json" ]; then
  python3 lab/campaign.py plan --asset-id "$ASSET_ID" --start "$START" --days "$DAYS" --seed "$SEED" \
    --out "$DATA/plans/$ASSET_ID.json"
fi

cat > /etc/cron.d/rdf-lab <<CRON
SHELL=/bin/bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
RDF_ASSET_POLICY=$RDF_ASSET_POLICY
*/15 * * * * root cd $RDF && python3 cli.py collect --asset-id $ASSET_ID --out $DATA/evidence/$ASSET_ID/\$(date -u +\%Y\%m\%dT\%H\%M\%SZ).json >> /var/log/rdf-collect.log 2>&1
*/5 * * * * root cd $RDF && python3 lab/campaign.py tick --plan $DATA/plans/$ASSET_ID.json --state /var/lib/rdf-lab/state.json --truth $DATA/truth/$ASSET_ID.csv >> /var/log/rdf-campaign.log 2>&1
CRON
chmod 600 /etc/cron.d/rdf-lab
echo "[lab] $ASSET_ID: collecting every 15 min; campaign starts $START for $DAYS days"

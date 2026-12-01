#!/bin/bash
# deploy/install.sh TARBALL [--apply [--allow-changes]] -- install a sigma2wazuh build on the siem (CT 100), as root.
# Without --apply it only checks: unpacks to staging, runs the offline tests there, and compares the live
# /var/ossec/etc/rules/sigma_rules.xml with the build rule by rule (added / removed / changed IDs).
# With --apply it refuses when an existing rule would change or disappear (unless --allow-changes), backs up the
# live file, installs the new one (wazuh:wazuh 660), checks the whole ruleset with wazuh-analysisd -t -- restoring
# the backup if that fails or hangs -- and restarts wazuh-manager. The newest KEEP_BACKUPS (5) backups are kept.
set -euo pipefail
tgz="${1:?usage: install.sh sigma2wazuh-<rev>.tgz [--apply [--allow-changes]]}"; shift
apply=""; allow=""
for a in "$@"; do case "$a" in --apply) apply=1;; --allow-changes) allow=1;; *) echo "unknown option $a"; exit 2;; esac; done
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
KEEP_BACKUPS="${KEEP_BACKUPS:-5}"
LIVE=/var/ossec/etc/rules/sigma_rules.xml; STAGE=/root/sigma2wazuh-staging; BK=/root/sigma2wazuh-backups
rev=$(basename "$tgz" .tgz); rm -rf "$STAGE"; mkdir -p "$STAGE" "$BK"
tar xzf "$tgz" -C "$STAGE" --strip-components=1
python3 -c 'import yaml' 2>/dev/null || { echo "missing python3-yaml for the tests (apt-get install -y python3-yaml)"; exit 1; }
echo "== tests in staging"; ( cd "$STAGE" && bash tests/run.sh | tail -1 ) || { echo "tests failed, nothing installed"; exit 1; }
echo "== live rules vs $rev"
set +e; python3 "$STAGE/deploy/rulediff.py" "$LIVE" "$STAGE/sigma_rules.xml"; drc=$?; set -e
[ "$drc" -eq 0 ] || [ "$drc" -eq 3 ] || { echo "rulediff failed ($drc)"; exit 1; }
[ "$drc" -eq 3 ] && echo "NOTE: existing rules would change or disappear. If the live file drifted from the repo, pull it into a commit first (WL 0013)."
[ -n "$apply" ] || { echo "dry run only; add --apply to install $rev"; exit 0; }
[ "$drc" -eq 0 ] || [ -n "$allow" ] || { echo "refusing: existing rules would change (add --allow-changes if that is intended)"; exit 1; }

ts=$(date +%Y%m%d-%H%M%S); backup="$BK/sigma_rules-before-$rev-$ts.xml"
[ -f "$LIVE" ] && cp -p "$LIVE" "$backup"
install -o wazuh -g wazuh -m 660 "$STAGE/sigma_rules.xml" "$LIVE"
if ! timeout 60 /var/ossec/bin/wazuh-analysisd -t > "$BK/analysisd-t-$ts.log" 2>&1; then
    echo "wazuh-analysisd -t failed or hung (log: $BK/analysisd-t-$ts.log); restoring the previous file"
    if [ -f "$backup" ]; then cp -p "$backup" "$LIVE"; else rm -f "$LIVE"; fi
    exit 1
fi
systemctl restart wazuh-manager
ls -1t "$BK"/sigma_rules-before-*.xml 2>/dev/null | tail -n +"$(( KEEP_BACKUPS + 1 ))" | while IFS= read -r f; do rm -f -- "$f"; done
echo "$rev $(date -Is)" > "$BK/DEPLOYED"
echo "installed $rev. Check: python3 $STAGE/test-inject.py, then the alerts listed in its docstring."
[ -f "$backup" ] && echo "Rollback: install -o wazuh -g wazuh -m 660 $backup $LIVE && systemctl restart wazuh-manager"

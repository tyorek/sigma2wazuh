#!/bin/bash
# tests/run.sh -- offline tests. Always: the local_exceptions unit tests (no pySigma needed, runs on the siem too).
# When pySigma and sigma-repo/ (at sigma_commit) are present: rebuild and check the committed sigma_rules.xml is
# exactly what the config produces (header line aside), so the deployed file never drifts from the source.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
fail=0
out=$(python3 -m unittest -q tests.test_local_exceptions tests.test_rulediff 2>&1) || fail=1
echo "$out" | tail -3
if python3 -c "import sigma" 2>/dev/null && [ -d sigma-repo/rules ]; then
    want=$(sed -n 's/^sigma_commit: *\([0-9a-f]*\).*/\1/p' sigma2wazuh.yml)
    have=$(git -C sigma-repo rev-parse --short=7 HEAD 2>/dev/null)
    if [ "$have" != "$want" ]; then echo "rebuild check: sigma-repo is at $have, config wants $want"; fail=1
    else
        t=$(mktemp -d)
        python3 sigma2wazuh.py --config sigma2wazuh.yml --out "$t/out.xml" --report "$t/rep.md" >/dev/null || fail=1
        if diff <(sed 1,6d sigma_rules.xml) <(sed 1,6d "$t/out.xml") >/dev/null; then echo "rebuild check: sigma_rules.xml matches the config"
        else echo "rebuild check: sigma_rules.xml differs from a fresh build (re-run sigma2wazuh.py)"; fail=1; fi
        rm -rf "$t"
    fi
else
    echo "rebuild check: skipped (no pySigma or sigma-repo/)"
fi
[ "$fail" -eq 0 ] && echo "ALL TESTS PASSED" || { echo "TESTS FAILED"; exit 1; }

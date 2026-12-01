#!/bin/bash
# deploy/build.sh -- package the committed tree for the siem (CT 100). Refuses a dirty tree or failing tests,
# so what gets deployed is always a commit you can name and diff.
#   deploy/build.sh   -> build/sigma2wazuh-<commit>.tgz (+ .sha256)
set -euo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"; cd "$ROOT"
[ -z "$(git status --porcelain)" ] || { echo "refusing: uncommitted changes (commit first)"; exit 1; }
bash tests/run.sh >/dev/null || { echo "refusing: tests/run.sh failed"; exit 1; }
rev=$(git rev-parse --short HEAD); mkdir -p build
git archive --format=tar --prefix="sigma2wazuh-$rev/" HEAD | gzip -9n > "build/sigma2wazuh-$rev.tgz"
(cd build && sha256sum "sigma2wazuh-$rev.tgz" > "sigma2wazuh-$rev.tgz.sha256")
echo "built build/sigma2wazuh-$rev.tgz ($(stat -c %s "build/sigma2wazuh-$rev.tgz") bytes)"
echo "next (agent-box-platform ADR 0007): let Nextcloud sync it, read it on pve from VM 108, check the sha256,"
echo "      pct push 100 sigma2wazuh-$rev.tgz /root/sigma2wazuh-$rev.tgz, then on CT 100:"
echo "      tar xzf /root/sigma2wazuh-$rev.tgz -C /root sigma2wazuh-$rev/deploy/install.sh --strip-components=2"
echo "      bash /root/install.sh /root/sigma2wazuh-$rev.tgz            (dry run)"
echo "      bash /root/install.sh /root/sigma2wazuh-$rev.tgz --apply"

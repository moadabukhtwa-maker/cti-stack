#!/usr/bin/env bash
# Fetches the official OpenCTI compose files at a pinned commit and creates .env with random secrets.
set -euo pipefail
cd "$(dirname "$0")"
REF=ccb36fa693f5d0d69c5db618c25383ab3be38135
for c in git docker python3; do command -v $c >/dev/null || { echo "missing: $c"; exit 1; }; done
docker compose version >/dev/null || { echo "Docker Compose v2.24.4+ is required"; exit 1; }
if [ ! -d opencti ]; then
  git init -q opencti
  git -C opencti fetch -q --depth 1 https://github.com/OpenCTI-Platform/docker "$REF"
  git -C opencti checkout -q FETCH_HEAD
fi
[ -f .env ] || python3 scripts/make_env.py opencti/.env.sample .env
docker compose --env-file .env -f opencti/docker-compose.yml -f compose.cti.yml config -q
have=$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)
if [ "$have" -lt 1048576 ]; then
  echo "Run this once, Elasticsearch needs it:"
  echo "  echo vm.max_map_count=1048576 | sudo tee /etc/sysctl.d/99-xtm-elasticsearch.conf && sudo sysctl --system"
fi
ram=$(awk '/MemTotal/{print int($2/1048576)}' /proc/meminfo)
[ "$ram" -ge 30 ] || echo "Note: ${ram} GB RAM. OpenCTI documents 32 GB as the minimum; see 'Small lab' in BLUEPRINT.md."
echo "Ready. Edit config/config.yml, then: ./ctl up"

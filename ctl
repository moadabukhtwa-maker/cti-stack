#!/usr/bin/env bash
# ./ctl up | darkweb | down | ps | logs [svc] | breach <args> | <any docker compose args>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dc() { docker compose --env-file "$here/.env" -f "$here/opencti/docker-compose.yml" -f "$here/compose.cti.yml" "$@"; }
cmd="${1:-ps}"; shift || true
case "$cmd" in
  up)      dc up -d --build "$@" ;;
  darkweb) dc --profile darkweb up -d --build tor onion-collector ;;
  down)    dc --profile '*' down "$@" ;;
  logs)    dc logs -f --tail 100 "$@" ;;
  breach)  dc run --rm -T breach "$@" ;;
  *)       dc "$cmd" "$@" ;;
esac

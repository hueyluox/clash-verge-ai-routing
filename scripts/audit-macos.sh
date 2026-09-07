#!/usr/bin/env bash

set -eu

CV_MIHOMO_SOCKET="${CV_MIHOMO_SOCKET:-/tmp/verge/verge-mihomo.sock}"

if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  printf 'This audit requires curl and jq.\n' >&2
  exit 1
fi

if [ ! -S "$CV_MIHOMO_SOCKET" ]; then
  printf 'Mihomo controller socket not found: %s\n' "$CV_MIHOMO_SOCKET" >&2
  exit 1
fi

printf '[Mihomo version]\n'
curl --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/version | jq .

printf '[AI rule providers]\n'
curl --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/providers/rules |
  jq '.providers | with_entries(select(.key | test("^(cv-)?ai-(cn|global)$"))) | map_values({type, behavior, format, ruleCount, updatedAt})'

printf '[First routing rules]\n'
curl --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/rules |
  jq '.rules[:6] | map({index, type, payload, proxy, size, extra})'

printf '[Policy selections]\n'
curl --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/proxies |
  jq '.proxies | to_entries | map(select(.value.type == "Selector" or .value.type == "URLTest")) | map({name: .key, type: .value.type, selected: .value.now})'

printf '[Result]\nRead-only audit completed. No settings were changed.\n'

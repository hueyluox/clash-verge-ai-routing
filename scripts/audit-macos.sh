#!/usr/bin/env bash

set -euo pipefail

if [ -z "${CV_MIHOMO_SOCKET:-}" ]; then
  # 新版服务模式和旧版应用模式使用不同位置，不输出设备标识。
  for candidate in "/var/run/clash-verge-service/users/$(id -u)/verge-mihomo.sock" "${TMPDIR:-/tmp/}verge-mihomo.sock" /tmp/verge/verge-mihomo.sock; do
    if [ -S "$candidate" ]; then
      CV_MIHOMO_SOCKET="$candidate"
      break
    fi
  done
fi

if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  printf 'This audit requires curl and jq.\n' >&2
  exit 1
fi

if [ -z "${CV_MIHOMO_SOCKET:-}" ] || [ ! -S "$CV_MIHOMO_SOCKET" ]; then
  printf 'Mihomo controller socket not found; set CV_MIHOMO_SOCKET for a custom location.\n' >&2
  exit 1
fi

printf '[Mihomo version]\n'
curl --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/version | jq .

printf '[Managed rule providers]\n'
curl --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/providers/rules |
  jq '.providers | with_entries(select(.key | test("^((cv-)?ai-(cn|global)$|oscar-)"))) | map_values({type, behavior, format, ruleCount, updatedAt})'

printf '[First routing rules]\n'
curl --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/rules |
  jq '.rules[:6] | map({index, type, payload, proxy, size, extra})'

printf '[Policy selections]\n'
curl --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/proxies |
  jq '.proxies as $all | .proxies | to_entries | map(select(.value.type == "Selector" or .value.type == "URLTest")) | map({name: .key, type: .value.type, selectedType: $all[.value.now].type})'

printf '[Result]\nRead-only audit completed. No settings were changed.\n'

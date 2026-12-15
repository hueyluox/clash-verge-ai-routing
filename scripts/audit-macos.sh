#!/usr/bin/env bash

set -euo pipefail

if [ -z "${CV_MIHOMO_SOCKET:-}" ]; then
  # 优先匹配 Clash Verge Rev 2.5+ 服务模式 socket，其次应用模式 socket
  for candidate in "/var/run/clash-verge-service/users/$(id -u)/verge-mihomo.sock" "${TMPDIR:-/tmp/}verge-mihomo.sock" /tmp/verge/verge-mihomo.sock; do
    if [ -S "$candidate" ]; then
      if curl -q --fail --max-time 3 --silent --unix-socket "$candidate" http://localhost/version >/dev/null 2>&1; then
        CV_MIHOMO_SOCKET="$candidate"
        break
      fi
    fi
  done
fi

if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  printf 'This audit requires curl and jq.\n' >&2
  exit 1
fi

if [ -z "${CV_MIHOMO_SOCKET:-}" ] || [ ! -S "$CV_MIHOMO_SOCKET" ]; then
  printf 'Active Mihomo controller socket not found; set CV_MIHOMO_SOCKET for a custom location.\n' >&2
  exit 1
fi

HEALTH_URL="https://cp.cloudflare.com/generate_204"
FAILED=0

printf '[Mihomo version]\n'
VER_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/version)
printf '%s\n' "$VER_JSON" | jq .

printf '[Core runtime settings]\n'
CFG_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/configs)
printf '%s\n' "$CFG_JSON" | jq '{
  mode,
  "allow-lan",
  "bind-address",
  "mixed-port",
  ipv6,
  "unified-delay",
  "tcp-concurrent",
  sniffing: (if has("sniffing") then .sniffing else null end),
  tun: {
    enable: .tun.enable,
    stack: .tun.stack,
    "auto-route": .tun["auto-route"],
    "dns-hijack": .tun["dns-hijack"],
    excludeCount: ((.tun["route-exclude-address"] // []) | length)
  }
}'
if ! printf '%s\n' "$CFG_JSON" | jq -e '
  ((.mode // "") | ascii_downcase) == "rule"
  and (.["allow-lan"] == false)
  and ((.["bind-address"] // "") == "127.0.0.1" or (.["bind-address"] // "") == "localhost")
  and ((.["mixed-port"] | type) == "number" and .["mixed-port"] >= 1 and .["mixed-port"] <= 65535)
  and (.ipv6 == false)
  and (.sniffing == true)
  and (.tun.enable == true)
  and (((.tun.stack // "") | ascii_downcase) == "mixed")
  and (.tun["auto-route"] == true)
  and any((.tun["dns-hijack"] // [])[]; (tostring | split(":") | last) == "53")
  and ((.tun["route-exclude-address"] // []) as $ex |
        (["100.64.0.0/10", "100.100.100.100/32", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "fc00::/7"]
         | all(. as $c | ($ex | index($c)) != null)))
' >/dev/null; then
  printf 'FAIL: runtime core settings do not match expected rule / loopback / mixed-port / ipv6=false / sniffing=true / tun(mixed,auto-route,port53-hijack,excludes)\n' >&2
  FAILED=1
fi

printf '[Proxy providers]\n'
PP_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/providers/proxies)
printf '%s\n' "$PP_JSON" | jq '.providers | with_entries(select(.key != "default")) | map_values({vehicleType, proxyCount: (.proxies | length), updatedAt})'
IGG_COUNT=$(printf '%s\n' "$PP_JSON" | jq '(.providers["igg-sub"].proxies // []) | length')
if [ "${IGG_COUNT:-0}" -le 0 ]; then
  printf 'FAIL: proxy-provider igg-sub missing or empty (count=%s)\n' "$IGG_COUNT" >&2
  FAILED=1
fi

printf '[Managed rule providers (20 expected)]\n'
RP_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/providers/rules)
printf '%s\n' "$RP_JSON" | jq '.providers | with_entries(select(.key | test("^((cv-)?ai-(cn|global)$|oscar-)"))) | map_values({type, behavior, format, ruleCount, updatedAt})'
BAD_RP_LIST=$(printf '%s\n' "$RP_JSON" | jq -c '
  [
    "cv-ai-cn", "cv-ai-global", "oscar-feishu", "oscar-youtube", "oscar-github",
    "oscar-facebook", "oscar-instagram", "oscar-whatsapp", "oscar-twitter", "oscar-linkedin",
    "oscar-telegram", "oscar-telegram-ip", "oscar-apple-cn", "oscar-apple",
    "oscar-microsoft-cn", "oscar-microsoft", "oscar-google", "oscar-cn", "oscar-dev", "oscar-cn-ip"
  ] as $expected
  | .providers as $prov
  | [$expected[] | select((($prov[.] // {}).ruleCount // 0) <= 0)]
')
BAD_RP_COUNT=$(printf '%s\n' "$BAD_RP_LIST" | jq 'length')
if [ "${BAD_RP_COUNT:-0}" -gt 0 ]; then
  printf 'FAIL: %s expected managed rule-providers missing or empty: %s\n' "$BAD_RP_COUNT" "$BAD_RP_LIST" >&2
  FAILED=1
fi

printf '[Rule count, order & enabled check]\n'
RULES_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/rules)
printf '%s\n' "$RULES_JSON" | jq '{total: (.rules | length), tail: (.rules[-3:] | map({type, payload, proxy, disabled: (.extra.disabled // false)}))}'
if ! printf '%s\n' "$RULES_JSON" | jq -e '
  [(.rules // [])[] | select((.extra.disabled // false) | not)] as $active
  | def idx($t; $p; $x):
      [range(0; ($active | length)) | select($active[.].type == $t and $active[.].payload == $p and $active[.].proxy == $x)] | first // -1;
    ($active | length) >= 150
    and (idx("RuleSet"; "cv-ai-cn"; "DIRECT") as $i_aicn |
         idx("RuleSet"; "oscar-feishu"; "DIRECT") as $i_fs |
         idx("RuleSet"; "cv-ai-global"; "🤖 AI 专线") as $i_aig |
         idx("RuleSet"; "oscar-cn-ip"; "DIRECT") as $i_cnip |
         ([range(0; ($active | length)) | select($active[.].type == "Match")] ) as $matches |
         ($i_aicn >= 0 and $i_fs >= 0 and $i_aig >= 0 and $i_cnip >= 0)
         and ($i_aicn < $i_aig) and ($i_fs < $i_aig) and ($i_aig < $i_cnip)
         and (($matches | length) >= 1 and ($matches | first) == (($active | length) - 1))
         and ($active[-1].proxy == "🌐 日常海外代理")
         and (all($active[0:$i_fs][]; (((.payload // "") | ascii_downcase | contains("feishu") or contains("larkoffice")) | not) or (.proxy == "DIRECT")))
        )
' >/dev/null; then
  printf 'FAIL: live rules failed count (>=150), enabled-state, or order invariant check\n' >&2
  FAILED=1
fi

printf '[Policy selections (11 expected groups, defaults, backup health & recursive URL check)]\n'
PROXIES_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" http://localhost/proxies)

POLICY_REPORT=$(jq -n --argjson p "$PROXIES_JSON" --argjson pp "$PP_JSON" --arg hurl "$HEALTH_URL" '
  def resolve($all; $name; $depth):
    if $depth <= 0 then {leaf: ("<depth:" + $name + ">"), info: null}
    elif ($all | has($name)) | not then {leaf: ("<missing:" + $name + ">"), info: null}
    else
      ($all[$name]) as $cur
      | if (($cur.now // "") != "") then resolve($all; $cur.now; $depth - 1)
        else {leaf: $name, info: $cur}
        end
    end;

  def leaf_url_ok($info; $hurl):
    if $info == null then false
    elif ($info.alive != true) then false
    else
      (($info.extra // {})[$hurl] // null) as $rec
      | if ($rec == null) or ($rec.alive != true) then false
        else
          (($rec.history // []) | last // null) as $last
          | ($last != null) and (($last.delay // 0) > 0) and ((($last.time // "") | length) > 0)
        end
    end;

  (([$pp.providers[]?.proxies[]? | {key: .name, value: .}] | from_entries) + $p.proxies) as $all
  | ([$pp.providers["igg-sub"].proxies[]?.name] | map({key: ., value: true}) | from_entries) as $igg_set
  | {
      "🤖 AI 专线": "🛡️ AI 自动容灾",
      "🌐 日常海外代理": "🛡️ AI 自动容灾",
      "OSCAR · 海外办公": "🤖 AI 专线",
      "OSCAR · 开发下载": "⚡ IGG-海外优选",
      "OSCAR · 海外运营": "🌐 日常海外代理",
      "OSCAR · 影音": "⚡ IGG-海外优选",
      "🍎 苹果与微软": "DIRECT"
    } as $sel_defaults
  | [
      "🤖 AI 专线", "🛡️ AI 自动容灾", "⚡ IGG-US-稳态", "⚡ IGG-JP/SG-稳态",
      "🌐 日常海外代理", "⚡ IGG-海外优选", "OSCAR · 海外办公", "OSCAR · 开发下载",
      "OSCAR · 海外运营", "OSCAR · 影音", "🍎 苹果与微软"
    ] as $expected_groups
  | ["direct", "reject", "rejectdrop", "pass", "compatible", "dns"] as $bad_types
  | $expected_groups
  | map(. as $gname |
      if ($p.proxies | has($gname)) | not then
        {name: $gname, present: false, ok: false, reason: "missing_group"}
      else
        ($p.proxies[$gname]) as $g
        | ($g.now // null) as $n
        | (if ($n != null and ($all | has($n))) then $all[$n].alive else null end) as $target_alive
        | resolve($all; $gname; 10) as $r
        | (($r.info.type // "") | ascii_downcase) as $ltype
        | (if ($g.type == "URLTest" or $g.type == "Fallback") then (($g.fixed // "") != "") else false end) as $has_fixed
        | (if $gname == "🛡️ AI 自动容灾" then
             ((($g.all // [])[0:2] == ["AWS-SanJose-Reality", "AWS-SanJose-Hy2"])
              and leaf_url_ok($all["AWS-SanJose-Reality"]; $hurl)
              and leaf_url_ok($all["AWS-SanJose-Hy2"]; $hurl)
              and any((($g.all // [])[2:])[]; . as $c | ($igg_set[$c] == true) and leaf_url_ok($all[$c]; $hurl) and (($bad_types | index((($all[$c].type // "") | ascii_downcase))) == null)))
           else true end) as $fb_backups_ok
        | (
            if ($n == null or $n == "" or $n == "COMPATIBLE" or $n == "REJECT") then "invalid_selection"
            elif ($g.alive != true) then "group_not_alive"
            elif (($sel_defaults | has($gname)) and ($n != $sel_defaults[$gname])) then "selector_drifted"
            elif $has_fixed then "stale_fixed_selection"
            elif ($fb_backups_ok | not) then "failover_backups_unhealthy"
            elif ($r.leaf | startswith("<")) or ($r.leaf == "COMPATIBLE") or ($r.leaf == "REJECT") then "invalid_leaf"
            elif ($gname == "🍎 苹果与微软" and $r.leaf == "DIRECT" and $ltype == "direct") then "ok"
            elif ($r.leaf == "DIRECT") or ($bad_types | index($ltype) != null) then "forbidden_leaf_type"
            elif (leaf_url_ok($r.info; $hurl) | not) then "leaf_url_unhealthy"
            else "ok"
            end
          ) as $reason
        | {
            name: $gname,
            present: true,
            type: $g.type,
            group_alive: $g.alive,
            target_alive: $target_alive,
            leaf_type: $ltype,
            has_fixed: $has_fixed,
            ok: ($reason == "ok"),
            reason: $reason
          }
      end
    )
')
printf '%s\n' "$POLICY_REPORT" | jq .
BAD_GROUPS=$(printf '%s\n' "$POLICY_REPORT" | jq '[.[] | select(.ok != true)] | length')
if [ "${BAD_GROUPS:-0}" -gt 0 ]; then
  printf 'FAIL: %s of 11 expected managed groups failed strict health check\n' "$BAD_GROUPS" >&2
  FAILED=1
fi

printf '[DNS anti-poisoning check]\n'
DNS_JSON=$(curl -q --fail --max-time 10 --silent --unix-socket "$CV_MIHOMO_SOCKET" 'http://localhost/dns/query?name=codex-cloud-environments.chatgpt.com&type=A')
printf '%s\n' "$DNS_JSON" | jq '{status: .Status, answerCount: ([.Answer[]? | select(.type == 1)] | length), hasFakeIp: any(.Answer[]? | select(.type == 1) | .data; startswith("198.18.") or startswith("198.19."))}'
if ! printf '%s\n' "$DNS_JSON" | jq -e '
  def is_bad_overseas_ip:
    split(".") | map(tonumber) as $o
    | if ($o | length) != 4 then true
      elif $o[0] == 0 or $o[0] == 10 or $o[0] == 127 or $o[0] >= 224 then true
      elif $o[0] == 100 and ($o[1] >= 64 and $o[1] <= 127) then true
      elif $o[0] == 169 and $o[1] == 254 then true
      elif $o[0] == 172 and ($o[1] >= 16 and $o[1] <= 31) then true
      elif $o[0] == 192 and $o[1] == 0 and $o[2] == 2 then true
      elif $o[0] == 192 and $o[1] == 168 then true
      elif $o[0] == 198 and ($o[1] == 18 or $o[1] == 19) then true
      elif $o[0] == 198 and $o[1] == 51 and $o[2] == 100 then true
      elif $o[0] == 203 and $o[1] == 0 and $o[2] == 113 then true
      elif ($o[0] == 31 and $o[1] == 13) or ($o[0] == 162 and $o[1] == 125) then true
      else false
      end;
  (.Status == 0)
  and (([.Answer[]? | select(.type == 1)] | length) > 0)
  and (all(.Answer[]? | select(.type == 1) | .data; is_bad_overseas_ip | not))
' >/dev/null; then
  printf 'FAIL: overseas DNS query returned empty, fake-IP, CGNAT/private/RFC5737, or poisoned answer\n' >&2
  FAILED=1
fi

if [ "$FAILED" -ne 0 ]; then
  printf '[Result]\nAudit FAILED. See stderr diagnostics above.\n' >&2
  exit 1
fi

printf '[Result]\nRead-only audit PASSED. No settings were changed.\n'

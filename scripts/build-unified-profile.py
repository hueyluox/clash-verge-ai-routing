#!/usr/bin/env python3
"""
构建 Oscar 的统一 Clash Verge Rev / Mihomo 主力配置文件（AWS 圣何塞主力 + IGG 自动容灾）。

设计原则：
1. 公共仓库只保存通用的架构、分流、DNS、TUN、Sniffer 与容灾逻辑；
2. 订阅链接、节点凭据、私有服务器 IP 与业务直连域名严格从 .local/ 注入，绝不入库；
3. 生成后可直接调用本机 verge-mihomo -t 做内核语法与规则合法性校验。
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_AWS_NODES = REPO_ROOT / ".local" / "aws-sanjose-nodes.yaml"
DEFAULT_PRIVATE_CFG = REPO_ROOT / ".local" / "unified-private.yaml"
DEFAULT_MIHOMO_BIN = pathlib.Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
DEFAULT_CV_DIR = pathlib.Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"

RULE_SOURCE_GEOSITE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/"
RULE_SOURCE_GEOIP = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/"

GROUP_AI = "🤖 AI 专线"
GROUP_AI_FAILOVER = "🛡️ AI 自动容灾"
GROUP_IGG_US = "⚡ IGG-US-稳态"
GROUP_IGG_JPSG = "⚡ IGG-JP/SG-稳态"
GROUP_IGG_AUTO = "⚡ IGG-海外优选"
GROUP_DAILY = "🌐 日常海外代理"
GROUP_OFFICE = "OSCAR · 海外办公"
GROUP_DEV = "OSCAR · 开发下载"
GROUP_OPS = "OSCAR · 海外运营"
GROUP_MEDIA = "OSCAR · 影音"
GROUP_APPLE_MS = "🍎 苹果与微软"

HEALTH_CHECK_URL = "https://cp.cloudflare.com/generate_204"
HEALTH_CHECK_EXPECTED_STATUS = "204"

# 统一节点筛选正则（裸片断不含顶层 (?i)，拼装时在最前统一加 (?i)，兼顾 Go RE2/regexp2 与 Python 3.14 re）
_SHARED_REGION_EXCLUDE_BODY = (
    r"(?:^|[^a-z])(?:hk|hkg|mo)(?:[^a-z0-9]|$)|"
    r"(?:^|[^a-z])(?:hk|hkg|mo)\d+|"
    r"香港|澳门|澳門|macau|hong\s*kong"
)
_SHARED_BAD_NODE_EXCLUDE_BODY = (
    r"过期|到期|流量|重置|官网|套餐|剩余|"
    r"(?:西雅图|seattle)\s*[-–]?\s*0?(?:3|5|15)\b|"
    r"AI\s*专线|鲨鱼\s*2|"
    r"(?:新加坡|singapore)\s*[-–]?\s*0?6\b|"
    r"(?:日本|japan)\s*[-–]?\s*0?[67](?:\b|号|线|線)|"
    r"(?:东京|tokyo)\s*[-–]?\s*10\b"
)
_TW_AUTO_EXCLUDE_BODY = (
    r"(?:^|[^a-z])tw(?:[^a-z0-9]|$)|"
    r"(?:^|[^a-z])tw\d+|"
    r"台湾|台灣|台北|taiwan|taipei"
)
_JPSG_SLOW_SG_EXCLUDE_BODY = (
    r"(?:新加坡|singapore)\s*[-–]?\s*(?:NF\s*)?0?[1345]\b|"
    r"(?:新加坡|singapore|(?:^|[^a-z])sg)\s*[-–]?\s*NF\d*\b"
)
# 所有自动筛选组统一排除不稳定协议及任何伪装成 Direct/Reject/Compatible 的非代理类型
SAFE_PROXY_EXCLUDE_TYPE = "vmess|tuic|anytls|direct|reject|rejectdrop|pass|compatible|dns"

_US_NODE_FILTER_BODY = (
    r"(?:^|[^a-z])us(?:[^a-z0-9]|$)|"
    r"(?:^|[^a-z])us\d+|"
    r"美国|美國|洛杉矶|圣何塞|硅谷|西雅图|纽约|芝加哥|达拉斯|"
    r"united\s*states|san\s*jose|los\s*angeles|seattle|new\s*york"
)
_JPSG_NODE_FILTER_BODY = (
    r"(?:^|[^a-z])(?:jp|sg)(?:[^a-z0-9]|$)|"
    r"(?:^|[^a-z])(?:jp|sg)\d+|"
    r"日本|东京|大阪|新加坡|japan|tokyo|osaka|singapore"
)
US_NODE_FILTER = f"(?i){_US_NODE_FILTER_BODY}"
JPSG_NODE_FILTER = f"(?i){_JPSG_NODE_FILTER_BODY}"
US_NODE_EXCLUDE = f"(?i){_SHARED_REGION_EXCLUDE_BODY}|{_TW_AUTO_EXCLUDE_BODY}|{_SHARED_BAD_NODE_EXCLUDE_BODY}"
JPSG_NODE_EXCLUDE = (
    f"(?i){_SHARED_REGION_EXCLUDE_BODY}|{_TW_AUTO_EXCLUDE_BODY}|"
    f"{_SHARED_BAD_NODE_EXCLUDE_BODY}|{_JPSG_SLOW_SG_EXCLUDE_BODY}"
)
AUTO_NODE_EXCLUDE = (
    f"(?i){_SHARED_REGION_EXCLUDE_BODY}|{_TW_AUTO_EXCLUDE_BODY}|"
    f"{_SHARED_BAD_NODE_EXCLUDE_BODY}|{_JPSG_SLOW_SG_EXCLUDE_BODY}"
)
AI_FAILOVER_NODE_FILTER = f"(?i){_US_NODE_FILTER_BODY}|{_JPSG_NODE_FILTER_BODY}"
AI_FAILOVER_NODE_EXCLUDE = (
    f"(?i){_SHARED_REGION_EXCLUDE_BODY}|{_TW_AUTO_EXCLUDE_BODY}|"
    f"{_SHARED_BAD_NODE_EXCLUDE_BODY}|{_JPSG_SLOW_SG_EXCLUDE_BODY}"
)

# 严格对齐 Mihomo v1.19.33 common/utils/mbps.go StringToBps：仅接受无首尾空格的纯整数（可选标准单位后缀）
HY2_BANDWIDTH_RE = re.compile(
    r"^\d+(?:\s*(?:bps|Kbps|Mbps|Gbps|Tbps|Bps|KBps|MBps|GBps|TBps))?$"
)
UNSUPPORTED_HY2_KEYS = frozenset({"heartbeat"})
_SENSITIVE_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
_PUBLIC_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SAFE_LOG_IP_PREFIXES = (
    "127.", "10.", "172.16.", "192.168.", "198.18.", "198.19.", "198.51.100.", "203.0.113.", "192.0.2.", "100.64.", "0.0.0.0"
)


def sanitize_error_text(text: str, max_len: int = 800) -> str:
    """对报错文本执行统一脱敏：隐藏全部 URL 路径/凭据与非私有 IPv4，避免敏感信息进入日志或异常。"""
    def _mask_url(_m: re.Match[str]) -> str:
        return "<redacted-url>"

    def _mask_ip(m: re.Match[str]) -> str:
        ip = m.group(0)
        if ip in ("223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8", "100.100.100.100") or ip.startswith(_SAFE_LOG_IP_PREFIXES):
            return ip
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.*.*"

    out = _SENSITIVE_URL_RE.sub(_mask_url, text)
    out = _PUBLIC_IPV4_RE.sub(_mask_ip, out)
    return out[:max_len]

# (provider_id, kind: geosite|geoip, filename_stem, behavior)
MANAGED_RULE_PROVIDERS: list[tuple[str, str, str, str]] = [
    ("cv-ai-cn", "geosite", "category-ai-cn", "domain"),
    ("cv-ai-global", "geosite", "category-ai-chat-!cn", "domain"),
    ("oscar-feishu", "geosite", "feishu", "domain"),
    ("oscar-youtube", "geosite", "youtube", "domain"),
    ("oscar-github", "geosite", "github", "domain"),
    ("oscar-facebook", "geosite", "facebook", "domain"),
    ("oscar-instagram", "geosite", "instagram", "domain"),
    ("oscar-whatsapp", "geosite", "whatsapp", "domain"),
    ("oscar-twitter", "geosite", "twitter", "domain"),
    ("oscar-linkedin", "geosite", "linkedin", "domain"),
    ("oscar-telegram", "geosite", "telegram", "domain"),
    ("oscar-telegram-ip", "geoip", "telegram", "ipcidr"),
    ("oscar-apple-cn", "geosite", "apple-cn", "domain"),
    ("oscar-apple", "geosite", "apple", "domain"),
    ("oscar-microsoft-cn", "geosite", "microsoft@cn", "domain"),
    ("oscar-microsoft", "geosite", "microsoft", "domain"),
    ("oscar-google", "geosite", "google", "domain"),
    ("oscar-cn", "geosite", "cn", "domain"),
    ("oscar-dev", "geosite", "category-dev", "domain"),
    ("oscar-cn-ip", "geoip", "cn", "ipcidr"),
]


def load_aws_nodes(path: pathlib.Path) -> list[dict[str, Any]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("proxies"), list):
        nodes = raw["proxies"]
    elif isinstance(raw, list):
        nodes = raw
    else:
        raise ValueError(f"无法从 {path} 解析 AWS 节点列表（期望 proxies 数组或顶层数组）。")
    if not nodes:
        raise ValueError(f"{path} 中的 AWS 节点列表为空。")
    # 严格校验 Hysteria2 参数合法性（对齐 Mihomo v1.19.33 StringToBps 并拒绝不支持的遗留键）
    for n in nodes:
        if str(n.get("type", "")).lower() == "hysteria2":
            bad_keys = sorted(UNSUPPORTED_HY2_KEYS.intersection(n.keys()))
            if bad_keys:
                raise ValueError(
                    f"节点 {n.get('name')} 包含 Mihomo v1.19.33 不支持的 Hysteria2 参数: {bad_keys}"
                )
            for field in ("up", "down"):
                if field not in n or n[field] is None:
                    continue
                val = n[field]
                if isinstance(val, bool):
                    raise ValueError(f"节点 {n.get('name')} 的 {field} 不能为布尔值")
                if isinstance(val, int):
                    if val <= 0:
                        raise ValueError(f"节点 {n.get('name')} 的 {field}={val!r} 必须为正整数")
                    continue
                if not isinstance(val, str) or not HY2_BANDWIDTH_RE.match(val):
                    raise ValueError(
                        f"节点 {n.get('name')} 的 {field}={val!r} 不符合 Mihomo StringToBps 严格整数格式"
                        "（示例：'30' / '30 Mbps' / '1 Gbps'，禁止小数、首尾空格、小写 mbps/gbps 或全大写 MBPS）"
                    )
    return nodes


def build_tun_config(tailscale_ipv6_cidr: str | None = None) -> dict[str, Any]:
    exclude = [
        "100.64.0.0/10",
        "100.100.100.100/32",
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "fc00::/7",
    ]
    if tailscale_ipv6_cidr and tailscale_ipv6_cidr not in exclude:
        exclude.append(tailscale_ipv6_cidr)
    return {
        "enable": True,
        "stack": "mixed",
        "auto-route": True,
        "strict-route": False,
        "auto-detect-interface": True,
        "dns-hijack": ["any:53", "tcp://any:53"],
        "route-exclude-address": exclude,
    }


def detect_tailscale_interface(magicdns_ip: str = "100.100.100.100") -> str | None:
    """在 macOS 上自动探测 Tailscale MagicDNS 所在虚拟网卡（如 utun4），避免 TUN auto-detect-interface 错绑物理口。"""
    if sys.platform != "darwin":
        return None
    try:
        r = subprocess.run(["route", "-n", "get", magicdns_ip], capture_output=True, text=True, timeout=3)
        if r.returncode != 0:
            return None
        m = re.search(r"^\s*interface:\s*(utun\d+)\s*$", r.stdout, re.M)
        return m.group(1) if m else None
    except Exception:
        return None


def build_dns_config(
    tailscale_magicdns: str = "100.100.100.100",
    tailscale_interface: str | None = None,
) -> dict[str, Any]:
    cn_doh = [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query",
    ]
    # 海外 DoH 显式走 AI 自动容灾（首选自有 AWS 干净出口，避开 IGG 部分机场节点主动屏蔽/劫持 DoH；规则集下载已分流至日常海外，不会拥堵）
    overseas_doh = [
        f"https://cloudflare-dns.com/dns-query#{GROUP_AI_FAILOVER}",
        f"https://dns.google/dns-query#{GROUP_AI_FAILOVER}",
    ]
    ts_server = f"{tailscale_magicdns}#{tailscale_interface}" if tailscale_interface else tailscale_magicdns
    return {
        "enable": True,
        "ipv6": False,
        "prefer-h3": False,
        "respect-rules": True,
        "use-hosts": True,
        "use-system-hosts": True,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter-mode": "blacklist",
        "fake-ip-filter": [
            "localhost",
            "*.localhost",
            "*.lan",
            "*.local",
            "*.home.arpa",
            "*.arpa",
            "*.ts.net",
            "+.ts.net",
            "+.tailscale.com",
            "+.tailscale.io",
            "time.*.com",
            "time.*.gov",
            "time.*.edu.cn",
            "time.*.apple.com",
            "time.apple.com",
            "ntp.*.com",
            "*.ntp.org.cn",
            "+.pool.ntp.org",
            "+.stun.*.*",
            "+.stun.*.*.*",
            "+.stun.*.*.*.*",
            "+.push.apple.com",
            "push.apple.com",
            "+.ess.apple.com",
            "mesu.apple.com",
            "swscan.apple.com",
            "swcdn.apple.com",
            "captive.apple.com",
            "connectivitycheck.gstatic.com",
            "www.msftconnecttest.com",
            "*.msftncsi.com",
            "localhost.ptlogin2.qq.com",
            "localhost.sec.qq.com",
            "+.weixin.qq.com",
            "+.market.xiaomi.com",
            "Mijia Cloud",
        ],
        "default-nameserver": [
            "223.5.5.5",
            "119.29.29.29",
        ],
        "proxy-server-nameserver": list(cn_doh),
        "direct-nameserver": list(cn_doh),
        "direct-nameserver-follow-policy": True,
        "nameserver": list(cn_doh),
        "fallback": list(overseas_doh),
        "fallback-filter": {
            "geoip": True,
            "geoip-code": "CN",
            "ipcidr": [
                "240.0.0.0/4",
                "0.0.0.0/32",
                "127.0.0.1/32",
            ],
            "domain": [
                "+.chatgpt.com",
                "+.openai.com",
                "+.anthropic.com",
                "+.claude.ai",
                "+.claude.com",
                "+.google.com",
                "+.googleapis.com",
                "+.github.com",
                "+.youtube.com",
                "+.facebook.com",
                "+.twitter.com",
                "+.x.com",
                "+.telegram.org",
                "+.cursor.com",
                "+.cursor.sh",
            ],
        },
        "nameserver-policy": {
            "+.ts.net": [ts_server],
            "+.tailscale.com": list(cn_doh),
            "+.tailscale.io": list(cn_doh),
            # 关键海外 AI 域显式置于国内规则集之前，避免跨规则集交叉收录时错走国内 DNS
            "+.chatgpt.com": list(overseas_doh),
            "+.openai.com": list(overseas_doh),
            "+.anthropic.com": list(overseas_doh),
            "+.claude.ai": list(overseas_doh),
            "+.claude.com": list(overseas_doh),
            "+.googleapis.com": list(overseas_doh),
            "+.antigravity.google": list(overseas_doh),
            "+.antigravity-unleash.goog": list(overseas_doh),
            "+.cursor.com": list(overseas_doh),
            "+.cursor.sh": list(overseas_doh),
            "+.orca.dev": list(overseas_doh),
            "+.onorca.dev": list(overseas_doh),
            "rule-set:oscar-cn,oscar-feishu,oscar-apple-cn,oscar-microsoft-cn,cv-ai-cn": list(cn_doh),
            "rule-set:cv-ai-global,oscar-google,oscar-github,oscar-youtube,oscar-telegram": list(overseas_doh),
        },
    }


def build_sniffer_config() -> dict[str, Any]:
    return {
        "enable": True,
        "force-dns-mapping": True,
        "parse-pure-ip": True,
        "override-destination": True,
        "sniff": {
            "HTTP": {
                "ports": [80, "8080-8880"],
                "override-destination": True,
            },
            "TLS": {
                "ports": [443, 8443],
            },
            "QUIC": {
                "ports": [443, 8443],
            },
        },
        "skip-domain": [
            "Mijia Cloud",
            "+.push.apple.com",
            "+.ts.net",
            "dlg.io.mi.com",
            "+.oray.com",
            "+.sunlogin.net",
        ],
    }


def build_rule_providers() -> dict[str, dict[str, Any]]:
    providers: dict[str, dict[str, Any]] = {}
    for pid, kind, stem, behavior in MANAGED_RULE_PROVIDERS:
        base = RULE_SOURCE_GEOSITE if kind == "geosite" else RULE_SOURCE_GEOIP
        providers[pid] = {
            "type": "http",
            "behavior": behavior,
            "format": "mrs",
            "interval": 86400,
            # 规则集刷新走日常海外代理，避免 20 个规则集并发打爆 AWS AI 专线
            "proxy": GROUP_DAILY,
            "path": f"./ruleset/{pid}.mrs",
            "url": f"{base}{stem}.mrs",
        }
    return providers


def build_rules(private_cfg: dict[str, Any]) -> list[str]:
    rules: list[str] = []

    def add_exact(domains: list[str], target: str) -> None:
        for d in domains:
            rules.append(f"DOMAIN,{d},{target}")

    def add_suffix(domains: list[str], target: str) -> None:
        for d in domains:
            rules.append(f"DOMAIN-SUFFIX,{d},{target}")

    def add_cidr(cidrs: list[str], target: str, v6: bool = False) -> None:
        prefix = "IP-CIDR6" if v6 else "IP-CIDR"
        for c in cidrs:
            rules.append(f"{prefix},{c},{target},no-resolve")

    # ------------------------------------------------------------------
    # 第 0 层：本机 / 局域网 / Tailscale / 自有服务器 / 精准业务直连
    # ------------------------------------------------------------------
    add_exact(["localhost"], "DIRECT")
    add_suffix(
        ["localhost", "local", "lan", "home.arpa", "ts.net", "tailscale.com", "tailscale.io"],
        "DIRECT",
    )
    add_cidr(
        [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "100.100.100.100/32",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ],
        "DIRECT",
    )
    add_cidr(["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"], "DIRECT", v6=True)

    # 私有服务器 IP 与精准业务域名（从 .local 注入，不入公开仓库）
    add_cidr(list(private_cfg.get("direct_cidrs") or []), "DIRECT")
    add_exact(list(private_cfg.get("direct_exact_domains") or []), "DIRECT")
    add_suffix(list(private_cfg.get("direct_suffix_domains") or []), "DIRECT")

    # 订阅与加密 DNS 引导防环路（海外 DoH 显式走 AI 自动容灾，避开 IGG 部分机场节点屏蔽/劫持 DoH）
    igg_host = private_cfg.get("igg_subscription_host")
    if igg_host:
        add_exact([igg_host], "DIRECT")
    add_suffix(["alidns.com", "doh.pub"], "DIRECT")
    add_cidr(["1.1.1.1/32", "8.8.8.8/32"], GROUP_AI_FAILOVER)
    add_exact(["dns.google", "cloudflare-dns.com"], GROUP_AI_FAILOVER)

    # ------------------------------------------------------------------
    # 第 1 层：国内 AI 与办公/生活静态直连兜底
    # ------------------------------------------------------------------
    rules.append("RULE-SET,cv-ai-cn,DIRECT")
    rules.append("RULE-SET,oscar-feishu,DIRECT")
    add_suffix(
        [
            "feishu.cn",
            "feishucdn.com",
            "feishuimg.com",
            "feishupkg.com",
            "larkoffice.com",
            "larksuite.com",
            "biji.com",
            "deepseek.com",
            "doubao.com",
            "kimi.com",
            "moonshot.cn",
            "amap.com",
            "weixin.qq.com",
            "wechat.com",
            "servicewechat.com",
            "qq.com",
            "tencent.com",
            "qcloud.com",
            "myqcloud.com",
            "aliyun.com",
            "aliyuncs.com",
            "alipay.com",
            "taobao.com",
            "tmall.com",
            "jd.com",
            "bilibili.com",
            "icloud.com.cn",
            "apple.com.cn",
            "amemv.com",
            "douyin.com",
            "douyinpic.com",
            "douyincdn.com",
            "douyinvod.com",
            "douyinstatic.com",
            "bytedance.com",
            "byteimg.com",
            "bytegecko.com",
            "ecombdapi.com",
            "qishui.com",
        ],
        "DIRECT",
    )

    # 仅针对明确需要 TCP 回退的海外 AI / Google / YouTube / GitHub 拦截 QUIC (UDP 443)，
    # 彻底避免误伤未收录国内域名、纯 IP 国内服务、银行/微信/飞书或 Tailscale UDP 流量
    rules.append(
        "AND,((NETWORK,UDP),(DST-PORT,443),(OR,("
        "(RULE-SET,cv-ai-global),(RULE-SET,oscar-youtube),(RULE-SET,oscar-google),(RULE-SET,oscar-github),"
        "(DOMAIN-SUFFIX,chatgpt.com),(DOMAIN-SUFFIX,openai.com),(DOMAIN-SUFFIX,anthropic.com),"
        "(DOMAIN-SUFFIX,googleapis.com),(DOMAIN-SUFFIX,youtube.com),(DOMAIN-SUFFIX,googlevideo.com)"
        "))),REJECT"
    )

    # ------------------------------------------------------------------
    # 第 2 层：国际 AI + Codex + Antigravity + Cursor + Copilot + Orca + Packy
    # ------------------------------------------------------------------
    rules.append(f"RULE-SET,cv-ai-global,{GROUP_AI}")
    add_suffix(
        [
            "api.fan",
            "packyapi.com",
            "packyapi.ai",
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "chatgpt.site",
            "chatgpt-team.site",
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "grok.com",
            "x.ai",
            "gemini.google.com",
            "aistudio.google.com",
            "ai.google.dev",
            "notebooklm.google.com",
            "notebooklm.google",
            "generativelanguage.googleapis.com",
            "aida.googleapis.com",
            "client6.google.com",
            "clients6.google.com",
            "antigravity.google",
            "antigravity.googleapis.com",
            "antigravity-pa.googleapis.com",
            "antigravity-unleash.goog",
            "aicode.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "cursor.com",
            "cursor.sh",
            "githubcopilot.com",
            "orca.dev",
            "onorca.dev",
            "statsig.com",
            "statsigapi.net",
            "featureassets.org",
            "featuregates.org",
            "identrust.com",
        ],
        GROUP_AI,
    )
    add_exact(["challenges.cloudflare.com", "client-api.arkoselabs.com"], GROUP_AI)

    # ------------------------------------------------------------------
    # 第 3 层：场景规则集（YouTube 需在 Google 之前，oscar-cn 需在 dev 之前）
    # ------------------------------------------------------------------
    add_suffix(["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"], GROUP_MEDIA)
    add_exact(["youtubei.googleapis.com", "youtube.googleapis.com"], GROUP_MEDIA)
    rules.append(f"RULE-SET,oscar-youtube,{GROUP_MEDIA}")

    add_suffix(["github.com", "githubusercontent.com", "githubassets.com", "github.io", "ghcr.io"], GROUP_DEV)
    rules.append(f"RULE-SET,oscar-github,{GROUP_DEV}")

    add_suffix(
        [
            "facebook.com",
            "facebook.net",
            "fbcdn.net",
            "fbsbx.com",
            "meta.com",
            "instagram.com",
            "cdninstagram.com",
            "whatsapp.com",
            "whatsapp.net",
            "twitter.com",
            "x.com",
            "twimg.com",
            "t.co",
            "linkedin.com",
            "licdn.com",
        ],
        GROUP_OPS,
    )
    for rs in ("oscar-facebook", "oscar-instagram", "oscar-whatsapp", "oscar-twitter", "oscar-linkedin"):
        rules.append(f"RULE-SET,{rs},{GROUP_OPS}")

    rules.append(f"RULE-SET,oscar-telegram,{GROUP_DAILY}")
    rules.append(f"RULE-SET,oscar-telegram-ip,{GROUP_DAILY},no-resolve")

    rules.append("RULE-SET,oscar-apple-cn,DIRECT")
    rules.append("RULE-SET,oscar-microsoft-cn,DIRECT")
    rules.append(f"RULE-SET,oscar-apple,{GROUP_APPLE_MS}")
    rules.append(f"RULE-SET,oscar-microsoft,{GROUP_APPLE_MS}")

    rules.append(f"RULE-SET,oscar-google,{GROUP_OFFICE}")
    add_suffix(
        [
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "gmail.com",
            "ggpht.com",
            "notion.so",
            "notion.site",
            "notion.com",
            "notion-static.com",
            "figma.com",
            "figmausercontent.com",
            "canva.com",
            "slack.com",
            "slack-edge.com",
        ],
        GROUP_OFFICE,
    )

    # 国内站点规则集（先于开发集合，保国内镜像站直连）
    rules.append("RULE-SET,oscar-cn,DIRECT")

    # 开发建站工具
    add_suffix(
        [
            "npmjs.org",
            "npmjs.com",
            "nodejs.org",
            "python.org",
            "pypi.org",
            "pythonhosted.org",
            "astral.sh",
            "docker.com",
            "docker.io",
            "go.dev",
            "golang.org",
            "pub.dev",
            "dart.dev",
            "flutter.dev",
            "vercel.com",
            "vercel.app",
            "netlify.com",
            "netlify.app",
            "supabase.com",
            "supabase.co",
            "cloudflare.com",
            "workers.dev",
            "pages.dev",
        ],
        GROUP_DEV,
    )
    rules.append(f"RULE-SET,oscar-dev,{GROUP_DEV}")

    # 第 4 层：中国大陆 IP 兜底（绝对不加 no-resolve，确保未收录国内域名也能直连！）
    rules.append("RULE-SET,oscar-cn-ip,DIRECT")
    rules.append(f"MATCH,{GROUP_DAILY}")

    # 去重并保持顺序
    seen: set[str] = set()
    deduped: list[str] = []
    for r in rules:
        if r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped


def build_unified_config(
    aws_nodes: list[dict[str, Any]],
    private_cfg: dict[str, Any],
) -> dict[str, Any]:
    igg_url = private_cfg.get("igg_subscription_url")
    if not igg_url:
        raise ValueError("private_cfg 缺少 igg_subscription_url。")

    aws_names = [n["name"] for n in aws_nodes]
    if not aws_names:
        raise ValueError("AWS 节点为空。")

    # 优先顺序：Reality (TCP 443) -> Hy2 (UDP 443) -> 其他 AWS 节点
    ordered_aws: list[str] = []
    for preferred in ("AWS-SanJose-Reality", "AWS-SanJose-Hy2"):
        if preferred in aws_names:
            ordered_aws.append(preferred)
    for n in aws_names:
        if n not in ordered_aws:
            ordered_aws.append(n)

    proxy_providers = {
        "igg-sub": {
            "type": "http",
            "url": igg_url,
            "path": "./proxies/igg-sub.yaml",
            "interval": 86400,
            "proxy": "DIRECT",
            "header": {
                "User-Agent": ["clash-verge/v2.5.10"],
            },
            "override": {
                "additional-prefix": "[IGG] ",
            },
            "health-check": {
                "enable": True,
                "url": HEALTH_CHECK_URL,
                "expected-status": HEALTH_CHECK_EXPECTED_STATUS,
                "interval": 300,
                "timeout": 5000,
                "lazy": False,
            },
        }
    }

    proxy_groups = [
        {
            # AI 专线严禁包含可间接通向 DIRECT 的日常代理组，杜绝 AI 流量意外直连中国
            "name": GROUP_AI,
            "type": "select",
            "proxies": [GROUP_AI_FAILOVER, *ordered_aws, GROUP_IGG_US, GROUP_IGG_JPSG],
        },
        {
            # 扁平 fallback：内联 AWS 双线最优先，其后直接挂载过滤后的 IGG 美/日/新健康节点，
            # 避免在 fallback 内嵌套 url-test 组导致开机瞬间撞上空组并缓存 120s alive=false 的竞态。
            "name": GROUP_AI_FAILOVER,
            "type": "fallback",
            "url": HEALTH_CHECK_URL,
            "expected-status": HEALTH_CHECK_EXPECTED_STATUS,
            "interval": 120,
            "timeout": 5000,
            "lazy": False,
            "empty-fallback": "REJECT",
            "proxies": [*ordered_aws],
            "use": ["igg-sub"],
            "filter": AI_FAILOVER_NODE_FILTER,
            "exclude-filter": AI_FAILOVER_NODE_EXCLUDE,
            "exclude-type": SAFE_PROXY_EXCLUDE_TYPE,
        },
        {
            "name": GROUP_IGG_US,
            "type": "url-test",
            "url": HEALTH_CHECK_URL,
            "expected-status": HEALTH_CHECK_EXPECTED_STATUS,
            "interval": 300,
            "timeout": 5000,
            "tolerance": 100,
            "lazy": False,
            # 空组严禁默认退化回 COMPATIBLE (DIRECT)，宁可 REJECT 让上层感知异常
            "empty-fallback": "REJECT",
            "use": ["igg-sub"],
            "filter": US_NODE_FILTER,
            "exclude-filter": US_NODE_EXCLUDE,
            "exclude-type": SAFE_PROXY_EXCLUDE_TYPE,
        },
        {
            "name": GROUP_IGG_JPSG,
            "type": "url-test",
            "url": HEALTH_CHECK_URL,
            "expected-status": HEALTH_CHECK_EXPECTED_STATUS,
            "interval": 300,
            "timeout": 5000,
            "tolerance": 100,
            "lazy": False,
            "empty-fallback": "REJECT",
            "use": ["igg-sub"],
            "filter": JPSG_NODE_FILTER,
            "exclude-filter": JPSG_NODE_EXCLUDE,
            "exclude-type": SAFE_PROXY_EXCLUDE_TYPE,
        },
        {
            # 全部海外一条线默认优先走 AWS 圣何塞（🛡️ AI 自动容灾：Reality -> Hy2 -> IGG 备胎），IGG 仅作断线自动兜底
            "name": GROUP_DAILY,
            "type": "select",
            "proxies": [GROUP_AI_FAILOVER, *ordered_aws, GROUP_IGG_AUTO, GROUP_IGG_US, GROUP_IGG_JPSG, "DIRECT"],
            "use": ["igg-sub"],
        },
        {
            "name": GROUP_IGG_AUTO,
            "type": "url-test",
            "url": HEALTH_CHECK_URL,
            "expected-status": HEALTH_CHECK_EXPECTED_STATUS,
            "interval": 300,
            "timeout": 5000,
            "tolerance": 80,
            "lazy": False,
            # 若机场改名/停服导致自动组筛空，兜底到具体存在的 AWS 节点，绝不退化为 DIRECT
            "empty-fallback": ordered_aws[0],
            "use": ["igg-sub"],
            "exclude-filter": AUTO_NODE_EXCLUDE,
            "exclude-type": SAFE_PROXY_EXCLUDE_TYPE,
        },
        {
            "name": GROUP_OFFICE,
            "type": "select",
            "proxies": [GROUP_AI, GROUP_DAILY, *ordered_aws, GROUP_IGG_US, GROUP_IGG_JPSG],
            "use": ["igg-sub"],
        },
        {
            # 开发大下载（GitHub/npm/Docker/PyPI 等）默认走 IGG 海外优选，避免吃爆 AWS 100GB 免费出网额度
            "name": GROUP_DEV,
            "type": "select",
            "proxies": [GROUP_IGG_AUTO, GROUP_DAILY, GROUP_AI, *ordered_aws, "DIRECT"],
            "use": ["igg-sub"],
        },
        {
            "name": GROUP_OPS,
            "type": "select",
            "proxies": [GROUP_DAILY, GROUP_AI, *ordered_aws, GROUP_IGG_US, GROUP_IGG_JPSG],
            "use": ["igg-sub"],
        },
        {
            # YouTube 等高清影音默认走 IGG 海外优选，把 AWS 圣何塞月出网压在 100GB 免费额度内
            "name": GROUP_MEDIA,
            "type": "select",
            "proxies": [GROUP_IGG_AUTO, GROUP_DAILY, GROUP_IGG_JPSG, GROUP_IGG_US, *ordered_aws],
            "use": ["igg-sub"],
        },
        {
            "name": GROUP_APPLE_MS,
            "type": "select",
            "proxies": ["DIRECT", GROUP_DAILY, GROUP_AI, *ordered_aws],
        },
    ]

    ts_dns = str(private_cfg.get("tailscale_magicdns_server", "100.100.100.100"))
    if "tailscale_interface" in private_cfg:
        ts_iface = str(private_cfg["tailscale_interface"]).strip() or None
    else:
        ts_iface = detect_tailscale_interface(ts_dns)
    dns_cfg = build_dns_config(ts_dns, tailscale_interface=ts_iface)

    # 校验 DNS 中所有 #fragment 引用的代理组名全部存在（仅允许 Tailscale MagicDNS 绑定真实 utun 接口）
    valid_targets = {g["name"] for g in proxy_groups} | set(aws_names) | {"DIRECT", "REJECT"}

    def _check_dns_refs(entries: list[str]) -> None:
        for item in entries:
            if "#" in item:
                head, frag = item.split("#", 1)
                if head == ts_dns and re.fullmatch(r"utun\d+", frag):
                    continue
                if frag not in valid_targets:
                    raise ValueError(f"DNS 条目 {item!r} 引用了不存在的代理/策略组名: {frag!r}")

    for key in ("default-nameserver", "proxy-server-nameserver", "direct-nameserver", "nameserver", "fallback"):
        if isinstance(dns_cfg.get(key), list):
            _check_dns_refs(dns_cfg[key])
    for pol_list in (dns_cfg.get("nameserver-policy") or {}).values():
        if isinstance(pol_list, list):
            _check_dns_refs(pol_list)

    return {
        "mixed-port": 7897,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "strict",
        "keep-alive-idle": 15,
        "keep-alive-interval": 15,
        "geodata-mode": False,
        "profile": {
            "store-selected": True,
            "store-fake-ip": True,
        },
        "sniffer": build_sniffer_config(),
        "tun": build_tun_config(private_cfg.get("tailscale_ipv6_cidr")),
        "dns": dns_cfg,
        "proxies": aws_nodes,
        "proxy-providers": proxy_providers,
        "proxy-groups": proxy_groups,
        "rule-providers": build_rule_providers(),
        "rules": build_rules(private_cfg),
    }


def validate_with_mihomo(config_yaml: str, mihomo_bin: pathlib.Path, cv_dir: pathlib.Path) -> None:
    if not mihomo_bin.exists():
        raise FileNotFoundError(f"未找到 Mihomo 内核：{mihomo_bin}")
    with tempfile.TemporaryDirectory(prefix="mihomo-check-") as td:
        tmp = pathlib.Path(td)
        # 复用已有 GeoIP 与规则集缓存，避免 -t 联网或找不到 Country.mmdb
        for fname in ("Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"):
            src = cv_dir / fname
            if src.exists():
                shutil.copy2(src, tmp / fname)
        if (cv_dir / "ruleset").exists():
            shutil.copytree(cv_dir / "ruleset", tmp / "ruleset")
        # 预填一个本地 igg-sub 缓存副本，让 -t 离线也能校验 proxy-provider 正则与节点筛选
        igg_cached = cv_dir / "profiles" / "RpcYR0JrC2Bs.yaml"
        if igg_cached.exists():
            (tmp / "proxies").mkdir(parents=True, exist_ok=True)
            shutil.copy2(igg_cached, tmp / "proxies" / "igg-sub.yaml")
        cfg_file = tmp / "config.yaml"
        cfg_file.write_text(config_yaml, encoding="utf-8")
        proc = subprocess.run(
            [str(mihomo_bin), "-t", "-d", str(tmp), "-f", str(cfg_file)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        has_error_log = any(
            ("ERRO[" in ln or "level=error" in ln)
            for ln in combined.splitlines()
        )
        if proc.returncode != 0 or has_error_log:
            safe_msg = sanitize_error_text(combined)
            raise RuntimeError(
                f"Mihomo -t 校验失败 (code={proc.returncode}, has_error_log={has_error_log}):\n{safe_msg}"
            )


def render_yaml(config: dict[str, Any]) -> str:
    header = (
        "# Generated by clash-verge-ai-routing/scripts/build-unified-profile.py\n"
        "# Oscar 统一主力配置：AWS 圣何塞双协议主力 + IGG 自动容灾\n"
        "# 请勿手工直接编辑本文件；修改配置请改仓库脚本或 .local/ 私有文件后重新生成。\n\n"
    )
    return header + yaml.safe_dump(config, allow_unicode=True, sort_keys=False, width=120)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成并校验 Oscar 统一 Clash Verge 主力配置。")
    parser.add_argument("--aws-nodes", type=pathlib.Path, default=DEFAULT_AWS_NODES)
    parser.add_argument("--private-config", type=pathlib.Path, default=DEFAULT_PRIVATE_CFG)
    parser.add_argument("--output", type=pathlib.Path, default=None, help="输出 YAML 文件路径")
    parser.add_argument("--validate", action="store_true", help="调用本地 verge-mihomo -t 校验")
    parser.add_argument("--mihomo-bin", type=pathlib.Path, default=DEFAULT_MIHOMO_BIN)
    parser.add_argument("--cv-dir", type=pathlib.Path, default=DEFAULT_CV_DIR)
    args = parser.parse_args(argv)

    aws_nodes = load_aws_nodes(args.aws_nodes)
    private_cfg = yaml.safe_load(args.private_config.read_text(encoding="utf-8"))
    cfg = build_unified_config(aws_nodes, private_cfg)
    rendered = render_yaml(cfg)

    if args.validate:
        validate_with_mihomo(rendered, args.mihomo_bin, args.cv_dir)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # 出生即 0600 + fsync + os.replace 原子写入，避免先写明文后 chmod 的瞬时权限窗口
        fd, tmp_name = tempfile.mkstemp(prefix=f".{args.output.name}.tmp-", dir=str(args.output.parent))
        tmp_path = pathlib.Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(rendered.encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, args.output)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        print(
            f"OK: generated {args.output} "
            f"(proxies={len(cfg['proxies'])}, groups={len(cfg['proxy-groups'])}, "
            f"rule-providers={len(cfg['rule-providers'])}, rules={len(cfg['rules'])})"
        )
    else:
        print(
            f"OK: dry-run passed "
            f"(proxies={len(cfg['proxies'])}, groups={len(cfg['proxy-groups'])}, "
            f"rule-providers={len(cfg['rule-providers'])}, rules={len(cfg['rules'])})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

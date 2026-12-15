#!/usr/bin/env python3
"""
零侵入离线沙盒全链路验收脚本（不修改、不重启现网 Clash Verge）。

核心门禁（全部硬拦截，杜绝任何假通过）：
1. 使用 copy.deepcopy 保持与正式配置完全一致的 DNS nameserver-policy 顺序与规则顺序，仅监听 127.0.0.1（allow-lan=false）；
2. 校验 Mihomo 启动与运行期零 level=error；
3. 校验全部 20 个 rule-providers 已加载且 ruleCount > 0，igg-sub 已加载且 proxyCount > 0；
4. 递归解析全部 11 个策略组直至最终叶子节点：校验 7 个 Selector 默认指向、自动组 fixed 为空与候选完整、
   叶子真实代理类型非 Direct/Reject/Compatible、且叶子在 HEALTH_CHECK_URL 的 extra 测速记录确实 alive=true 且 delay>0；
5. 严检 DNS 防污染（Status==0、非空、全球单播、非 fake-IP/CGNAT/私有/污染段；精确目标比对完整集合）；
6. 严检 curl 隔离环境（-q + 清理代理环境变量 + --noproxy ""）、退出码（非零必败）与准确 HTTP 状态码；
7. 诚实区分 Codex TLS/边缘可达性 与 真实 RFC 6455 WSS 101 升级 + Echo 帧往返；
8. 真实自动容灾切换测试（主线黑洞自动切 Hy2；双 AWS 黑洞自动切健康 IGG 节点，零手动 PUT）+ 备选组分区出口校验 + 6 轮压测 + 官方 agy 精确匹配 OK；
9. 所有私有地址/域名严格从 .local/unified-private.yaml 注入，日志与异常统一脱敏。
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILDER_PATH = REPO_ROOT / "scripts" / "build-unified-profile.py"

spec = importlib.util.spec_from_file_location("build_unified_profile", BUILDER_PATH)
assert spec and spec.loader
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

ALL_MANAGED_GROUPS: tuple[str, ...] = (
    builder.GROUP_AI,
    builder.GROUP_AI_FAILOVER,
    builder.GROUP_IGG_US,
    builder.GROUP_IGG_JPSG,
    builder.GROUP_DAILY,
    builder.GROUP_IGG_AUTO,
    builder.GROUP_OFFICE,
    builder.GROUP_DEV,
    builder.GROUP_OPS,
    builder.GROUP_MEDIA,
    builder.GROUP_APPLE_MS,
)

EXPECTED_SELECTOR_DEFAULTS: dict[str, str] = {
    builder.GROUP_AI: builder.GROUP_AI_FAILOVER,
    builder.GROUP_DAILY: builder.GROUP_AI_FAILOVER,
    builder.GROUP_OFFICE: builder.GROUP_AI,
    builder.GROUP_DEV: builder.GROUP_IGG_AUTO,
    builder.GROUP_OPS: builder.GROUP_DAILY,
    builder.GROUP_MEDIA: builder.GROUP_IGG_AUTO,
    builder.GROUP_APPLE_MS: "DIRECT",
}

EXPECTED_GROUP_TYPES: dict[str, str] = {
    builder.GROUP_AI: "Selector",
    builder.GROUP_AI_FAILOVER: "Fallback",
    builder.GROUP_IGG_US: "URLTest",
    builder.GROUP_IGG_JPSG: "URLTest",
    builder.GROUP_DAILY: "Selector",
    builder.GROUP_IGG_AUTO: "URLTest",
    builder.GROUP_OFFICE: "Selector",
    builder.GROUP_DEV: "Selector",
    builder.GROUP_OPS: "Selector",
    builder.GROUP_MEDIA: "Selector",
    builder.GROUP_APPLE_MS: "Selector",
}

AUTO_GROUPS: tuple[str, ...] = (
    builder.GROUP_AI_FAILOVER,
    builder.GROUP_IGG_US,
    builder.GROUP_IGG_JPSG,
    builder.GROUP_IGG_AUTO,
)

AUTO_NO_HK_GROUPS: tuple[str, ...] = (
    builder.GROUP_AI,
    builder.GROUP_AI_FAILOVER,
    builder.GROUP_IGG_US,
    builder.GROUP_IGG_JPSG,
    builder.GROUP_IGG_AUTO,
)

FORBIDDEN_AUTO_LOCS = frozenset({"HK", "CN", "MO", "TW"})
FORBIDDEN_LEAF_TYPES = frozenset({"direct", "reject", "rejectdrop", "pass", "compatible", "dns"})
FORBIDDEN_REGION_NAME_RE = re.compile(
    r"(?i)(?:^|[^a-z])(?:hk|hkg|mo|tw)(?:[^a-z0-9]|$)|(?:^|[^a-z])(?:hk|hkg|mo|tw)\d+|"
    r"香港|澳门|澳門|macau|hong\s*kong|台湾|台灣|台北|taiwan|taipei"
)
POISON_CIDRS = (
    ipaddress.ip_network("31.13.64.0/18"),
    ipaddress.ip_network("162.125.0.0/16"),
    ipaddress.ip_network("199.16.156.0/22"),
    ipaddress.ip_network("199.59.148.0/22"),
    ipaddress.ip_network("128.121.0.0/16"),
    ipaddress.ip_network("192.133.77.0/24"),
)
FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
RFC6455_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def mask_ip(ip: str | None) -> str:
    if not ip:
        return "<none>"
    if ":" in ip:
        parts = ip.split(":")
        return f"{parts[0]}:****:{parts[-1]}"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return "<masked>"


def clean_curl_env() -> dict[str, str]:
    """清理所有继承自宿主 Shell 的代理环境变量，防止干扰显式代理与直连探测。"""
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        env.pop(k, None)
    return env


def api_json(
    port: int,
    secret: str,
    path: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: int = 12,
) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {secret}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    safe_path = path.split("?", 1)[0]
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code} on {method} {safe_path}") from e


def merge_proxy_catalog(proxies_map: dict[str, Any], providers_map: dict[str, Any] | None = None) -> dict[str, Any]:
    """合并顶层 /proxies 与 /providers/proxies 内的所有 provider 节点，确保叶子节点 alive 与 extra 可精确解析。"""
    merged = dict(proxies_map)
    for prov in (providers_map or {}).values():
        for item in prov.get("proxies") or []:
            name = item.get("name")
            if name and name not in merged:
                merged[name] = item
    return merged


def is_leaf_url_healthy(
    leaf_info: dict[str, Any],
    health_url: str = builder.HEALTH_CHECK_URL,
    *,
    max_age_seconds: int = 1800,
    now_dt: datetime.datetime | None = None,
) -> tuple[bool, str]:
    """
    严格检验真实代理叶子在 Mihomo v1.19.33 下的健康语义：
    不仅要求顶层 alive=True，更必须确认指定测速 URL 的 extra 记录 alive=True、delay>0、且测速时间戳新鲜。
    """
    if not isinstance(leaf_info, dict):
        return (False, "leaf_missing")
    if leaf_info.get("alive") is not True:
        return (False, "top_alive_false")
    extra = leaf_info.get("extra")
    if not isinstance(extra, dict) or health_url not in extra:
        return (False, "no_url_health_record")
    rec = extra.get(health_url)
    if not isinstance(rec, dict):
        return (False, "invalid_url_health_record")
    if rec.get("alive") is not True:
        return (False, "url_alive_false")
    hist = rec.get("history") or []
    if not hist or not isinstance(hist[-1], dict):
        return (False, "empty_url_history")
    last = hist[-1]
    delay = last.get("delay")
    ts_str = str(last.get("time") or "").strip()
    if not isinstance(delay, (int, float)) or delay <= 0 or not ts_str:
        return (False, f"invalid_delay_or_time(delay={delay})")
    try:
        parsed_ts = datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except ValueError:
        return (False, "unparseable_timestamp")
    if parsed_ts.tzinfo is None:
        return (False, "naive_timestamp")
    ref_now = now_dt or datetime.datetime.now(datetime.timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=datetime.timezone.utc)
    age = (ref_now - parsed_ts.astimezone(datetime.timezone.utc)).total_seconds()
    if age < -300 or age > max_age_seconds:
        return (False, f"stale_timestamp(age={int(age)}s)")
    return (True, "ok")


def resolve_leaf_proxy(
    proxies: dict[str, Any],
    name: str,
    max_depth: int = 10,
    health_url: str = builder.HEALTH_CHECK_URL,
    now_dt: datetime.datetime | None = None,
) -> tuple[str, bool, str]:
    """递归解析策略组直至具体叶子节点，返回 (leaf_name, leaf_ok, leaf_type_lower)。"""
    cur = name
    visited: set[str] = set()
    for _ in range(max_depth):
        if cur in visited:
            return (f"<cycle:{cur}>", False, "")
        visited.add(cur)
        info = proxies.get(cur)
        if not isinstance(info, dict):
            return (f"<missing:{cur}>", False, "")
        nxt = info.get("now")
        if not nxt:
            ltype = str(info.get("type") or "").strip().lower()
            if cur == "DIRECT" and ltype == "direct":
                return (cur, info.get("alive") is True, ltype)
            ok, _ = is_leaf_url_healthy(info, health_url=health_url, now_dt=now_dt)
            return (cur, ok, ltype)
        cur = str(nxt)
    return (f"<depth-exceeded:{cur}>", False, "")


def evaluate_groups(
    proxies: dict[str, Any],
    *,
    check_selector_defaults: bool = True,
    health_url: str = builder.HEALTH_CHECK_URL,
    provider_proxy_names: set[str] | None = None,
    now_dt: datetime.datetime | None = None,
) -> list[str]:
    """
    严格检查全部 11 个策略组：
    - 非缺失、策略组类型匹配、alive=True、非 COMPATIBLE/REJECT；
    - 7 个 Selector 默认指向一致（防 cache.db 残留漂移）；
    - 自动组 fixed 为空、候选完整且不含伪装 Direct/Reject 或禁区节点；
    - AI 自动容灾必须同时满足：AWS-SanJose-Reality 与 AWS-SanJose-Hy2 均具新鲜有效测速记录，
      且与 igg-sub 交集内至少存在 1 条非禁区、真实代理类型、具新鲜有效测速记录的健康 IGG 备用节点；
    - 递归叶子实际 type 非 Direct/Reject/Compatible 且具备对应 health_url 的真实新鲜测速记录。
    """
    errs: list[str] = []
    for g in ALL_MANAGED_GROUPS:
        info = proxies.get(g)
        if not isinstance(info, dict):
            errs.append(f"缺少策略组 {g}")
            continue
        exp_type = EXPECTED_GROUP_TYPES.get(g)
        if exp_type and str(info.get("type") or "") != exp_type:
            errs.append(f"策略组 {g} 类型异常: 预期 {exp_type}，实际 {info.get('type')!r}")
            continue
        now = info.get("now")
        if not now or now == "COMPATIBLE":
            errs.append(f"策略组 {g} 当前为 {now!r}（无效或退化直连）")
            continue

        if check_selector_defaults and g in EXPECTED_SELECTOR_DEFAULTS:
            exp_now = EXPECTED_SELECTOR_DEFAULTS[g]
            if now != exp_now:
                errs.append(f"策略组 {g} 选择漂移: 预期 {exp_now!r}，实际 {now!r}")

        if g in AUTO_GROUPS:
            fixed = str(info.get("fixed") or "").strip()
            if fixed:
                errs.append(f"自动策略组 {g} 残留固定选择（可能锁死容灾）")
            all_members = list(info.get("all") or [])
            if not all_members:
                errs.append(f"自动策略组 {g} 候选列表为空")
            if g == builder.GROUP_AI_FAILOVER:
                if all_members[:2] != ["AWS-SanJose-Reality", "AWS-SanJose-Hy2"]:
                    errs.append(f"{g} 候选顺序异常，前两位必须为 AWS 双线")
                # P1-C: 两条 AWS 主备节点都必须存在、非违禁类型、且通过新鲜 URL 真测速
                for aws_name in ("AWS-SanJose-Reality", "AWS-SanJose-Hy2"):
                    a_info = proxies.get(aws_name)
                    if not isinstance(a_info, dict):
                        errs.append(f"{g} 缺少关键节点 {aws_name}")
                    else:
                        a_type = str(a_info.get("type") or "").strip().lower()
                        a_ok, a_reason = is_leaf_url_healthy(a_info, health_url=health_url, now_dt=now_dt)
                        if a_type in FORBIDDEN_LEAF_TYPES or not a_ok:
                            errs.append(f"{g} 关键主备节点 {aws_name} 不健康: type={a_type} reason={a_reason}")
                # P1-C: fallback 候选与 igg-sub 实际节点取交集，至少存在 1 条真实健康的 IGG 备用线路
                igg_candidates = [
                    m for m in all_members[2:]
                    if (m in provider_proxy_names if provider_proxy_names is not None else m.startswith("[IGG] "))
                ]
                healthy_igg = 0
                for cand in igg_candidates:
                    if FORBIDDEN_REGION_NAME_RE.search(cand):
                        continue
                    c_info = proxies.get(cand)
                    if not isinstance(c_info, dict):
                        continue
                    c_type = str(c_info.get("type") or "").strip().lower()
                    if c_type in FORBIDDEN_LEAF_TYPES:
                        continue
                    c_ok, _ = is_leaf_url_healthy(c_info, health_url=health_url, now_dt=now_dt)
                    if c_ok:
                        healthy_igg += 1
                if healthy_igg < 1:
                    errs.append(f"{g} 缺少至少 1 条实测健康的 IGG 自动容灾备用节点（候选项={len(igg_candidates)}）")

            for member in all_members:
                if FORBIDDEN_REGION_NAME_RE.search(member):
                    errs.append(f"自动策略组 {g} 候选误含禁用地区节点")
                    break
                m_info = proxies.get(member)
                if isinstance(m_info, dict):
                    mtype = str(m_info.get("type") or "").strip().lower()
                    if mtype in FORBIDDEN_LEAF_TYPES:
                        errs.append(f"自动策略组 {g} 候选误含非代理节点类型({mtype})")
                        break

        leaf, leaf_ok, leaf_type = resolve_leaf_proxy(proxies, g, health_url=health_url, now_dt=now_dt)
        if leaf.startswith("<") or leaf in ("COMPATIBLE", "REJECT"):
            errs.append(f"策略组 {g} 递归叶子无效")
            continue
        if g == builder.GROUP_APPLE_MS and leaf == "DIRECT" and leaf_type == "direct":
            if info.get("alive") is not True:
                errs.append(f"策略组 {g} group_alive={info.get('alive')}")
            continue
        if leaf == "DIRECT" or leaf_type in FORBIDDEN_LEAF_TYPES:
            errs.append(f"代理策略组 {g} 意外解析到非代理叶子(type={leaf_type})")
            continue
        if info.get("alive") is not True or not leaf_ok:
            errs.append(f"策略组 {g} 健康状态异常: group_alive={info.get('alive')}, leaf_url_ok={leaf_ok}")
            continue
        if g in AUTO_NO_HK_GROUPS and FORBIDDEN_REGION_NAME_RE.search(leaf):
            errs.append(f"自动/AI 策略组 {g} 误选禁用地区节点")

    ai_leaf, ai_ok, ai_type = resolve_leaf_proxy(proxies, builder.GROUP_AI_FAILOVER, health_url=health_url, now_dt=now_dt)
    if ai_leaf != "AWS-SanJose-Reality" or not ai_ok or ai_type in FORBIDDEN_LEAF_TYPES:
        errs.append(f"{builder.GROUP_AI_FAILOVER} 预期主选且实测健康的 AWS-SanJose-Reality，实际 ok={ai_ok}")
    return errs


def evaluate_dns_response(
    dom_label: str,
    resp: dict[str, Any],
    kind: str,
    expected_ip: str | set[str] | None = None,
) -> list[str]:
    """严格校验 Mihomo /dns/query 返回：Status==0、非空、非 fake-IP、按类型校验全球单播或精确集合。"""
    errs: list[str] = []
    if resp.get("Status") != 0:
        return [f"DNS({dom_label}) Status 非 0: {resp.get('Status')}"]
    answers = [str(a.get("data")) for a in (resp.get("Answer") or []) if a.get("type") == 1 and a.get("data")]
    if not answers:
        return [f"DNS({dom_label}) 无 A 记录答案"]
    parsed: list[ipaddress.IPv4Address] = []
    for ip_str in answers:
        try:
            ip = ipaddress.IPv4Address(ip_str)
        except ValueError:
            errs.append(f"DNS({dom_label}) 含非 IPv4 答案")
            continue
        if ip in FAKE_IP_NET:
            errs.append(f"DNS({dom_label}) 返回了 fake-IP 段地址")
        parsed.append(ip)
    if not parsed or errs:
        return errs
    if kind == "overseas":
        for ip in parsed:
            if (
                not ip.is_global
                or ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
                or ip in CGNAT_NET
                or ip in FAKE_IP_NET
                or any(ip in net for net in POISON_CIDRS)
            ):
                errs.append(f"DNS({dom_label}) 命中非全球单播/CGNAT/污染地址段")
    elif kind == "exact_ip":
        if expected_ip is not None:
            exp_set = {expected_ip} if isinstance(expected_ip, str) else set(expected_ip)
            if set(answers) != exp_set:
                errs.append(f"DNS({dom_label}) 返回集合与预期不完全一致（收到 {len(answers)} 条）")
    elif kind == "tailscale":
        if not all(ip in CGNAT_NET for ip in parsed):
            errs.append(f"DNS({dom_label}) 未通过 MagicDNS 返回 100.64.0.0/10 网段")
    return errs


def curl_via_proxy(proxy_port: int, url: str, timeout: int = 10, want_body: bool = False) -> tuple[int, int, str, float, str]:
    """返回 (returncode, http_code, body, elapsed_s, err_class)。隔离环境并强制禁用 curlrc 与 NO_PROXY。"""
    t0 = time.time()
    cmd = [
        "curl",
        "-q",
        "-sS",
        "--noproxy",
        "",
        "-x",
        f"http://127.0.0.1:{proxy_port}",
        "--max-time",
        str(timeout),
        "-o",
        "-" if want_body else "/dev/null",
        "-w",
        "\n__CODE__=%{http_code}",
        url,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, env=clean_curl_env())
    dt = time.time() - t0
    code = 0
    body = r.stdout
    if "__CODE__=" in r.stdout:
        body, tail = r.stdout.rsplit("__CODE__=", 1)
        try:
            code = int(tail.strip())
        except ValueError:
            code = 0
    err_class = f"curl_exit_{r.returncode}" if r.returncode != 0 else ""
    return r.returncode, code, body.strip(), dt, err_class


def _read_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected_eof")
        buf += chunk
    return buf


def check_edge_tls_via_proxy(
    proxy_port: int,
    host: str,
    path: str = "/",
    ok_codes: set[int] | None = None,
    timeout: float = 10.0,
) -> tuple[bool, int, float, str]:
    """经 HTTP CONNECT 代理验证 TLS + 边缘 HTTP 可达性（诚实区分边缘可达与 WS 101 建连）。"""
    allowed = ok_codes or {401, 404}
    t0 = time.time()
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        raw_sock.settimeout(timeout)
        raw_sock.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = raw_sock.recv(4096)
            if not chunk:
                return (False, 0, time.time() - t0, "proxy_eof")
            resp += chunk
        if " 200 " not in resp.split(b"\r\n", 1)[0].decode("ascii", errors="ignore"):
            return (False, 0, time.time() - t0, "proxy_connect_rejected")

        ctx = ssl.create_default_context()
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        tls_sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
        hresp = b""
        while b"\r\n\r\n" not in hresp:
            chunk = tls_sock.recv(4096)
            if not chunk:
                break
            hresp += chunk
        parts = hresp.split(b"\r\n", 1)[0].decode("ascii", errors="ignore").split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        ok = code in allowed
        return (ok, code, time.time() - t0, "" if ok else f"unexpected_http_{code}")
    except Exception as exc:
        return (False, 0, time.time() - t0, type(exc).__name__)
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def check_rfc6455_wss_echo_via_proxy(
    proxy_port: int,
    host: str = "ws.postman-echo.com",
    path: str = "/raw",
    timeout: float = 10.0,
) -> tuple[bool, int, float, str]:
    """
    经代理验证真实 RFC 6455 WebSocket 建连与双向帧传输：
    必须返回 HTTP 101、Upgrade: websocket、Connection: Upgrade、精确匹配的 Sec-WebSocket-Accept，
    并成功发送一帧掩码文本且收到完全一致的回显帧。
    """
    t0 = time.time()
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        raw_sock.settimeout(timeout)
        raw_sock.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = raw_sock.recv(4096)
            if not chunk:
                return (False, 0, time.time() - t0, "proxy_eof")
            resp += chunk
        if " 200 " not in resp.split(b"\r\n", 1)[0].decode("ascii", errors="ignore"):
            return (False, 0, time.time() - t0, "proxy_connect_rejected")

        ctx = ssl.create_default_context()
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + RFC6455_GUID).encode("ascii")).digest()).decode("ascii")
        ws_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(ws_req)

        ws_resp = b""
        while b"\r\n\r\n" not in ws_resp:
            chunk = tls_sock.recv(4096)
            if not chunk:
                return (False, 0, time.time() - t0, "ws_handshake_eof")
            ws_resp += chunk
        hdr_raw, leftover = ws_resp.split(b"\r\n\r\n", 1)
        lines = hdr_raw.decode("ascii", errors="ignore").splitlines()
        parts = lines[0].split() if lines else []
        http_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if http_code != 101:
            return (False, http_code, time.time() - t0, f"ws_not_101_{http_code}")
        hdrs = {k.strip().lower(): v.strip() for ln in lines[1:] if ":" in ln for k, v in [ln.split(":", 1)]}
        if hdrs.get("upgrade", "").lower() != "websocket":
            return (False, http_code, time.time() - t0, "missing_upgrade_header")
        conn_tokens = {tok.strip().lower() for tok in hdrs.get("connection", "").split(",")}
        if "upgrade" not in conn_tokens:
            return (False, http_code, time.time() - t0, "missing_connection_upgrade")
        if hdrs.get("sec-websocket-accept") != expected_accept:
            return (False, http_code, time.time() - t0, "bad_websocket_accept")

        # 发送客户端掩码文本帧并校验回显
        payload = b"mihomo-rfc6455-echo"
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        frame = bytes([0x81, 0x80 | len(payload)]) + mask + masked
        tls_sock.sendall(frame)

        # 读取服务端回显帧（可能已有部分字节在 leftover）
        buf = bytearray(leftover)
        while len(buf) < 2:
            buf.extend(_read_exact(tls_sock, 2 - len(buf)))
        fin = (buf[0] & 0x80) != 0
        opcode = buf[0] & 0x0F
        plen = buf[1] & 0x7F
        idx = 2
        if plen == 126:
            while len(buf) < 4:
                buf.extend(_read_exact(tls_sock, 4 - len(buf)))
            plen = struct.unpack("!H", buf[2:4])[0]
            idx = 4
        while len(buf) < idx + plen:
            buf.extend(_read_exact(tls_sock, idx + plen - len(buf)))
        echo_bytes = bytes(buf[idx : idx + plen])
        if not fin or opcode != 0x1 or echo_bytes != payload:
            return (False, http_code, time.time() - t0, f"echo_mismatch(fin={fin},op={opcode})")
        return (True, http_code, time.time() - t0, "")
    except Exception as exc:
        return (False, 0, time.time() - t0, type(exc).__name__)
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def evaluate_agy_output(returncode: int, stdout: str) -> list[str]:
    """严格校验 agy 真机调用：退出码必须为 0 且输出精确等于 OK（拒收 NOT OK）。"""
    if returncode != 0:
        return [f"agy 退出码非零: {returncode}"]
    if stdout.strip() != "OK":
        return [f"agy 输出不匹配精确 'OK'（实际长度 {len(stdout.strip())}）"]
    return []


def prepare_sandbox_config(
    cfg: dict[str, Any],
    *,
    iface: str,
    proxy_port: int,
    ctrl_port: int,
    secret: str,
) -> dict[str, Any]:
    """
    使用 copy.deepcopy 从正式候选配置派生沙盒运行配置，并硬校验 DNS nameserver-policy 键顺序与 rules 完全一致。
    """
    scfg = copy.deepcopy(cfg)
    assert list(scfg["dns"]["nameserver-policy"].keys()) == list(cfg["dns"]["nameserver-policy"].keys()), (
        "沙盒 DNS nameserver-policy 键顺序与正式配置不一致"
    )
    assert scfg["rules"] == cfg["rules"], "沙盒 rules 与正式配置不一致"
    scfg["mixed-port"] = proxy_port
    scfg["allow-lan"] = False
    scfg["bind-address"] = "127.0.0.1"
    scfg["external-controller"] = f"127.0.0.1:{ctrl_port}"
    scfg["secret"] = secret
    scfg["tun"] = {"enable": False}
    scfg["profile"] = {"store-selected": False, "store-fake-ip": False}
    scfg["proxy-providers"]["igg-sub"]["override"]["interface-name"] = iface
    for p in scfg["proxies"]:
        p["interface-name"] = iface
    return scfg


def _setup_sandbox_dir(cv_dir: pathlib.Path, scfg: dict[str, Any]) -> tuple[pathlib.Path, pathlib.Path]:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mihomo-unified-verify-"))
    os.chmod(tmp, 0o700)
    for fname in ("Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"):
        src = cv_dir / fname
        if src.exists():
            (tmp / fname).symlink_to(src)
    if (cv_dir / "ruleset").exists():
        shutil.copytree(cv_dir / "ruleset", tmp / "ruleset")
        for mrs in (tmp / "ruleset").glob("*.mrs"):
            os.utime(mrs, None)
    (tmp / "proxies").mkdir(parents=True, exist_ok=True)
    igg_src = cv_dir / "proxies" / "igg-sub.yaml"
    if not igg_src.exists():
        igg_src = cv_dir / "profiles" / "RpcYR0JrC2Bs.yaml"
    if not igg_src.exists():
        raise FileNotFoundError("未找到 IGG 本地订阅缓存")
    shutil.copy2(igg_src, tmp / "proxies" / "igg-sub.yaml")
    cfg_file = tmp / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(scfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_file, 0o600)
    return tmp, cfg_file


def _verify_auto_failover_scenario(
    label: str,
    base_cfg: dict[str, Any],
    private_cfg: dict[str, Any],
    cv_dir: pathlib.Path,
    mihomo_bin: pathlib.Path,
    iface: str,
    blackhole_nodes: set[str],
    expect_leaf_fn,
    allowed_locs: set[str],
    expect_aws_ip: bool,
    proxy_port: int,
    ctrl_port: int,
) -> list[str]:
    """在独立迷你沙盒里把指定主节点指向不可达黑洞，验证 fallback 零手动干预自动切到健康备线并连通真网。"""
    errs: list[str] = []
    secret = "auto-fb-test"
    scfg = prepare_sandbox_config(base_cfg, iface=iface, proxy_port=proxy_port, ctrl_port=ctrl_port, secret=secret)
    for p in scfg["proxies"]:
        if p.get("name") in blackhole_nodes:
            p["server"] = "127.0.0.1"
            p["port"] = 1
            p.pop("interface-name", None)
    tmp, cfg_file = _setup_sandbox_dir(cv_dir, scfg)
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            [str(mihomo_bin), "-d", str(tmp), "-f", str(cfg_file)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            try:
                api_json(ctrl_port, secret, "/version", timeout=2)
                break
            except Exception:
                time.sleep(0.25)
        else:
            return [f"自动容灾演练({label}) Mihomo 未启动"]

        leaf = ""
        leaf_ok = False
        deadline = time.time() + 18
        while time.time() < deadline:
            pr = api_json(ctrl_port, secret, "/proxies").get("proxies", {})
            pp = api_json(ctrl_port, secret, "/providers/proxies").get("providers", {})
            merged = merge_proxy_catalog(pr, pp)
            leaf, leaf_ok, leaf_type = resolve_leaf_proxy(merged, builder.GROUP_AI_FAILOVER)
            if leaf_ok and leaf_type not in FORBIDDEN_LEAF_TYPES and expect_leaf_fn(leaf):
                break
            time.sleep(0.8)

        if not (leaf_ok and expect_leaf_fn(leaf)):
            return [f"自动容灾演练({label}) 未自动切到预期健康备线: actual_leaf={leaf} leaf_ok={leaf_ok}"]

        rc, c, body, t, e = curl_via_proxy(proxy_port, "https://chatgpt.com/cdn-cgi/trace", want_body=True)
        kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        loc = kv.get("loc")
        exp_ip = private_cfg.get("expected_ai_egress_ip")
        ip_ok = (kv.get("ip") == exp_ip) if (expect_aws_ip and exp_ip) else (kv.get("ip") != exp_ip if (not expect_aws_ip and exp_ip) else bool(kv.get("ip")))
        ok = (rc == 0) and (c == 200) and (loc in allowed_locs) and ip_ok
        print(f"  [{'OK' if ok else 'FAIL'}] 自动容灾({label:14s}) -> auto_leaf_ok={leaf_ok} rc={rc} code={c} t={t:.2f}s loc={loc} ip_ok={ip_ok} {e}")
        if not ok:
            errs.append(f"自动容灾演练({label}) 流量出口异常: rc={rc} code={c} loc={loc} ip_ok={ip_ok}")
        return errs
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def run_sandbox_verification(
    aws_nodes_path: pathlib.Path,
    private_cfg_path: pathlib.Path,
    cv_dir: pathlib.Path,
    mihomo_bin: pathlib.Path,
    iface: str = "en1",
    proxy_port: int = 17910,
    ctrl_port: int = 19110,
    run_agy: bool = True,
    prebuilt_cfg: dict[str, Any] | None = None,
    private_cfg_override: dict[str, Any] | None = None,
) -> int:
    private_cfg = private_cfg_override if private_cfg_override is not None else yaml.safe_load(private_cfg_path.read_text(encoding="utf-8"))
    if prebuilt_cfg is not None:
        cfg = prebuilt_cfg
    else:
        aws_nodes = builder.load_aws_nodes(aws_nodes_path)
        cfg = builder.build_unified_config(aws_nodes, private_cfg)

    # 静态校验（同时硬拦任何 ERRO/level=error）
    builder.validate_with_mihomo(builder.render_yaml(cfg), mihomo_bin, cv_dir)

    failures: list[str] = []
    secret = "sandbox-verify"
    scfg = prepare_sandbox_config(cfg, iface=iface, proxy_port=proxy_port, ctrl_port=ctrl_port, secret=secret)
    tmp, cfg_file = _setup_sandbox_dir(cv_dir, scfg)
    log_path = tmp / "mihomo.log"
    proc: subprocess.Popen[bytes] | None = None

    try:
        missing_mrs = [
            pid
            for pid in cfg["rule-providers"]
            if not (tmp / "ruleset" / f"{pid}.mrs").exists() or (tmp / "ruleset" / f"{pid}.mrs").stat().st_size < 64
        ]
        if missing_mrs:
            failures.append(f"缺少或损坏的本地 .mrs 规则集: {missing_mrs}")

        with open(log_path, "wb") as log_f:
            proc = subprocess.Popen(
                [str(mihomo_bin), "-d", str(tmp), "-f", str(cfg_file)],
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )

        ready = False
        for _ in range(30):
            try:
                api_json(ctrl_port, secret, "/version", timeout=2)
                ready = True
                break
            except Exception:
                time.sleep(0.3)
        if not ready:
            raise RuntimeError("沙盒 Mihomo 未能在 9 秒内启动控制接口")

        # 等待全部 11 个策略组与备用容灾候选完成真实测速并收敛健康（最长 25s）
        deadline = time.time() + 25
        while time.time() < deadline:
            raw_proxies = api_json(ctrl_port, secret, "/proxies").get("proxies", {})
            raw_providers = api_json(ctrl_port, secret, "/providers/proxies").get("providers", {})
            igg_names = {x.get("name") for x in (raw_providers.get("igg-sub") or {}).get("proxies") or [] if x.get("name")}
            merged_proxies = merge_proxy_catalog(raw_proxies, raw_providers)
            if not evaluate_groups(merged_proxies, provider_proxy_names=igg_names):
                break
            time.sleep(1.0)

        print("=== [1/7] Provider 加载与全部 11 个策略组深度健康核验 ===")
        rp_data = api_json(ctrl_port, secret, "/providers/rules").get("providers", {})
        for pid in cfg["rule-providers"]:
            rc = (rp_data.get(pid) or {}).get("ruleCount", 0)
            if rc <= 0:
                failures.append(f"rule-provider {pid} 未加载或 ruleCount={rc}")
        pp_data = api_json(ctrl_port, secret, "/providers/proxies").get("providers", {})
        igg_list = (pp_data.get("igg-sub") or {}).get("proxies") or []
        igg_count = len(igg_list)
        igg_names = {x.get("name") for x in igg_list if x.get("name")}
        print(f"  providers: rule-providers={len(rp_data)}/{len(cfg['rule-providers'])}, igg-sub proxies={igg_count}")
        if igg_count <= 0:
            failures.append("proxy-provider igg-sub 节点数为 0")

        proxies = merge_proxy_catalog(api_json(ctrl_port, secret, "/proxies").get("proxies", {}), pp_data)
        group_errs = evaluate_groups(proxies, provider_proxy_names=igg_names)
        for g in ALL_MANAGED_GROUPS:
            info = proxies.get(g, {})
            leaf, leaf_ok, leaf_type = resolve_leaf_proxy(proxies, g)
            print(f"  {g:20s} alive={info.get('alive')} leaf_url_ok={leaf_ok} type={leaf_type or '-'}")
        failures.extend(group_errs)

        print("\n=== [2/7] DNS 防污染与 MagicDNS 核验 ===")
        dns_checks: list[tuple[str, str, str, str | None]] = [
            ("codex-env", "codex-cloud-environments.chatgpt.com", "overseas", None),
            ("gemini-api", "generativelanguage.googleapis.com", "overseas", None),
        ]
        if private_cfg.get("verify_baota_domain") and private_cfg.get("verify_baota_ip"):
            dns_checks.append(("private-baota", private_cfg["verify_baota_domain"], "exact_ip", private_cfg["verify_baota_ip"]))
        if private_cfg.get("verify_tailscale_host"):
            dns_checks.append(("private-tailscale", private_cfg["verify_tailscale_host"], "tailscale", None))

        for label, dom, kind, exp_ip in dns_checks:
            d = api_json(ctrl_port, secret, f"/dns/query?name={urllib.parse.quote(dom)}&type=A")
            d_errs = evaluate_dns_response(label, d, kind, expected_ip=exp_ip)
            status = "OK" if not d_errs else "FAIL"
            print(f"  [{status}] DNS {label:18s} status={d.get('Status')} answers={len(d.get('Answer') or [])}")
            failures.extend(d_errs)

        print("\n=== [3/7] 端到端业务连通与出口地区核验 ===")
        rc, code, body, dt, err = curl_via_proxy(proxy_port, "https://cloudflare.com/cdn-cgi/trace", want_body=True)
        kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        dev_ip = str(kv.get("ip") or "").strip()
        exp_ai_ip = private_cfg.get("expected_ai_egress_ip")
        exp_ai_loc = private_cfg.get("expected_ai_egress_country", "US")
        print(f"  开发下载(IGG) trace: rc={rc} code={code} t={dt:.2f}s loc={kv.get('loc')} ip={mask_ip(dev_ip)} {err}")
        if rc != 0 or code != 200 or kv.get("loc") in FORBIDDEN_AUTO_LOCS or not kv.get("loc") or not dev_ip:
            failures.append(f"开发下载(IGG)出口异常: rc={rc} code={code} loc={kv.get('loc')} has_ip={bool(dev_ip)}")

        rc, code, body, dt, err = curl_via_proxy(proxy_port, "https://chatgpt.com/cdn-cgi/trace", want_body=True)
        kv_ai = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        ai_ip = str(kv_ai.get("ip") or "").strip()
        ip_match = (ai_ip == exp_ai_ip) if exp_ai_ip else bool(ai_ip)
        print(f"  AI 专线(AWS) trace:  rc={rc} code={code} t={dt:.2f}s loc={kv_ai.get('loc')} ip_match={ip_match} {err}")
        if rc != 0 or code != 200 or kv_ai.get("loc") != exp_ai_loc or not ai_ip or not ip_match:
            failures.append(f"AI 专线出口不符合预期: rc={rc} code={code} loc={kv_ai.get('loc')} ip_match={ip_match}")
        if dev_ip and ai_ip and dev_ip == ai_ip:
            failures.append("开发下载(IGG)出口意外与 AWS 主线 IP 相同（大流量未分流至 IGG）")

        endpoints: list[tuple[str, str, set[int]]] = [
            ("chatgpt-web", "https://chatgpt.com/", {200}),
            ("codex-env-tls", "https://codex-cloud-environments.chatgpt.com/api", {404}),
            ("codex-bck-auth", "https://codex-cloud-backend.chatgpt.com/", {401}),
            ("gemini-tls", "https://generativelanguage.googleapis.com/", {404}),
            ("cloudcode-tls", "https://daily-cloudcode-pa.googleapis.com/", {404}),
            ("anthropic-tls", "https://api.anthropic.com/", {404}),
            ("github-web", "https://github.com/robots.txt", {200}),
            ("onorca-edge", "https://login.onorca.dev/", {200, 301, 302, 404}),
            ("feishu-cn", "https://www.feishu.cn/", {200, 301, 302}),
        ]
        if private_cfg.get("verify_baota_domain"):
            endpoints.append(("private-site-cn", f"https://{private_cfg['verify_baota_domain']}/", {200, 301, 302}))

        for label, url, ok_codes in endpoints:
            rc, c, _, t, e = curl_via_proxy(proxy_port, url)
            ok = (rc == 0) and (c in ok_codes)
            print(f"  [{'OK' if ok else 'FAIL'}] {label:16s} rc={rc} code={c:3d} t={t:.2f}s {e}")
            if not ok:
                failures.append(f"端点 {label} 失败: rc={rc} code={c} err={e}")

        print("\n=== [4/7] Codex 边缘可达性与真实 RFC 6455 WSS 101 建连验证 ===")
        for label, host, ok_codes in (
            ("codex-bck-edge", "codex-cloud-backend.chatgpt.com", {401}),
            ("codex-env-edge", "codex-cloud-environments.chatgpt.com", {404}),
        ):
            ok, code, dt, err = check_edge_tls_via_proxy(proxy_port, host, ok_codes=ok_codes)
            print(f"  [{'OK' if ok else 'FAIL'}] {label:16s} edge_http={code} t={dt:.2f}s {err}")
            if not ok:
                failures.append(f"Codex 边缘可达失败 {label}: code={code} err={err}")
        ws_ok, ws_code, ws_dt, ws_err = check_rfc6455_wss_echo_via_proxy(proxy_port)
        print(f"  [{'OK' if ws_ok else 'FAIL'}] {'rfc6455-wss-101':16s} ws_http={ws_code} t={ws_dt:.2f}s {ws_err}")
        if not ws_ok:
            failures.append(f"真实 RFC 6455 WebSocket 101 升级+回显失败: code={ws_code} err={ws_err}")

        print("\n=== [5/7] 6 次连续稳定性压测（Codex + CloudCode） ===")
        for label, url, ok_codes in [
            ("codex-env", "https://codex-cloud-environments.chatgpt.com/api", {404}),
            ("cloudcode", "https://daily-cloudcode-pa.googleapis.com/", {404}),
        ]:
            ok = 0
            times: list[float] = []
            for _ in range(6):
                rc, c, _, t, _ = curl_via_proxy(proxy_port, url, timeout=8)
                if rc == 0 and c in ok_codes:
                    ok += 1
                    times.append(t)
            med = sorted(times)[len(times) // 2] if times else 0.0
            print(f"  {label:12s}: {ok}/6 OK (median={med:.2f}s)")
            if ok < 6:
                failures.append(f"连续压测 {label} 出现失败: {ok}/6")

        print("\n=== [6/7] 备选路径分区校验 + 真实自动容灾切换演练 ===")
        backup_specs: list[tuple[str, set[str], bool]] = [
            ("AWS-SanJose-Hy2", {exp_ai_loc}, True),
            (builder.GROUP_IGG_US, {"US"}, False),
            (builder.GROUP_IGG_JPSG, {"JP", "SG"}, False),
        ]
        for candidate, allowed_locs, want_aws_ip in backup_specs:
            q = urllib.parse.quote(builder.GROUP_AI, safe="")
            api_json(ctrl_port, secret, f"/proxies/{q}", method="PUT", payload={"name": candidate})
            rc, c, body, t, e = curl_via_proxy(proxy_port, "https://chatgpt.com/cdn-cgi/trace", want_body=True)
            kv_c = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
            loc = kv_c.get("loc")
            ip_ok = (kv_c.get("ip") == exp_ai_ip) if (want_aws_ip and exp_ai_ip) else (kv_c.get("ip") != exp_ai_ip if (not want_aws_ip and exp_ai_ip) else bool(kv_c.get("ip")))
            ok = (rc == 0) and (c == 200) and (loc in allowed_locs) and ip_ok
            print(f"  [{'OK' if ok else 'FAIL'}] 备选路径 {candidate:18s} -> rc={rc} code={c} t={t:.2f}s loc={loc} ip_ok={ip_ok} {e}")
            if not ok:
                failures.append(f"备选路径 {candidate} 异常: rc={rc} code={c} loc={loc} expected={sorted(allowed_locs)} ip_ok={ip_ok}")
        api_json(
            ctrl_port,
            secret,
            f"/proxies/{urllib.parse.quote(builder.GROUP_AI, safe='')}",
            method="PUT",
            payload={"name": builder.GROUP_AI_FAILOVER},
        )

        # 真实自动容灾切换：零手动 PUT，模拟主线失效与双 AWS 失效
        failures.extend(
            _verify_auto_failover_scenario(
                label="Reality->Hy2",
                base_cfg=cfg,
                private_cfg=private_cfg,
                cv_dir=cv_dir,
                mihomo_bin=mihomo_bin,
                iface=iface,
                blackhole_nodes={"AWS-SanJose-Reality"},
                expect_leaf_fn=lambda name: name == "AWS-SanJose-Hy2",
                allowed_locs={exp_ai_loc},
                expect_aws_ip=True,
                proxy_port=proxy_port + 1,
                ctrl_port=ctrl_port + 1,
            )
        )
        failures.extend(
            _verify_auto_failover_scenario(
                label="AllAWS->IGG",
                base_cfg=cfg,
                private_cfg=private_cfg,
                cv_dir=cv_dir,
                mihomo_bin=mihomo_bin,
                iface=iface,
                blackhole_nodes={"AWS-SanJose-Reality", "AWS-SanJose-Hy2"},
                expect_leaf_fn=lambda name: name.startswith("[IGG] ") and not FORBIDDEN_REGION_NAME_RE.search(name),
                allowed_locs={"US", "JP", "SG"},
                expect_aws_ip=False,
                proxy_port=proxy_port + 2,
                ctrl_port=ctrl_port + 2,
            )
        )

        if run_agy:
            print("\n=== [7/7] 官方 agy 真机端到端验证（Gemini 4 Neon，严格匹配 OK） ===")
            env = clean_curl_env()
            env["HTTPS_PROXY"] = f"http://127.0.0.1:{proxy_port}"
            env["HTTP_PROXY"] = f"http://127.0.0.1:{proxy_port}"
            env["ALL_PROXY"] = f"http://127.0.0.1:{proxy_port}"
            env["NO_PROXY"] = "127.0.0.1,localhost"
            r = subprocess.run(
                ["/Users/oscar/.local/bin/agy", "--model", "gemini-4-neon-xhigh", "-p", "Reply with ONLY the word OK."],
                env=env,
                capture_output=True,
                text=True,
                timeout=45,
            )
            agy_errs = evaluate_agy_output(r.returncode, r.stdout)
            print(f"  [{'OK' if not agy_errs else 'FAIL'}] agy exit={r.returncode} exact_ok={r.stdout.strip() == 'OK'}")
            failures.extend(agy_errs)
        else:
            print("\n=== [7/7] 官方 agy 真机端到端验证：SKIPPED（非完整 7/7 验收） ===")

    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        if log_path.exists():
            errs = [ln for ln in log_path.read_text(encoding="utf-8", errors="ignore").splitlines() if "level=error" in ln]
            if errs:
                print(f"\n=== Mihomo 沙盒检测到 {len(errs)} 条 level=error 日志 ===")
                failures.append(f"Mihomo 沙盒出现 {len(errs)} 条 level=error 日志")
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n" + "=" * 54)
    if failures:
        print(f"SANDBOX VERIFICATION FAILED ({len(failures)} issues):")
        for f in failures:
            print(f"  - {f}")
        return 1
    if not run_agy:
        print("SANDBOX PARTIAL PASS (6/7 GATES GREEN; GATE 7 agy SKIPPED — NOT FULL ACCEPTANCE)")
        return 0
    print("SANDBOX VERIFICATION PASSED: ALL 7 GATES GREEN!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="零侵入隔离沙盒全链路验收 OscarUnified 配置")
    parser.add_argument("--aws-nodes", type=pathlib.Path, default=builder.DEFAULT_AWS_NODES)
    parser.add_argument("--private-config", type=pathlib.Path, default=builder.DEFAULT_PRIVATE_CFG)
    parser.add_argument("--cv-dir", type=pathlib.Path, default=builder.DEFAULT_CV_DIR)
    parser.add_argument("--mihomo-bin", type=pathlib.Path, default=builder.DEFAULT_MIHOMO_BIN)
    parser.add_argument("--iface", default="en1", help="本机物理出网接口（仅用于绕开宿主机现网 TUN）")
    parser.add_argument("--skip-agy", action="store_true", help="仅限本地诊断跳过 agy（输出明确标注 PARTIAL PASS，正式部署禁止使用）")
    args = parser.parse_args()
    return run_sandbox_verification(
        aws_nodes_path=args.aws_nodes,
        private_cfg_path=args.private_config,
        cv_dir=args.cv_dir,
        mihomo_bin=args.mihomo_bin,
        iface=args.iface,
        run_agy=not args.skip_agy,
    )


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
统一主力配置生成器、沙盒验证器、事务部署器与巡检脚本的全量单元测试与对抗回归门禁。
严格遵守零隐私硬编码原则：全部使用 RFC 5737 / RFC 2606 保留测试地址与虚构域名。
"""

from __future__ import annotations

import contextlib
import datetime
import errno
import http.server
import importlib.util
import json
import os
import pathlib
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import types

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILDER_PATH = REPO_ROOT / "scripts" / "build-unified-profile.py"
VERIFIER_PATH = REPO_ROOT / "scripts" / "verify-unified-sandbox.py"
DEPLOYER_PATH = REPO_ROOT / "scripts" / "deploy-unified-macos.py"
AUDIT_SCRIPT_PATH = REPO_ROOT / "scripts" / "audit-macos.sh"


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


builder = load_module("build_unified_profile", BUILDER_PATH)
verifier = load_module("verify_unified_sandbox", VERIFIER_PATH)
deployer_mod = load_module("deploy_unified_macos", DEPLOYER_PATH)


def fresh_iso_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def fixture_aws_nodes():
    return [
        {
            "name": "AWS-SanJose-Reality",
            "type": "vless",
            "server": "198.51.100.10",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "tcp",
            "tls": True,
            "udp": True,
            "flow": "xtls-rprx-vision",
            "servername": "www.apple.com",
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": "test-pubkey", "short-id": "01020304"},
        },
        {
            "name": "AWS-SanJose-Hy2",
            "type": "hysteria2",
            "server": "198.51.100.10",
            "port": 443,
            "password": "test-password",
            "skip-cert-verify": False,
            "alpn": ["h3"],
        },
    ]


def fixture_private_cfg():
    return {
        "igg_subscription_url": "https://sub.example.test/clash",
        "igg_subscription_host": "sub.example.test",
        "direct_cidrs": ["203.0.113.10/32", "203.0.113.20/32", "198.51.100.10/32"],
        "direct_exact_domains": [
            "site.example.net",
            "www.site.example.net",
            "payroll.site.example.net",
            "learn.site.example.net",
        ],
        "direct_suffix_domains": ["direct-corp.example.com"],
        "tailscale_ipv6_cidr": "fd7a:115c:a1e0::/48",
        "tailscale_magicdns_server": "100.100.100.100",
        "expected_ai_egress_ip": "198.51.100.10",
        "expected_ai_egress_country": "US",
        "verify_baota_domain": "www.site.example.net",
        "verify_baota_ip": "203.0.113.10",
        "verify_tailscale_host": "host.tail.ts.net",
        "system_proxy_bypass_extra": ["site.example.net", "203.0.113.10"],
    }


def make_healthy_leaf(name: str, ptype: str = "Vless", delay: int = 120, ts: str | None = None) -> dict:
    stamp = ts or fresh_iso_now()
    return {
        "name": name,
        "type": ptype,
        "alive": True,
        "history": [{"time": stamp, "delay": delay}],
        "extra": {
            builder.HEALTH_CHECK_URL: {
                "alive": True,
                "history": [{"time": stamp, "delay": delay}],
            }
        },
    }


def make_healthy_catalog(ts: str | None = None) -> tuple[dict, dict]:
    """构造完全符合 Mihomo v1.19.33 真实结构的健康 /proxies 与 /providers/proxies 样例。"""
    top = {
        "DIRECT": {"name": "DIRECT", "type": "Direct", "alive": True},
        "REJECT": {"name": "REJECT", "type": "Reject", "alive": True},
        "AWS-SanJose-Reality": make_healthy_leaf("AWS-SanJose-Reality", "Vless", 170, ts),
        "AWS-SanJose-Hy2": make_healthy_leaf("AWS-SanJose-Hy2", "Hysteria2", 190, ts),
        builder.GROUP_AI: {"name": builder.GROUP_AI, "type": "Selector", "now": builder.GROUP_AI_FAILOVER, "alive": True},
        builder.GROUP_AI_FAILOVER: {
            "name": builder.GROUP_AI_FAILOVER,
            "type": "Fallback",
            "now": "AWS-SanJose-Reality",
            "fixed": "",
            "alive": True,
            "all": ["AWS-SanJose-Reality", "AWS-SanJose-Hy2", "[IGG] US - 圣何塞 - 04", "[IGG] JP - 日本东京 - 02"],
        },
        builder.GROUP_IGG_US: {
            "name": builder.GROUP_IGG_US,
            "type": "URLTest",
            "now": "[IGG] US - 圣何塞 - 04",
            "fixed": "",
            "alive": True,
            "all": ["[IGG] US - 圣何塞 - 04"],
        },
        builder.GROUP_IGG_JPSG: {
            "name": builder.GROUP_IGG_JPSG,
            "type": "URLTest",
            "now": "[IGG] JP - 日本东京 - 02",
            "fixed": "",
            "alive": True,
            "all": ["[IGG] JP - 日本东京 - 02"],
        },
        builder.GROUP_DAILY: {"name": builder.GROUP_DAILY, "type": "Selector", "now": builder.GROUP_AI_FAILOVER, "alive": True},
        builder.GROUP_IGG_AUTO: {
            "name": builder.GROUP_IGG_AUTO,
            "type": "URLTest",
            "now": "[IGG] JP - 日本东京 - 02",
            "fixed": "",
            "alive": True,
            "all": ["[IGG] JP - 日本东京 - 02", "[IGG] US - 圣何塞 - 04"],
        },
        builder.GROUP_OFFICE: {"name": builder.GROUP_OFFICE, "type": "Selector", "now": builder.GROUP_AI, "alive": True},
        builder.GROUP_DEV: {"name": builder.GROUP_DEV, "type": "Selector", "now": builder.GROUP_IGG_AUTO, "alive": True},
        builder.GROUP_OPS: {"name": builder.GROUP_OPS, "type": "Selector", "now": builder.GROUP_DAILY, "alive": True},
        builder.GROUP_MEDIA: {"name": builder.GROUP_MEDIA, "type": "Selector", "now": builder.GROUP_IGG_AUTO, "alive": True},
        builder.GROUP_APPLE_MS: {"name": builder.GROUP_APPLE_MS, "type": "Selector", "now": "DIRECT", "alive": True},
    }
    providers = {
        "igg-sub": {
            "vehicleType": "HTTP",
            "updatedAt": ts or fresh_iso_now(),
            "proxies": [
                make_healthy_leaf("[IGG] US - 圣何塞 - 04", "Http", 185, ts),
                make_healthy_leaf("[IGG] JP - 日本东京 - 02", "Socks5", 105, ts),
            ],
        }
    }
    return top, providers


def make_healthy_live_rules(feishu_hits: int = 10) -> list[dict]:
    """构造顺序与启用状态严格符合生产配置的 /rules 样例（Match 严格位于最后一条）。"""
    rules: list[dict] = [
        {"type": "RuleSet", "payload": "cv-ai-cn", "proxy": "DIRECT", "extra": {"disabled": False, "hitCount": 1}},
        {"type": "RuleSet", "payload": "oscar-feishu", "proxy": "DIRECT", "extra": {"disabled": False, "hitCount": feishu_hits}},
        {"type": "RuleSet", "payload": "cv-ai-global", "proxy": builder.GROUP_AI, "extra": {"disabled": False, "hitCount": 5}},
    ]
    for i in range(155):
        rules.append({"type": "DomainSuffix", "payload": f"d{i}.example.test", "proxy": builder.GROUP_DAILY, "extra": {"disabled": False, "hitCount": 0}})
    rules.append({"type": "RuleSet", "payload": "oscar-cn-ip", "proxy": "DIRECT", "extra": {"disabled": False, "hitCount": 2}})
    rules.append({"type": "Match", "payload": "", "proxy": builder.GROUP_DAILY, "extra": {"disabled": False, "hitCount": 3}})
    return rules


def match_domain_rules(rules: list[str], domain: str, network: str = "TCP", port: int = 443) -> str:
    for rule in rules:
        if rule.startswith("AND,"):
            if network == "UDP" and port == 443:
                suffixes = re.findall(r"\(DOMAIN-SUFFIX,([^)]+)\)", rule)
                if any(domain == s or domain.endswith("." + s) for s in suffixes):
                    return "REJECT"
            continue
        parts = rule.split(",")
        rtype = parts[0]
        if rtype == "DOMAIN" and domain == parts[1]:
            return parts[2]
        if rtype == "DOMAIN-SUFFIX" and (domain == parts[1] or domain.endswith("." + parts[1])):
            return parts[2]
        if rtype == "MATCH":
            return parts[1]
    raise AssertionError(f"Unmatched domain: {domain}")


def test_core_settings_dns_order_and_sandbox_parity() -> None:
    cfg = builder.build_unified_config(fixture_aws_nodes(), fixture_private_cfg())

    assert "global-client-fingerprint" not in cfg
    assert cfg["allow-lan"] is False
    assert cfg["bind-address"] == "127.0.0.1"
    assert cfg["ipv6"] is False
    assert cfg["dns"]["ipv6"] is False
    assert cfg["tcp-concurrent"] is True
    assert cfg["tun"]["enable"] is True
    assert cfg["tun"]["stack"] == "mixed"
    for cidr in deployer_mod.REQUIRED_TUN_EXCLUDES:
        assert cidr in cfg["tun"]["route-exclude-address"]

    dns = cfg["dns"]
    assert dns["respect-rules"] is True
    assert dns["direct-nameserver-follow-policy"] is True
    pol_keys = list(dns["nameserver-policy"].keys())
    cn_rs_key = "rule-set:oscar-cn,oscar-feishu,oscar-apple-cn,oscar-microsoft-cn,cv-ai-cn"
    overseas_rs_key = "rule-set:cv-ai-global,oscar-google,oscar-github,oscar-youtube,oscar-telegram"
    assert pol_keys.index("+.chatgpt.com") < pol_keys.index(cn_rs_key) < pol_keys.index(overseas_rs_key)

    cfg_ts = builder.build_unified_config(fixture_aws_nodes(), {**fixture_private_cfg(), "tailscale_interface": "utun4"})
    assert cfg_ts["dns"]["nameserver-policy"]["+.ts.net"] == ["100.100.100.100#utun4"]
    cfg_ts_none = builder.build_unified_config(fixture_aws_nodes(), {**fixture_private_cfg(), "tailscale_interface": ""})
    assert cfg_ts_none["dns"]["nameserver-policy"]["+.ts.net"] == ["100.100.100.100"]

    scfg = verifier.prepare_sandbox_config(cfg, iface="en1", proxy_port=17999, ctrl_port=19199, secret="s")
    assert list(scfg["dns"]["nameserver-policy"].keys()) == pol_keys
    assert scfg["rules"] == cfg["rules"]

    groups = {g["name"]: g for g in cfg["proxy-groups"]}
    assert builder.GROUP_DAILY not in groups[builder.GROUP_AI]["proxies"]
    assert groups[builder.GROUP_AI_FAILOVER]["proxies"][:2] == ["AWS-SanJose-Reality", "AWS-SanJose-Hy2"]
    assert groups[builder.GROUP_AI_FAILOVER]["use"] == ["igg-sub"]
    for pid, rp in cfg["rule-providers"].items():
        assert rp["proxy"] == builder.GROUP_DAILY


def test_igg_filter_adversarial_names() -> None:
    cfg = builder.build_unified_config(fixture_aws_nodes(), fixture_private_cfg())
    groups = {g["name"]: g for g in cfg["proxy-groups"]}
    us_g, jpsg_g, auto_g, ai_fb_g = (
        groups[builder.GROUP_IGG_US],
        groups[builder.GROUP_IGG_JPSG],
        groups[builder.GROUP_IGG_AUTO],
        groups[builder.GROUP_AI_FAILOVER],
    )

    def matches(group: dict, name: str) -> bool:
        flt, exc = group.get("filter"), group.get("exclude-filter")
        if flt and not re.search(flt, name):
            return False
        if exc and re.search(exc, name):
            return False
        return True

    for good in ("[IGG] US - 美国鲨鱼 - 11", "[IGG] US - 圣何塞 - 04", "[IGG] US01 - Los Angeles", "[IGG] 硅谷 - 12"):
        assert matches(us_g, good)
    for bad in ("[IGG] AUS - Sydney 01", "[IGG] RUSSIA 02", "[IGG] HK - US", "[IGG] HKG-US 01", "[IGG] TW-US 01", "[IGG] US - Seattle - 05", "[IGG] ChatGPT & AI 专线"):
        assert not matches(us_g, bad)

    for good in ("[IGG] JP - 日本原生 - 05", "[IGG] JP - Tokyo 01", "[IGG] SG - 新加坡 02"):
        assert matches(jpsg_g, good)
    for bad in ("[IGG] JP - 日本 - 06", "[IGG] JP - 日本 - 06号", "[IGG] JP - Japan - 07", "[IGG] JP - Tokyo - 10", "[IGG] TW-JP 02", "[IGG] SG - NF 03", "[IGG] SG - NF03"):
        assert not matches(jpsg_g, bad)
        assert not matches(auto_g, bad)
        assert not matches(ai_fb_g, bad)
    assert not matches(ai_fb_g, "[IGG] FR - 法国巴黎")


def test_hy2_strict_validation() -> None:
    """严格对齐 Mihomo v1.19.33 StringToBps：仅整数、无小数、无首尾空白、拒收 heartbeat。"""
    with tempfile.TemporaryDirectory() as td:
        for bad_patch in (
            {"up": "30 mbps"},
            {"down": "100 MBPS"},
            {"up": "1 gbps"},
            {"down": "30 mb/s"},
            {"up": "1.5 Mbps"},
            {"up": "30 Mbps "},
            {"up": " 30 Mbps"},
            {"up": 1.5},
            {"up": -10},
            {"up": True},
            {"heartbeat": 10},
        ):
            p = pathlib.Path(td) / "bad.yaml"
            nodes = fixture_aws_nodes()
            nodes[1].update(bad_patch)
            p.write_text(yaml.safe_dump({"proxies": nodes}), encoding="utf-8")
            try:
                builder.load_aws_nodes(p)
                raise AssertionError(f"Expected ValueError for {bad_patch}")
            except ValueError:
                pass

        for good_patch in ({}, {"up": "30"}, {"up": "30 Mbps", "down": "100 Mbps"}, {"up": "1 Gbps"}, {"up": 50}):
            p = pathlib.Path(td) / "good.yaml"
            nodes = fixture_aws_nodes()
            nodes[1].update(good_patch)
            p.write_text(yaml.safe_dump({"proxies": nodes}), encoding="utf-8")
            assert len(builder.load_aws_nodes(p)) == 2


def test_sandbox_verifier_rejects_all_false_positives() -> None:
    """覆盖 P1-C 与全部假通过：Hy2 异常、无健康 IGG 备选、过期测速时间、fixed、Selector 漂移、伪装 Direct、DNS。"""
    top, prov = make_healthy_catalog()
    igg_names = {x["name"] for x in prov["igg-sub"]["proxies"]}
    healthy = verifier.merge_proxy_catalog(top, prov)
    assert not verifier.evaluate_groups(healthy, provider_proxy_names=igg_names)

    # 1. Hy2 不健康必须失败
    bad_hy2 = yaml.safe_load(yaml.safe_dump(healthy))
    bad_hy2["AWS-SanJose-Hy2"]["extra"][builder.HEALTH_CHECK_URL]["alive"] = False
    assert verifier.evaluate_groups(bad_hy2, provider_proxy_names=igg_names)

    # 2. Hy2 节点缺失必须失败
    miss_hy2 = yaml.safe_load(yaml.safe_dump(healthy))
    miss_hy2.pop("AWS-SanJose-Hy2")
    assert verifier.evaluate_groups(miss_hy2, provider_proxy_names=igg_names)

    # 3. fallback 全部 IGG 候选不健康必须失败
    bad_igg_fb = yaml.safe_load(yaml.safe_dump(healthy))
    bad_igg_fb["[IGG] US - 圣何塞 - 04"]["extra"][builder.HEALTH_CHECK_URL]["alive"] = False
    bad_igg_fb["[IGG] JP - 日本东京 - 02"]["extra"][builder.HEALTH_CHECK_URL]["alive"] = False
    assert verifier.evaluate_groups(bad_igg_fb, provider_proxy_names=igg_names)

    # 4. fallback 第三候选是额外非 igg-sub 节点（与 igg-sub 交集为空）必须失败
    fake_third = yaml.safe_load(yaml.safe_dump(healthy))
    fake_third["AWS-Extra"] = make_healthy_leaf("AWS-Extra", "Vless", 150)
    fake_third[builder.GROUP_AI_FAILOVER]["all"] = ["AWS-SanJose-Reality", "AWS-SanJose-Hy2", "AWS-Extra"]
    assert verifier.evaluate_groups(fake_third, provider_proxy_names=igg_names)

    # 5. 多年前的陈旧测速记录必须失败
    stale_top, stale_prov = make_healthy_catalog(ts="2020-01-01T00:00:00+00:00")
    stale_merged = verifier.merge_proxy_catalog(stale_top, stale_prov)
    assert verifier.evaluate_groups(stale_merged, provider_proxy_names=igg_names)

    # 6. fixed / Selector 漂移 / 伪装 Direct
    fixed_fb = yaml.safe_load(yaml.safe_dump(healthy))
    fixed_fb[builder.GROUP_AI_FAILOVER]["fixed"] = "OldSubgroup"
    assert verifier.evaluate_groups(fixed_fb, provider_proxy_names=igg_names)

    drifted = yaml.safe_load(yaml.safe_dump(healthy))
    drifted[builder.GROUP_AI]["now"] = "AWS-SanJose-Reality"
    assert verifier.evaluate_groups(drifted, provider_proxy_names=igg_names)

    fake_direct = yaml.safe_load(yaml.safe_dump(healthy))
    fake_direct["[IGG] US - 圣何塞 - 04"]["type"] = "Direct"
    assert verifier.evaluate_groups(fake_direct, provider_proxy_names=igg_names)

    # 7. DNS 严格校验
    for bad_ip in ("0.0.0.0", "127.0.0.1", "100.64.0.42", "198.18.0.5", "192.0.2.1", "224.0.0.1"):
        assert verifier.evaluate_dns_response("overseas-bad", {"Status": 0, "Answer": [{"type": 1, "data": bad_ip}]}, "overseas")
    assert not verifier.evaluate_dns_response("overseas-ok", {"Status": 0, "Answer": [{"type": 1, "data": "1.1.1.1"}]}, "overseas")
    assert verifier.evaluate_dns_response(
        "exact-mixed",
        {"Status": 0, "Answer": [{"type": 1, "data": "203.0.113.10"}, {"type": 1, "data": "1.1.1.1"}]},
        "exact_ip",
        expected_ip="203.0.113.10",
    )


def test_verify_live_deployment_api_rules_and_scutil_matrix() -> None:
    """覆盖 P0-01 / P1-D / P1-E：Mixed 大小写、规则顺序/禁用态、any:5353、mixed-port=0、飞书 hitCount、scutil 脱敏。"""
    cfg = builder.build_unified_config(fixture_aws_nodes(), fixture_private_cfg())
    priv = fixture_private_cfg()
    top, prov = make_healthy_catalog()

    good_scutil = """<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
    2 : 100.64.0.0/10
    3 : 100.100.100.100
    4 : *.ts.net
    5 : site.example.net
    6 : 203.0.113.10
  }
  HTTPEnable : 1
  HTTPPort : 7897
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 0
}"""

    def run_case(
        cfg_override: dict | None = None,
        rules_override: list[dict] | None = None,
        scutil_text: str = good_scutil,
        daily_ip: str = "198.51.100.99",
        daily_loc: str = "JP",
        increment_feishu_hit: bool = True,
    ):
        calls: list[tuple[str, str]] = []
        state = {"feishu_hits": 10}
        orig_api = deployer_mod.unix_api_json
        orig_sub = deployer_mod.subprocess

        def fake_api(_sock, path, method="GET", payload=None, **_kw):
            calls.append((method, path))
            if method in ("PUT", "DELETE"):
                return {}
            if path == "/rules":
                if rules_override is not None:
                    return {"rules": rules_override}
                return {"rules": make_healthy_live_rules(feishu_hits=state["feishu_hits"])}
            if path == "/providers/rules":
                return {"providers": {k: {"ruleCount": 5} for k in cfg["rule-providers"]}}
            if path == "/providers/proxies":
                return {"providers": prov}
            if path == "/proxies":
                return {"proxies": top}
            if path == "/configs":
                base = {
                    "mode": "rule",
                    "allow-lan": False,
                    "bind-address": "127.0.0.1",
                    "mixed-port": 7897,
                    "ipv6": False,
                    "sniffing": True,
                    "tun": {
                        "enable": True,
                        "stack": "Mixed",
                        "auto-route": True,
                        "dns-hijack": ["any:53", "tcp://any:53"],
                        "route-exclude-address": list(deployer_mod.REQUIRED_TUN_EXCLUDES),
                    },
                }
                if cfg_override:
                    base.update(cfg_override)
                return base
            if "codex-cloud-environments" in path:
                return {"Status": 0, "Answer": [{"type": 1, "data": "1.1.1.1"}]}
            if "host.tail.ts.net" in path:
                return {"Status": 0, "Answer": [{"type": 1, "data": "100.64.0.42"}]}
            if "www.site.example.net" in path:
                return {"Status": 0, "Answer": [{"type": 1, "data": "203.0.113.10"}]}
            raise AssertionError(f"Unexpected path: {path}")

        def fake_run(cmd, **_kw):
            url = cmd[-1]
            if "chatgpt.com" in url:
                return types.SimpleNamespace(returncode=0, stdout="loc=US\nip=198.51.100.10\n__CODE__=200", stderr="")
            if "cloudflare.com" in url:
                ip_line = f"ip={daily_ip}\n" if daily_ip else ""
                return types.SimpleNamespace(returncode=0, stdout=f"loc={daily_loc}\n{ip_line}__CODE__=200", stderr="")
            if "feishu.cn" in url and increment_feishu_hit:
                state["feishu_hits"] += 1
            return types.SimpleNamespace(returncode=0, stdout="200", stderr="")

        deployer_mod.unix_api_json = fake_api
        deployer_mod.subprocess = types.SimpleNamespace(run=fake_run)
        try:
            deployer_mod.verify_live_deployment(cfg, priv, pathlib.Path("/tmp/fake.sock"), scutil_fn=lambda: scutil_text)
            return True, calls, ""
        except RuntimeError as exc:
            return False, calls, str(exc)
        finally:
            deployer_mod.unix_api_json = orig_api
            deployer_mod.subprocess = orig_sub

    assert run_case()[0], "Healthy Mixed case must pass"
    assert run_case({"tun": {"enable": True, "stack": "mixed", "auto-route": True, "dns-hijack": ["any:53"], "route-exclude-address": list(deployer_mod.REQUIRED_TUN_EXCLUDES)}})[0]

    # 1. 错误核心参数（含 any:5353 与 mixed-port: 0）必须在任何 PUT/DELETE 之前拒绝
    for bad_cfg in (
        {"tun": {"enable": True, "stack": "System", "auto-route": True, "dns-hijack": ["any:53"], "route-exclude-address": list(deployer_mod.REQUIRED_TUN_EXCLUDES)}},
        {"tun": {"enable": True, "stack": "Mixed", "auto-route": True, "dns-hijack": ["any:5353"], "route-exclude-address": list(deployer_mod.REQUIRED_TUN_EXCLUDES)}},
        {"mixed-port": 0},
        {"mode": "global"},
        {"allow-lan": True},
    ):
        ok, calls, _ = run_case(cfg_override=bad_cfg)
        assert not ok and not [c for c in calls if c[0] in ("PUT", "DELETE")], f"Failed to reject {bad_cfg} pre-mutation"

    # 2. P1-D 规则顺序与禁用态：前置飞书代理覆盖 / cv-ai-global 被禁用 / 前置 MATCH,DIRECT 全部在 PUT/DELETE 前拒绝
    r_disabled = make_healthy_live_rules()
    r_disabled[2]["extra"]["disabled"] = True
    ok, calls, _ = run_case(rules_override=r_disabled)
    assert not ok and not [c for c in calls if c[0] in ("PUT", "DELETE")]

    r_early_match = [{"type": "Match", "payload": "", "proxy": "DIRECT", "extra": {"disabled": False}}] + make_healthy_live_rules()
    ok, calls, _ = run_case(rules_override=r_early_match)
    assert not ok and not [c for c in calls if c[0] in ("PUT", "DELETE")]

    r_feishu_hijack = [{"type": "DomainSuffix", "payload": "feishu.cn", "proxy": builder.GROUP_DAILY, "extra": {"disabled": False}}] + make_healthy_live_rules()
    ok, calls, _ = run_case(rules_override=r_feishu_hijack)
    assert not ok and not [c for c in calls if c[0] in ("PUT", "DELETE")]

    # 3. P1-D 飞书未命中 DIRECT 规则（hitCount 未增长）必须拒绝
    ok, _, _ = run_case(increment_feishu_hit=False)
    assert not ok, "Feishu without DIRECT hitCount increment must fail"

    # 4. P1-E 开发下载/IGG 缺少 IP 或与 AWS 主线 IP 相同必须拒绝
    assert not run_case(daily_ip="")[0]
    assert not run_case(daily_ip="198.51.100.10")[0]

    # 5. scutil 缺少绕过项报错不得泄漏具体私人域名
    ok, _, err_msg = run_case(scutil_text=good_scutil.replace("5 : site.example.net", "5 : other.example"))
    assert not ok and "site.example.net" not in err_msg


def test_transactional_deploy_p0a_journal_faults_and_p0b_concurrent_profiles() -> None:
    """
    严格测试 P0-A、P0-B、P1-A、P1-B：
    - 事务日志在首写、verifying、rolling_back 抛 OSError 时，绝不阻断文件恢复、旧服务启动与运行态复核；
    - 新 Clash 启动后外部并发向 profiles.yaml 新增订阅，验收失败回滚时按 UID 合并恢复且保留新增订阅；
    - 独立 rollback.py 无 --no-restart-for-test 旁路，验证损坏备份拒绝恢复；
    - verify_rollback_runtime 拒绝 1 条 MATCH,DIRECT 的退化运行态。
    """
    cfg = builder.build_unified_config(fixture_aws_nodes(), fixture_private_cfg())
    rendered = builder.render_yaml(cfg)
    priv = fixture_private_cfg()

    def init_cv(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, dict[str, str]]:
        cv = root / "cv"
        (cv / "profiles").mkdir(parents=True)
        broot = root / "backups"
        orig = {
            "profiles.yaml": "# orig\ncurrent: OldProfile\nitems:\n- uid: OldProfile\n  type: remote\n  file: Old.yaml\n",
            "config.yaml": "mixed-port: 7897\nipv6: true\nmode: rule\n",
            "dns_config.yaml": "dns:\n  enable: true\nhosts:\n  custom.internal: 192.168.1.99\n",
            "verge.yaml": "enable_tun_mode: true\nenable_system_proxy: false\nenable_dns_settings: true\nsystem_proxy_bypass: custom-bypass.example\n",
            "profiles/Merge.yaml": "# GLOBAL MERGE\n",
        }
        for rel, content in orig.items():
            (cv / rel).write_text(content, encoding="utf-8")
        return cv, broot, orig

    # 0. 回归保留：全部 9 个写入位置 OSError + KeyboardInterrupt 均完整还原且重启旧现网，同时保留 dns_config.yaml(hosts) 与退出期新增订阅
    for fail_idx, exc_cls in [(i, OSError) for i in range(9)] + [(6, KeyboardInterrupt)]:
        with tempfile.TemporaryDirectory() as td:
            cv, broot, orig = init_cv(pathlib.Path(td))
            st = {"writes": 0, "starts": 0, "rb": 0}

            def faulty_w(target: pathlib.Path, content: bytes, mode: int) -> None:
                idx = st["writes"]
                st["writes"] += 1
                if idx == fail_idx:
                    raise exc_cls(f"injected {exc_cls.__name__}#{idx}")
                deployer_mod.atomic_write_bytes(target, content, mode)

            dep0 = deployer_mod.TransactionalDeployer(
                cv_dir=cv,
                backup_root=broot,
                stop_fn=lambda: None,
                start_fn=lambda: st.__setitem__("starts", st["starts"] + 1),
                wait_socket_fn=lambda: cv / "fake.sock",
                verify_live_fn=lambda _c, _p, _s: None,
                verify_rollback_fn=lambda _s, _b: st.__setitem__("rb", st["rb"] + 1),
                capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50, "prev_tun_enable": True},
                write_fn=faulty_w,
            )
            try:
                dep0.deploy(cfg, rendered, priv)
                raise AssertionError(f"Expected {exc_cls.__name__}#{fail_idx}")
            except exc_cls:
                pass
            for rel, content in orig.items():
                assert (cv / rel).read_text(encoding="utf-8") == content
            assert st["starts"] == 1 and st["rb"] == 1

    # 1. P0-A: 事务日志在 (a) 首次写入持续失败、(b) verifying 持续失败、(c) rolling_back 首次失败三种场景下，都必须完成恢复并重启旧 Clash！
    for fail_status in ("snapshotted", "verifying", "rolling_back"):
        with tempfile.TemporaryDirectory() as td:
            cv, broot, orig = init_cv(pathlib.Path(td))
            state = {"starts": 0, "rb_verified": 0, "fail_once_done": False}

            class JournalFaultDeployer(deployer_mod.TransactionalDeployer):
                def _write_journal(self, jstate):
                    if jstate.get("status") == fail_status:
                        if fail_status == "rolling_back":
                            if not state["fail_once_done"]:
                                state["fail_once_done"] = True
                                raise OSError("injected rolling_back journal write failure")
                        else:
                            raise OSError(f"injected {fail_status} journal write failure")
                    super()._write_journal(jstate)

            def live_verify(_c, _p, _s):
                if fail_status == "rolling_back":
                    raise RuntimeError("trigger rollback to test rolling_back journal failure")

            dep = JournalFaultDeployer(
                cv_dir=cv,
                backup_root=broot,
                stop_fn=lambda: None,
                start_fn=lambda: state.__setitem__("starts", state["starts"] + 1),
                wait_socket_fn=lambda: cv / "fake.sock",
                verify_live_fn=live_verify,
                verify_rollback_fn=lambda _s, _b: state.__setitem__("rb_verified", state["rb_verified"] + 1),
                capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50, "prev_tun_enable": True},
            )
            try:
                dep.deploy(cfg, rendered, priv)
                raise AssertionError(f"Expected failure for journal fault {fail_status}")
            except (OSError, RuntimeError):
                pass

            for rel, content in orig.items():
                assert (cv / rel).read_text(encoding="utf-8") == content, f"{rel} not restored under journal fault {fail_status}"
            assert not (cv / "profiles" / "OscarUnified.yaml").exists()
            assert state["starts"] >= 1 and state["rb_verified"] == 1, f"Old Clash not restarted/verified under {fail_status}: {state}"

    # 2. P0-B: 新 Clash 启动后、验收失败前，用户外部新增无关订阅 -> 回滚必须恢复 OldProfile 且完整保留新增订阅！
    with tempfile.TemporaryDirectory() as td:
        cv, broot, orig = init_cv(pathlib.Path(td))

        def live_verify_with_concurrent_sub(_c, _p, _s):
            p = cv / "profiles.yaml"
            d = yaml.safe_load(p.read_text(encoding="utf-8"))
            d["items"].append({"uid": "ConcurrentNewSub", "type": "remote", "file": "New.yaml"})
            p.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")
            raise RuntimeError("simulated live verify failure after concurrent sub add")

        dep = deployer_mod.TransactionalDeployer(
            cv_dir=cv,
            backup_root=broot,
            stop_fn=lambda: None,
            start_fn=lambda: None,
            wait_socket_fn=lambda: cv / "fake.sock",
            verify_live_fn=live_verify_with_concurrent_sub,
            verify_rollback_fn=lambda _s, _b: None,
            capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50, "prev_tun_enable": True},
        )
        try:
            dep.deploy(cfg, rendered, priv)
            raise AssertionError("Expected live verify failure")
        except RuntimeError:
            pass

        pdata = yaml.safe_load((cv / "profiles.yaml").read_text(encoding="utf-8"))
        assert pdata["current"] == "OldProfile", "current must be restored to OldProfile"
        assert any(i.get("uid") == "ConcurrentNewSub" for i in pdata["items"]), "ConcurrentNewSub was wiped by rollback!"
        assert not any(i.get("uid") == "OscarUnified" for i in pdata["items"]), "OscarUnified should be removed on rollback"
        assert not (cv / "profiles" / "OscarUnified.yaml").exists()

        # 确认正式生成的 rollback.py 绝不含 --no-restart-for-test 旁路，且具备 --verify-only 与部署锁
        bdir = next(broot.glob("deploy-*"))
        rb_code = (bdir / "rollback.py").read_text(encoding="utf-8")
        assert "--no-restart-for-test" not in rb_code
        assert "fcntl.flock" in rb_code
        assert "active-transaction.json" in rb_code
        assert subprocess.run([sys.executable, str(bdir / "rollback.py"), "--verify-only"], capture_output=True).returncode == 0

    # 2b. P0-A (stderr 故障): ENOSPC 与 BrokenPipeError 写 stderr 时绝不阻断实际回滚与旧服务重启！
    for err_cls, err_args in ((OSError, (errno.ENOSPC, "No space left on device")), (BrokenPipeError, (errno.EPIPE, "Broken pipe"))):
        with tempfile.TemporaryDirectory() as td:
            cv, broot, orig = init_cv(pathlib.Path(td))
            st_err = {"writes": 0, "starts": 0, "rb": 0}

            class FailingStderr:
                def write(self, _s):
                    raise err_cls(*err_args)

                def flush(self):
                    raise err_cls(*err_args)

            def fail_at_8(target: pathlib.Path, content: bytes, mode: int) -> None:
                idx = st_err["writes"]
                st_err["writes"] += 1
                if idx == 7:
                    raise OSError("fail #8")
                deployer_mod.atomic_write_bytes(target, content, mode)

            class AlsoJournalFailDeployer(deployer_mod.TransactionalDeployer):
                def _write_journal(self, jstate):
                    if jstate.get("status") == "rolling_back":
                        raise OSError(errno.ENOSPC, "journal disk full")
                    super()._write_journal(jstate)

            dep_err = AlsoJournalFailDeployer(
                cv_dir=cv,
                backup_root=broot,
                stop_fn=lambda: None,
                start_fn=lambda: st_err.__setitem__("starts", st_err["starts"] + 1),
                wait_socket_fn=lambda: cv / "fake.sock",
                verify_live_fn=lambda _c, _p, _s: None,
                verify_rollback_fn=lambda _s, _b: st_err.__setitem__("rb", st_err["rb"] + 1),
                capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50, "prev_tun_enable": True},
                write_fn=fail_at_8,
            )
            with contextlib.redirect_stderr(FailingStderr()):
                try:
                    dep_err.deploy(cfg, rendered, priv)
                    raise AssertionError("Expected write failure")
                except OSError:
                    pass
            for rel, content in orig.items():
                assert (cv / rel).read_text(encoding="utf-8") == content, f"stderr {err_cls.__name__} broke restore of {rel}"
            assert st_err["starts"] == 1 and st_err["rb"] == 1, f"stderr {err_cls.__name__} blocked restart/verify: {st_err}"

    # 2c. P0-B (三种精确并发时序): before9 修改订阅 / new2 外部新建目标文件 / after9 替换瞬间修改订阅
    # 时序 1: 第 8 个文件写完后、第 9 个 profiles.yaml 写前，外部新增订阅并修改 desc -> 必须 100% 保留！
    with tempfile.TemporaryDirectory() as td:
        cv, broot, orig = init_cv(pathlib.Path(td))
        wcnt = {"n": 0}

        def write_then_mutate_before9(target: pathlib.Path, content: bytes, mode: int) -> None:
            deployer_mod.atomic_write_bytes(target, content, mode)
            wcnt["n"] += 1
            if wcnt["n"] == 8:
                p = cv / "profiles.yaml"
                d = yaml.safe_load(p.read_text(encoding="utf-8"))
                d["items"][0]["desc"] = "updated-by-user"
                d["items"].append({"uid": "Before9Sub", "type": "remote", "file": "B9.yaml"})
                p.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")

        dep_b9 = deployer_mod.TransactionalDeployer(
            cv_dir=cv, backup_root=broot, stop_fn=lambda: None, start_fn=lambda: None,
            wait_socket_fn=lambda: cv / "fake.sock", verify_live_fn=lambda _c, _p, _s: None,
            verify_rollback_fn=lambda _s, _b: None,
            capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50},
            write_fn=write_then_mutate_before9,
        )
        try:
            dep_b9.deploy(cfg, rendered, priv)
            raise AssertionError("Expected before9 conflict abort")
        except RuntimeError:
            pass
        p_after = yaml.safe_load((cv / "profiles.yaml").read_text(encoding="utf-8"))
        assert p_after["current"] == "OldProfile"
        assert any(i.get("uid") == "Before9Sub" for i in p_after["items"]), "before9 new sub was lost!"
        assert any(i.get("desc") == "updated-by-user" for i in p_after["items"]), "before9 edit was lost!"
        assert not (cv / "profiles" / "OscarUnified.yaml").exists()

    # 时序 2: 第 1 个文件写完后，外部新建第 2 个目标文件 mOscarUnified.yaml -> 中止回滚绝不可删除该外部文件！
    with tempfile.TemporaryDirectory() as td:
        cv, broot, orig = init_cv(pathlib.Path(td))
        wcnt = {"n": 0}
        ext_target = cv / "profiles" / "mOscarUnified.yaml"

        def write_then_spawn_new2(target: pathlib.Path, content: bytes, mode: int) -> None:
            deployer_mod.atomic_write_bytes(target, content, mode)
            wcnt["n"] += 1
            if wcnt["n"] == 1:
                ext_target.write_text("# EXTERNAL USER FILE\n", encoding="utf-8")

        dep_n2 = deployer_mod.TransactionalDeployer(
            cv_dir=cv, backup_root=broot, stop_fn=lambda: None, start_fn=lambda: None,
            wait_socket_fn=lambda: cv / "fake.sock", verify_live_fn=lambda _c, _p, _s: None,
            verify_rollback_fn=lambda _s, _b: None,
            capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50},
            write_fn=write_then_spawn_new2,
        )
        try:
            dep_n2.deploy(cfg, rendered, priv)
            raise AssertionError("Expected new2 conflict abort")
        except RuntimeError:
            pass
        assert ext_target.exists() and ext_target.read_text(encoding="utf-8") == "# EXTERNAL USER FILE\n", "new2 external file was deleted!"
        assert not (cv / "profiles" / "OscarUnified.yaml").exists()

    # 时序 3: 第 9 个 profiles.yaml 替换刚完成、write_fn 返回前，外部立即新增订阅，随后验收失败 -> 必须按 planned_hashes 合并保留！
    with tempfile.TemporaryDirectory() as td:
        cv, broot, orig = init_cv(pathlib.Path(td))

        def write_and_immediate_edit(target: pathlib.Path, content: bytes, mode: int) -> None:
            deployer_mod.atomic_write_bytes(target, content, mode)
            if target.name == "profiles.yaml":
                d = yaml.safe_load(target.read_text(encoding="utf-8"))
                d["items"].append({"uid": "InstantAfterReplaceSub", "type": "remote", "file": "IAR.yaml"})
                target.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")

        dep_iar = deployer_mod.TransactionalDeployer(
            cv_dir=cv, backup_root=broot, stop_fn=lambda: None, start_fn=lambda: None,
            wait_socket_fn=lambda: cv / "fake.sock",
            verify_live_fn=lambda _c, _p, _s: (_ for _ in ()).throw(RuntimeError("live fail")),
            verify_rollback_fn=lambda _s, _b: None,
            capture_baseline_fn=lambda _d: {"prev_mode": "rule", "prev_rule_count": 50},
            write_fn=write_and_immediate_edit,
        )
        try:
            dep_iar.deploy(cfg, rendered, priv)
            raise AssertionError("Expected live fail")
        except RuntimeError:
            pass
        p_iar = yaml.safe_load((cv / "profiles.yaml").read_text(encoding="utf-8"))
        assert p_iar["current"] == "OldProfile"
        assert any(i.get("uid") == "InstantAfterReplaceSub" for i in p_iar["items"]), "after-replace concurrent sub was lost!"

    # 3. P1-A: verify_rollback_runtime 必须拒绝仅 1 条 MATCH,DIRECT 的退化运行态
    orig_api = deployer_mod.unix_api_json
    try:
        def degraded_api(_sock, path, **_kw):
            if path == "/configs":
                return {"mode": "rule", "tun": {"enable": True}}
            if path == "/rules":
                return {"rules": [{"type": "Match", "payload": "", "proxy": "DIRECT"}]}
            if path == "/proxies":
                return {"proxies": {"DIRECT": {"type": "Direct"}}}
            return {}

        deployer_mod.unix_api_json = degraded_api
        # 将超时缩短避免测试空等
        orig_time = deployer_mod.time
        fake_now = [1000.0]

        class FastTime:
            @staticmethod
            def time():
                fake_now[0] += 5.0
                return fake_now[0]

            @staticmethod
            def sleep(_s):
                pass

        deployer_mod.time = FastTime
        try:
            deployer_mod.verify_rollback_runtime(
                pathlib.Path("/tmp/fake.sock"),
                {"prev_mode": "rule", "prev_rule_count": 150, "prev_tun_enable": True, "prev_tail_proxy": "🐟 漏网之鱼"},
            )
            raise AssertionError("Degraded 1-rule fallback must be rejected by verify_rollback_runtime")
        except RuntimeError:
            pass
        finally:
            deployer_mod.time = orig_time
    finally:
        deployer_mod.unix_api_json = orig_api


def test_audit_macos_sh_runtime_aligned_matrix() -> None:
    """用本地 Unix Socket 真实运行 bash scripts/audit-macos.sh，覆盖健康与 13 类故障场景。"""
    top, prov = make_healthy_catalog()
    managed_rp = {pid: {"type": "File", "behavior": beh, "format": "mrs", "ruleCount": 10, "updatedAt": fresh_iso_now()} for pid, _, _, beh in builder.MANAGED_RULE_PROVIDERS}

    def run_audit(responses: dict[str, dict]) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="cv-audit-test-") as td:
            sock_path = pathlib.Path(td) / "mihomo.sock"

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_GET(self):
                    key = self.path.split("?", 1)[0]
                    payload = responses.get(key)
                    if payload is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    raw = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            class UnixHTTPServer(socketserver.UnixStreamServer):
                allow_reuse_address = True

            srv = UnixHTTPServer(str(sock_path), Handler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                env = verifier.clean_curl_env()
                env["CV_MIHOMO_SOCKET"] = str(sock_path)
                return subprocess.run(["bash", str(AUDIT_SCRIPT_PATH)], capture_output=True, text=True, env=env, timeout=15)
            finally:
                srv.shutdown()
                srv.server_close()

    def base_responses() -> dict[str, dict]:
        return {
            "/version": {"meta": True, "version": "v1.19.33"},
            "/configs": {
                "mode": "rule",
                "allow-lan": False,
                "bind-address": "127.0.0.1",
                "mixed-port": 7897,
                "ipv6": False,
                "unified-delay": True,
                "tcp-concurrent": True,
                "sniffing": True,
                "tun": {
                    "enable": True,
                    "stack": "Mixed",
                    "auto-route": True,
                    "dns-hijack": ["any:53", "tcp://any:53"],
                    "route-exclude-address": list(deployer_mod.REQUIRED_TUN_EXCLUDES),
                },
            },
            "/providers/proxies": {"providers": yaml.safe_load(yaml.safe_dump(prov))},
            "/providers/rules": {"providers": yaml.safe_load(yaml.safe_dump(managed_rp))},
            "/rules": {"rules": make_healthy_live_rules()},
            "/proxies": {"proxies": yaml.safe_load(yaml.safe_dump(top))},
            "/dns/query": {"Status": 0, "Answer": [{"type": 1, "data": "1.1.1.1"}]},
        }

    r_ok = run_audit(base_responses())
    assert r_ok.returncode == 0 and "audit PASSED" in r_ok.stdout, f"Healthy audit failed:\n{r_ok.stdout}\n{r_ok.stderr}"

    for label, mutate in [
        ("extra-alive-false", lambda d: d["/proxies"]["proxies"]["AWS-SanJose-Reality"]["extra"][builder.HEALTH_CHECK_URL].__setitem__("alive", False)),
        ("hy2-unhealthy", lambda d: d["/proxies"]["proxies"]["AWS-SanJose-Hy2"]["extra"][builder.HEALTH_CHECK_URL].__setitem__("alive", False)),
        ("ai-drifted-to-single", lambda d: d["/proxies"]["proxies"][builder.GROUP_AI].__setitem__("now", "AWS-SanJose-Reality")),
        ("fb-only-reality", lambda d: d["/proxies"]["proxies"][builder.GROUP_AI_FAILOVER].__setitem__("all", ["AWS-SanJose-Reality"])),
        ("reject-leaf", lambda d: d["/proxies"]["proxies"][builder.GROUP_IGG_US].__setitem__("now", "REJECT")),
        ("direct-leak", lambda d: d["/proxies"]["proxies"][builder.GROUP_DAILY].__setitem__("now", "DIRECT")),
        ("stale-fixed", lambda d: d["/proxies"]["proxies"][builder.GROUP_AI_FAILOVER].__setitem__("fixed", "OldGroup")),
        ("missing-rp", lambda d: d["/providers/rules"]["providers"].pop("oscar-cn-ip")),
        ("empty-tun-exclude", lambda d: d["/configs"]["tun"].__setitem__("route-exclude-address", [])),
        ("hijack-5353-only", lambda d: d["/configs"]["tun"].__setitem__("dns-hijack", ["any:5353"])),
        ("160-direct-rules", lambda d: d["/rules"].__setitem__("rules", [{"type": "Domain", "payload": f"x{i}.test", "proxy": "DIRECT"} for i in range(160)])),
        ("cgnat-dns", lambda d: d["/dns/query"].__setitem__("Answer", [{"type": 1, "data": "100.64.0.5"}])),
        ("rfc5737-dns", lambda d: d["/dns/query"].__setitem__("Answer", [{"type": 1, "data": "198.51.100.10"}])),
    ]:
        bad = base_responses()
        mutate(bad)
        assert run_audit(bad).returncode != 0, f"audit-macos.sh failed to catch {label}"


def test_no_private_literals_in_public_files() -> None:
    """全仓公开文件扫描（进入目录前剪枝 .local/.git），严禁私网/密钥/订阅 token/非保留公网 IP 入库。"""
    allowed_public_ips = {"223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8", "127.0.0.1", "0.0.0.0", "100.100.100.100"}
    allowed_prefixes = (
        "10.", "172.16.", "192.168.", "198.18.", "198.19.", "198.51.100.", "203.0.113.", "192.0.2.", "100.64.", "127.", "169.254.", "224.", "240.", "255."
    )
    poison_check_prefixes = ("31.13.", "162.125.", "199.16.", "199.59.", "128.121.", "192.133.")

    ipv4_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    secret_url_re = re.compile(r"https?://[^\s'\"]*(?:token=|/c/[0-9a-f-]{16,}|:8443/[0-9a-f]{16,})", re.I)
    private_key_re = re.compile(r"BEGIN(?: [A-Z0-9]+)* PRIVATE KEY")

    # 自测 PKCS#8 与 RSA 私钥标题均可被检出
    assert private_key_re.search("-----BEGIN PRIVATE KEY-----")
    assert private_key_re.search("-----BEGIN RSA PRIVATE KEY-----")

    scanned = 0
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", ".local", "node_modules", "__pycache__")]
        for fname in files:
            path = pathlib.Path(root) / fname
            if path.suffix not in (".py", ".sh", ".js", ".yml", ".yaml", ".md", ".json"):
                continue
            rel = path.relative_to(REPO_ROOT)
            scanned += 1
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert not secret_url_re.search(text), f"Possible subscription secret URL in {rel}"
            if rel != pathlib.Path("tests/test-unified-profile.py"):
                assert not private_key_re.search(text), f"Possible private key material in {rel}"
            for ip in ipv4_re.findall(text):
                if ip in allowed_public_ips or ip.startswith(allowed_prefixes) or ip.startswith(poison_check_prefixes):
                    continue
                octets = [int(x) for x in ip.split(".")]
                if any(o > 255 for o in octets):
                    continue
                raise AssertionError(f"Unexpected non-reserved public IP {ip} in public file {rel}")
    assert scanned >= 8, f"Expected to scan >=8 public files, scanned {scanned}"


if __name__ == "__main__":
    test_core_settings_dns_order_and_sandbox_parity()
    test_igg_filter_adversarial_names()
    test_hy2_strict_validation()
    test_sandbox_verifier_rejects_all_false_positives()
    test_verify_live_deployment_api_rules_and_scutil_matrix()
    test_transactional_deploy_p0a_journal_faults_and_p0b_concurrent_profiles()
    test_audit_macos_sh_runtime_aligned_matrix()
    test_no_private_literals_in_public_files()
    print("ALL UNIT, ADVERSARIAL, ROLLBACK, AUDIT-SH & PRIVACY TESTS PASSED!")
    sys.exit(0)

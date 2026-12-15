#!/usr/bin/env python3
"""
事务级安全部署脚本：将统一主力配置（OscarUnified）部署到本机 Clash Verge Rev。

硬门禁与安全保障：
1. 强制先过 verge-mihomo -t（零 ERRO/level=error）+ 离线隔离沙盒全 7 关实测（同一份内存候选，无跳过开关）；
2. 互斥文件锁 + 持久化事务日志（active-transaction.json）+ 捕获 BaseException（含 KeyboardInterrupt / SIGTERM）；
   回滚阶段的日志写入异常绝不阻断实际文件恢复与旧服务重启；
3. 仅管理 OscarUnified 及其必需运行态文件：保留共享 dns_config.yaml（及用户 hosts）、全局 enable_dns_settings、
   合并保留用户已有 system_proxy_bypass，绝不触碰其他订阅与全局 Merge/Script；
4. 停机前采旧运行态基线，先停 Clash 落盘收敛后再读终态、建 SHA-256/权限快照与独立离线 rollback.py；
   写前逐目标复核存在性与摘要防并发修改，回滚时对外部修改过的 profiles.yaml 执行按 UID 合并恢复（不抹掉并发新增订阅）；
5. 重启后先校验 /configs（Mixed 大小写不敏感、mixed-port>0、精确 53 端口劫持、完整排除路由）与规则顺序/启用态，
   再清自动组 fixed、校 7 个 Selector、验 11 组与全部备选健康、macOS scutil 系统代理、双路出口分离与飞书 DIRECT 命中实证；
6. 独立 rollback.py 与部署共用互斥锁，恢复并复核旧运行态基线后自动关闭未完成事务状态。
"""

from __future__ import annotations

import argparse
import datetime
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Callable

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILDER_PATH = REPO_ROOT / "scripts" / "build-unified-profile.py"
VERIFIER_PATH = REPO_ROOT / "scripts" / "verify-unified-sandbox.py"
CV_DIR = pathlib.Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
DEFAULT_BACKUP_ROOT = REPO_ROOT / ".local" / "backups"

_bspec = importlib.util.spec_from_file_location("build_unified_profile", BUILDER_PATH)
assert _bspec and _bspec.loader
builder = importlib.util.module_from_spec(_bspec)
_bspec.loader.exec_module(builder)

_vspec = importlib.util.spec_from_file_location("verify_unified_sandbox", VERIFIER_PATH)
assert _vspec and _vspec.loader
verifier = importlib.util.module_from_spec(_vspec)
_vspec.loader.exec_module(verifier)

PROFILE_UID = "OscarUnified"
PROFILE_NAME = "Oscar 统一主力 (AWS+IGG)"
PROFILE_FILE = "OscarUnified.yaml"
EXT_UIDS = {
    "merge": "mOscarUnified",
    "script": "sOscarUnified",
    "rules": "rOscarUnified",
    "proxies": "pOscarUnified",
    "groups": "gOscarUnified",
}
MANAGED_PROFILE_UIDS = frozenset({PROFILE_UID, *EXT_UIDS.values()})

EMPTY_MERGE = "# Profile Enhancement Merge Template for Clash Verge\n"
EMPTY_SCRIPT = "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n"
EMPTY_LIST_YAML = "# Profile Enhancement Template for Clash Verge\n\nprepend: []\n\nappend: []\n\ndelete: []\n"

BASE_SYSTEM_PROXY_BYPASS = [
    "127.0.0.1",
    "::1",
    "localhost",
    "*.local",
    "*.lan",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "100.100.100.100",
    "*.ts.net",
    "*.tailscale.com",
    "*.tailscale.io",
    "<local>",
]

REQUIRED_TUN_EXCLUDES = (
    "100.64.0.0/10",
    "100.100.100.100/32",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "fc00::/7",
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_log(msg: str) -> None:
    """永不向外抛异常的恢复分支诊断输出（免疫 ENOSPC / BrokenPipeError）。"""
    try:
        print(msg, file=sys.stderr, flush=True)
    except BaseException:
        pass


def fsync_dir(dir_path: pathlib.Path) -> None:
    """尽力刷盘目录元数据（对不支持目录 fsync 的文件系统忽略 EINVAL/EBADF，真实 I/O 错误经 _safe_log 告警）。"""
    try:
        fd = os.open(str(dir_path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS, errno.EPERM):
            _safe_log(f"[WARN] fsync_dir failed on {dir_path.name}: {exc.strerror}")


def atomic_create_exclusive(target: pathlib.Path, content: bytes, mode: int = 0o600) -> None:
    """排他新建目标文件（O_CREAT|O_EXCL），从内核层彻底杜绝新建文件时的 TOCTOU 覆盖外部文件风险。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(target, mode)
        fsync_dir(target.parent)
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def atomic_write_bytes(target: pathlib.Path, content: bytes, mode: int = 0o600) -> None:
    """同目录临时文件落盘 + fsync + os.replace + 尽力目录 fsync。"""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp-", dir=str(target.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        fsync_dir(target.parent)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def has_port53_hijack(hijack_entries: list[Any]) -> bool:
    """精确校验 DNS 劫持包含端口 53（拒绝 any:5353 之类的假阳性）。"""
    for item in hijack_entries:
        s = str(item).strip()
        if ":" not in s:
            continue
        port = s.rsplit(":", 1)[-1].strip()
        if port == "53":
            return True
    return False


def _merge_restore_profiles_yaml(
    target: pathlib.Path,
    backup_bytes: bytes,
    expected_mode: int,
) -> None:
    """
    当新 Clash 启动后有并发写入修改了 profiles.yaml（如新增/更新无关订阅）时，
    按 UID 合并恢复：还原 current 与本项目管理条目，完整保留外部新增/更新的无关订阅。
    若当前 YAML 无法解析，保留冲突副本并明确报错，绝不静默覆盖。
    """
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        cur_data = yaml.safe_load(target.read_text(encoding="utf-8"))
        bak_data = yaml.safe_load(backup_bytes.decode("utf-8"))
        if not isinstance(cur_data, dict) or not isinstance(bak_data, dict):
            raise ValueError("profiles.yaml 顶层非字典结构")
    except Exception as exc:
        conflict_copy = target.with_name(f"{target.name}.conflict-{ts}")
        shutil.copy2(target, conflict_copy)
        raise RuntimeError(f"profiles.yaml 存在不可安全合并的外部修改，已保留冲突副本 {conflict_copy.name}: {exc}") from exc

    cur_items = [i for i in (cur_data.get("items") or []) if isinstance(i, dict)]
    bak_items = [i for i in (bak_data.get("items") or []) if isinstance(i, dict)]

    # 1. 保留当前磁盘上所有无关订阅的最新内容
    unrelated_cur = [i for i in cur_items if i.get("uid") not in MANAGED_PROFILE_UIDS]
    seen_uids = {i.get("uid") for i in unrelated_cur if i.get("uid")}
    # 2. 补回备份中存在但当前缺失的无关订阅，以及备份中原有的 OscarUnified/扩展条目（若之前存在）
    merged_items = list(unrelated_cur)
    for item in bak_items:
        uid = item.get("uid")
        if uid in MANAGED_PROFILE_UIDS:
            merged_items.append(item)
        elif uid not in seen_uids:
            merged_items.append(item)
            if uid:
                seen_uids.add(uid)

    merged_doc = dict(bak_data)
    merged_doc["current"] = bak_data.get("current")
    merged_doc["items"] = merged_items
    merged_text = "# Profiles Config for Clash Verge\n\n" + yaml.safe_dump(merged_doc, allow_unicode=True, sort_keys=False)
    atomic_write_bytes(target, merged_text.encode("utf-8"), mode=expected_mode)

    check = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(check, dict) or check.get("current") != bak_data.get("current"):
        raise RuntimeError("合并恢复 profiles.yaml 后 current 校验不一致")


def write_offline_rollback_script(backup_dir: pathlib.Path) -> pathlib.Path:
    """在备份目录内生成零网络依赖的独立一键回滚脚本（共用互斥锁、保留并发订阅、复核旧基线、收敛事务状态）。"""
    script = backup_dir / "rollback.py"
    code = '''#!/usr/bin/env python3
"""独立离线回滚脚本：共用部署互斥锁，写前验 SHA-256，保留并发无关订阅，重启复核旧基线并收敛事务状态。"""
import datetime, fcntl, hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile, time
import yaml

BACKUP_DIR = pathlib.Path(__file__).resolve().parent
BACKUP_ROOT = BACKUP_DIR.parent
LOCK_PATH = BACKUP_ROOT / ".deploy.lock"
JOURNAL_PATH = BACKUP_ROOT / "active-transaction.json"
MANAGED_UIDS = {"OscarUnified", "mOscarUnified", "sOscarUnified", "rOscarUnified", "pOscarUnified", "gOscarUnified"}

manifest = json.loads((BACKUP_DIR / "manifest.json").read_text(encoding="utf-8"))

def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def fsync_dir(d: pathlib.Path) -> None:
    try:
        fd = os.open(str(d), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass

def atomic_write(target: pathlib.Path, content: bytes, mode: int) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rb-", dir=str(target.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        fsync_dir(target.parent)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

def verify_backup_integrity() -> None:
    for entry in manifest["files"]:
        if entry["existed"]:
            src = BACKUP_DIR / "files" / entry["backup_rel"]
            if not src.exists():
                raise RuntimeError(f"Backup file missing: {entry['backup_rel']}")
            if sha256_file(src) != entry["sha256"]:
                raise RuntimeError(f"Backup SHA-256 mismatch: {entry['backup_rel']}")

def stop_clash_strict(timeout: float = 15.0) -> None:
    subprocess.run(["osascript", "-e", 'tell application "Clash Verge" to quit'], check=False)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if subprocess.run(["pgrep", "-x", "clash-verge"], capture_output=True).returncode != 0:
            time.sleep(0.8)
            return
        time.sleep(0.4)
    raise RuntimeError("Clash Verge failed to exit within timeout; aborting rollback write.")

def verify_old_runtime_baseline(baseline: dict, timeout: float = 25.0) -> None:
    uid = subprocess.check_output(["id", "-u"], text=True).strip()
    candidates = [
        pathlib.Path(f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
        pathlib.Path("/tmp/verge/verge-mihomo.sock"),
    ]
    exp_mode = str(baseline.get("prev_mode") or "").strip().casefold()
    exp_tun = baseline.get("prev_tun_enable")
    prev_rules = int(baseline.get("prev_rule_count") or 0)
    min_rules = min(prev_rules, 10) if prev_rules >= 2 else max(prev_rules, 1)
    exp_tail_proxy = str(baseline.get("prev_tail_proxy") or "").strip()

    deadline = time.time() + timeout
    last_err = "socket not ready"
    while time.time() < deadline:
        for sock in candidates:
            if sock.exists() and sock.is_socket():
                r_cfg = subprocess.run(["curl", "-q", "--fail", "--silent", "--max-time", "3", "--unix-socket", str(sock), "http://localhost/configs"], capture_output=True, text=True)
                r_rul = subprocess.run(["curl", "-q", "--fail", "--silent", "--max-time", "3", "--unix-socket", str(sock), "http://localhost/rules"], capture_output=True, text=True)
                if r_cfg.returncode == 0 and r_rul.returncode == 0:
                    cfg = json.loads(r_cfg.stdout)
                    rules = json.loads(r_rul.stdout).get("rules") or []
                    mode = str(cfg.get("mode") or "").strip().casefold()
                    tun_en = (cfg.get("tun") or {}).get("enable")
                    tail_proxy = str(rules[-1].get("proxy") or "").strip() if rules else ""
                    if exp_mode and mode != exp_mode:
                        last_err = f"mode={mode} != {exp_mode}"
                    elif exp_tun is not None and tun_en is not exp_tun:
                        last_err = f"tun.enable={tun_en} != {exp_tun}"
                    elif len(rules) < min_rules:
                        last_err = f"rules={len(rules)} < {min_rules}"
                    elif exp_tail_proxy and tail_proxy != exp_tail_proxy:
                        last_err = f"tail_proxy mismatch"
                    else:
                        return
        time.sleep(0.5)
    raise RuntimeError(f"Old Clash runtime failed baseline verification: {last_err}")

def merge_restore_profiles(target: pathlib.Path, backup_bytes: bytes, mode: int) -> None:
    cur_data = yaml.safe_load(target.read_text(encoding="utf-8"))
    bak_data = yaml.safe_load(backup_bytes.decode("utf-8"))
    if not isinstance(cur_data, dict) or not isinstance(bak_data, dict):
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        shutil.copy2(target, target.with_name(f"{target.name}.conflict-{ts}"))
        raise RuntimeError("profiles.yaml unparseable during merge restore; conflict copy saved.")
    cur_items = [i for i in (cur_data.get("items") or []) if isinstance(i, dict)]
    bak_items = [i for i in (bak_data.get("items") or []) if isinstance(i, dict)]
    unrelated_cur = [i for i in cur_items if i.get("uid") not in MANAGED_UIDS]
    seen = {i.get("uid") for i in unrelated_cur if i.get("uid")}
    merged = list(unrelated_cur)
    for item in bak_items:
        uid = item.get("uid")
        if uid in MANAGED_UIDS or uid not in seen:
            merged.append(item)
            if uid:
                seen.add(uid)
    doc = dict(bak_data)
    doc["current"] = bak_data.get("current")
    doc["items"] = merged
    atomic_write(target, ("# Profiles Config for Clash Verge\\n\\n" + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)).encode("utf-8"), mode)

verify_backup_integrity()
if "--verify-only" in sys.argv:
    print(f"Backup integrity OK ({len(manifest['files'])} entries).")
    sys.exit(0)

lock_f = open(LOCK_PATH, "a+", encoding="utf-8")
try:
    fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("ERROR: deploy lock is currently held by another process.", file=sys.stderr)
    sys.exit(1)

try:
    stop_clash_strict()
    planned_hashes = manifest.get("planned_hashes") or {}
    written_targets = set(manifest.get("written_targets") or [])
    has_written_tracking = "written_targets" in manifest
    for entry in manifest["files"]:
        target = pathlib.Path(entry["target"])
        tkey = str(target)
        # 跳过本事务尚未写入的目标，绝不覆盖或删除并发新建/修改的外部文件
        if has_written_tracking and tkey not in written_targets:
            continue
        expected_planned = planned_hashes.get(tkey)
        if entry["existed"]:
            src = BACKUP_DIR / "files" / entry["backup_rel"]
            bak_bytes = src.read_bytes()
            mode = int(entry["mode"])
            if target.exists() and sha256_file(target) == entry["sha256"]:
                continue
            if target.name == "profiles.yaml" and expected_planned and target.exists() and sha256_file(target) != expected_planned:
                merge_restore_profiles(target, bak_bytes, mode)
            else:
                if expected_planned and target.exists() and sha256_file(target) != expected_planned:
                    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                    shutil.copy2(target, target.with_name(f"{target.name}.conflict-{ts}"))
                atomic_write(target, bak_bytes, mode)
                if sha256_file(target) != entry["sha256"]:
                    raise RuntimeError(f"Post-restore SHA-256 mismatch on {target.name}")
                if (target.stat().st_mode & 0o777) != mode:
                    raise RuntimeError(f"Post-restore mode mismatch on {target.name}")
        else:
            if not target.exists():
                continue
            # 仅删除确认由本事务写入的新建文件；若内容不匹配 planned_hashes，绝不删除外部文件
            if expected_planned and sha256_file(target) != expected_planned:
                continue
            target.unlink(missing_ok=True)
            if target.parent.exists():
                fsync_dir(target.parent)
            if target.exists():
                raise RuntimeError(f"Failed to remove newly created file {target.name}")

    subprocess.run(["open", "-a", "Clash Verge"], check=True)
    verify_old_runtime_baseline(manifest.get("baseline") or {})

    # 仅在旧运行态核验通过且未完成事务对应本备份目录时，收敛事务状态为 rolled_back
    if JOURNAL_PATH.exists():
        j = json.loads(JOURNAL_PATH.read_text(encoding="utf-8"))
        if j.get("backup_dir") == str(BACKUP_DIR) and j.get("status") != "committed":
            j["status"] = "rolled_back"
            j["recovered_by"] = "standalone-rollback.py"
            j["updated_at"] = time.time()
            atomic_write(JOURNAL_PATH, json.dumps(j, ensure_ascii=False, indent=2).encode("utf-8"), 0o600)

    print(f"Rollback RESTORED & VERIFIED ({len(manifest['files'])} paths) from {BACKUP_DIR}")
finally:
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    lock_f.close()
'''
    atomic_write_bytes(script, code.encode("utf-8"), mode=0o700)
    return script


def verify_snapshot_integrity(backup_dir: pathlib.Path) -> dict[str, Any]:
    """恢复前一次性校验 manifest 中所有备份文件的存在性与 SHA-256，防止带病备份覆盖现网。"""
    manifest = json.loads((backup_dir / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["existed"]:
            src = backup_dir / "files" / entry["backup_rel"]
            if not src.exists():
                raise RuntimeError(f"备份文件缺失: {entry['backup_rel']}")
            actual = sha256_file(src)
            if actual != entry["sha256"]:
                raise RuntimeError(f"备份文件摘要校验失败 ({entry['backup_rel']}): 拒绝带病恢复")
    return manifest


def create_snapshot(
    targets: list[pathlib.Path],
    backup_root: pathlib.Path,
    baseline: dict[str, Any] | None = None,
    planned_hashes: dict[str, str] | None = None,
) -> pathlib.Path:
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:22]
    backup_dir = backup_root / f"deploy-{ts}"
    files_dir = backup_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)

    records: list[dict[str, Any]] = []
    for idx, target in enumerate(targets):
        rec: dict[str, Any] = {"target": str(target), "existed": target.exists()}
        if target.exists():
            rel = f"{idx:02d}_{target.name}"
            dst = files_dir / rel
            shutil.copy2(target, dst)
            os.chmod(dst, 0o600)
            rec["backup_rel"] = rel
            rec["sha256"] = sha256_file(target)
            rec["mode"] = target.stat().st_mode & 0o777
        records.append(rec)

    manifest: dict[str, Any] = {
        "created_at": ts,
        "files": records,
        "baseline": baseline or {},
        "planned_hashes": dict(planned_hashes or {}),
        "written_targets": [],
    }
    atomic_write_bytes(
        backup_dir / "manifest.json",
        json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"),
        mode=0o600,
    )
    write_offline_rollback_script(backup_dir)
    verify_snapshot_integrity(backup_dir)
    return backup_dir


def record_written_target(backup_dir: pathlib.Path, target: pathlib.Path) -> None:
    """在写入目标文件前将其记入 manifest.written_targets，确保中途崩溃后独立 rollback.py 也能精确识别已触达文件。"""
    mpath = backup_dir / "manifest.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    wt = list(manifest.get("written_targets") or [])
    tkey = str(target)
    if tkey not in wt:
        wt.append(tkey)
    manifest["written_targets"] = wt
    atomic_write_bytes(mpath, json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"), mode=0o600)


def restore_snapshot(
    backup_dir: pathlib.Path,
    *,
    written_targets: set[str] | None = None,
    planned_hashes: dict[str, str] | None = None,
) -> None:
    """
    校验备份完整性后原子恢复：
    - 跳过本事务尚未写入的目标（不覆盖/删除并发新建或修改的外部文件）；
    - 使用写前持久化的 planned_hashes 比对磁盘当前内容（消除写完后到记摘要前的竞态窗口）：
      * profiles.yaml 若与 planned_hashes 不同，按 UID 合并恢复并保留外部新增/更新的无关订阅；
      * 其他已存在文件若与 planned_hashes 不同，先保存 .conflict 副本再恢复；
      * 原先不存在的文件仅在内容匹配 planned_hashes 时删除，绝不误删外部新建文件。
    """
    manifest = verify_snapshot_integrity(backup_dir)
    known_planned = dict(manifest.get("planned_hashes") or {})
    if planned_hashes:
        known_planned.update(planned_hashes)
    if written_targets is not None:
        effective_written = set(written_targets)
        has_tracking = True
    elif "written_targets" in manifest:
        effective_written = set(manifest.get("written_targets") or [])
        has_tracking = True
    else:
        effective_written = set()
        has_tracking = False

    for entry in manifest["files"]:
        target = pathlib.Path(entry["target"])
        tkey = str(target)
        if has_tracking and tkey not in effective_written:
            continue
        expected_planned = known_planned.get(tkey)
        if entry["existed"]:
            src = backup_dir / "files" / entry["backup_rel"]
            bak_bytes = src.read_bytes()
            expected_mode = int(entry["mode"])
            if target.exists() and sha256_file(target) == entry["sha256"]:
                continue
            if target.name == "profiles.yaml" and expected_planned and target.exists() and sha256_file(target) != expected_planned:
                _merge_restore_profiles_yaml(target, bak_bytes, expected_mode)
                continue
            if expected_planned and target.exists() and sha256_file(target) != expected_planned:
                ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                conflict_copy = target.with_name(f"{target.name}.conflict-{ts}")
                shutil.copy2(target, conflict_copy)
                _safe_log(f"[ROLLBACK-WARN] {target.name} 存在外部修改，已保留冲突副本 {conflict_copy.name}")
            atomic_write_bytes(target, bak_bytes, mode=expected_mode)
            if sha256_file(target) != entry["sha256"]:
                raise RuntimeError(f"恢复后摘要不一致: {target.name}")
            if (target.stat().st_mode & 0o777) != expected_mode:
                raise RuntimeError(f"恢复后权限不一致: {target.name}")
        else:
            if not target.exists():
                continue
            if expected_planned and sha256_file(target) != expected_planned:
                _safe_log(f"[ROLLBACK-WARN] 保留非本事务内容的新建文件 {target.name}")
                continue
            target.unlink(missing_ok=True)
            if target.parent.exists():
                fsync_dir(target.parent)
            if target.exists():
                raise RuntimeError(f"恢复后残留新建文件: {target.name}")


def wait_clash_exit(timeout: float = 15.0) -> None:
    subprocess.run(["osascript", "-e", 'tell application "Clash Verge" to quit'], check=False)
    deadline = time.time() + timeout
    while time.time() < deadline:
        res = subprocess.run(["pgrep", "-x", "clash-verge"], capture_output=True)
        if res.returncode != 0:
            time.sleep(0.8)
            return
        time.sleep(0.4)
    raise RuntimeError("Clash Verge 未在超时时间内退出，已中止写入以防竞态。")


def start_clash() -> None:
    subprocess.run(["open", "-a", "Clash Verge"], check=True)


def wait_mihomo_socket(timeout: float = 25.0) -> pathlib.Path:
    uid = subprocess.check_output(["id", "-u"], text=True).strip()
    candidates = [
        pathlib.Path(f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
        pathlib.Path("/tmp/verge/verge-mihomo.sock"),
    ]
    deadline = time.time() + timeout
    while time.time() < deadline:
        for sock in candidates:
            if sock.exists() and sock.is_socket():
                chk = subprocess.run(
                    ["curl", "-q", "--fail", "--silent", "--max-time", "2", "--unix-socket", str(sock), "http://localhost/version"],
                    capture_output=True,
                    env=verifier.clean_curl_env(),
                )
                if chk.returncode == 0:
                    return sock
        time.sleep(0.5)
    raise RuntimeError("Clash Verge 重启后未检测到可用 Mihomo socket。")


def unix_api_json(sock: pathlib.Path, path: str, method: str = "GET", payload: dict[str, Any] | None = None, timeout: int = 10) -> Any:
    cmd = ["curl", "-q", "--fail", "--silent", "--max-time", str(timeout), "--unix-socket", str(sock), "-X", method]
    if payload is not None:
        cmd.extend(["-H", "Content-Type: application/json", "-d", json.dumps(payload)])
    cmd.append(f"http://localhost{path}")
    r = subprocess.run(cmd, capture_output=True, text=True, env=verifier.clean_curl_env())
    safe_path = path.split("?", 1)[0]
    if r.returncode != 0:
        raise RuntimeError(f"Mihomo unix API {method} {safe_path} 失败 (rc={r.returncode})")
    return json.loads(r.stdout) if r.stdout.strip() else {}


def capture_runtime_baseline(cv_dir: pathlib.Path) -> dict[str, Any]:
    """停机前采集脱敏的旧现网运行态基线，用于回滚后严格核验旧配置身份与运行态。"""
    baseline: dict[str, Any] = {}
    try:
        pdata = yaml.safe_load((cv_dir / "profiles.yaml").read_text(encoding="utf-8")) or {}
        baseline["prev_profile_uid"] = str(pdata.get("current") or "")
    except Exception:
        pass
    try:
        cdata = yaml.safe_load((cv_dir / "config.yaml").read_text(encoding="utf-8")) or {}
        if cdata.get("mode"):
            baseline["prev_mode"] = str(cdata.get("mode"))
        if isinstance(cdata.get("tun"), dict) and "enable" in cdata["tun"]:
            baseline["prev_tun_enable"] = bool(cdata["tun"]["enable"])
    except Exception:
        pass
    try:
        sock = wait_mihomo_socket(timeout=3.0)
        cfg = unix_api_json(sock, "/configs", timeout=3)
        rules = unix_api_json(sock, "/rules", timeout=3).get("rules") or []
        if cfg.get("mode"):
            baseline["prev_mode"] = str(cfg.get("mode"))
        if isinstance(cfg.get("tun"), dict) and "enable" in cfg["tun"]:
            baseline["prev_tun_enable"] = bool(cfg["tun"]["enable"])
        baseline["prev_rule_count"] = len(rules)
        if rules:
            baseline["prev_tail_proxy"] = str(rules[-1].get("proxy") or "")
    except Exception:
        pass
    return baseline


def verify_rollback_runtime(sock: pathlib.Path, baseline: dict[str, Any] | None = None) -> None:
    """回滚重启后严格比对旧运行态基线（mode、tun.enable、规则数量门槛、末尾规则目标、代理非空）。"""
    b = baseline or {}
    exp_mode = str(b.get("prev_mode") or "").strip().casefold()
    exp_tun = b.get("prev_tun_enable")
    prev_rules = int(b.get("prev_rule_count") or 0)
    min_rules = min(prev_rules, 10) if prev_rules >= 2 else max(prev_rules, 1)
    exp_tail_proxy = str(b.get("prev_tail_proxy") or "").strip()

    deadline = time.time() + 20
    last_err = ""
    while time.time() < deadline:
        try:
            cfg = unix_api_json(sock, "/configs")
            rules = unix_api_json(sock, "/rules").get("rules") or []
            proxies = unix_api_json(sock, "/proxies").get("proxies") or {}
            mode = str(cfg.get("mode") or "").strip().casefold()
            tun_en = (cfg.get("tun") or {}).get("enable")
            tail_proxy = str(rules[-1].get("proxy") or "").strip() if rules else ""

            if not mode:
                last_err = "mode missing"
            elif exp_mode and mode != exp_mode:
                last_err = f"mode={mode} != {exp_mode}"
            elif exp_tun is not None and tun_en is not exp_tun:
                last_err = f"tun.enable={tun_en} != {exp_tun}"
            elif len(rules) < min_rules:
                last_err = f"rules={len(rules)} < {min_rules} (suspected minimal fallback)"
            elif exp_tail_proxy and tail_proxy != exp_tail_proxy:
                last_err = "tail_proxy mismatch"
            elif not proxies:
                last_err = "proxies empty"
            else:
                return
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.8)
    raise RuntimeError(f"回滚后旧 Clash 运行态未达到停机前基线: {last_err}")


def parse_scutil_proxy(output: str) -> dict[str, Any]:
    res: dict[str, Any] = {"ExceptionsList": []}
    in_exc = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith("ExceptionsList") and "<array>" in line:
            in_exc = True
            continue
        if in_exc:
            if line == "}":
                in_exc = False
                continue
            m = re.match(r"^\d+\s*:\s*(.+)$", line)
            if m:
                res["ExceptionsList"].append(m.group(1).strip())
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.+)$", line)
        if m:
            k, v = m.group(1), m.group(2).strip()
            if not v.startswith("<"):
                res[k] = v
    return res


def read_macos_scutil_proxy() -> str:
    r = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, check=True)
    return r.stdout


def verify_macos_system_proxy(
    scutil_output: str,
    proxy_port: int,
    required_bypasses: list[str],
) -> None:
    """核验 macOS 系统代理（HTTP/HTTPS 已启、主机 127.0.0.1、端口匹配、PAC 关闭、关键绕过项完整；报错脱敏）。"""
    parsed = parse_scutil_proxy(scutil_output)
    if parsed.get("HTTPEnable") != "1" or parsed.get("HTTPProxy") != "127.0.0.1" or parsed.get("HTTPPort") != str(proxy_port):
        raise RuntimeError(f"macOS HTTP 系统代理未正确生效: enable={parsed.get('HTTPEnable')} port={parsed.get('HTTPPort')}")
    if parsed.get("HTTPSEnable") != "1" or parsed.get("HTTPSProxy") != "127.0.0.1" or parsed.get("HTTPSPort") != str(proxy_port):
        raise RuntimeError(f"macOS HTTPS 系统代理未正确生效: enable={parsed.get('HTTPSEnable')} port={parsed.get('HTTPSPort')}")
    if parsed.get("ProxyAutoConfigEnable", "0") != "0":
        raise RuntimeError(f"macOS PAC 未关闭: ProxyAutoConfigEnable={parsed.get('ProxyAutoConfigEnable')}")
    exc_set = {x.strip() for x in parsed.get("ExceptionsList") or []}
    missing_count = sum(1 for b in required_bypasses if b not in exc_set)
    if missing_count > 0:
        raise RuntimeError(f"macOS 系统代理 ExceptionsList 缺少 {missing_count} 项必需绕过配置")


def verify_live_rules_order(live_rules: list[dict[str, Any]]) -> None:
    """
    严格检验运行态规则顺序与启用状态（对齐 Mihomo /rules 的 extra.disabled 语义）：
    - 忽略已禁用规则后校验关键规则必须全部处于启用态；
    - 校验 cv-ai-cn / oscar-feishu 位于 cv-ai-global 之前；
    - 校验 oscar-feishu 之前不存在任何将 feishu.cn/oscar-feishu 引向非 DIRECT 的启用规则；
    - 校验唯一有效 Match 位于有效规则最末尾且指向 GROUP_DAILY，且 oscar-cn-ip 位于 Match 之前。
    """
    active = [r for r in live_rules if not bool((r.get("extra") or {}).get("disabled"))]
    if len(active) < 150:
        raise RuntimeError(f"运行态有效规则数不足 ({len(active)} < 150)")

    def find_idx(rtype: str, payload: str, proxy: str) -> int:
        for i, r in enumerate(active):
            if str(r.get("type") or "") == rtype and str(r.get("payload") or "") == payload and str(r.get("proxy") or "") == proxy:
                return i
        return -1

    idx_ai_cn = find_idx("RuleSet", "cv-ai-cn", "DIRECT")
    idx_feishu = find_idx("RuleSet", "oscar-feishu", "DIRECT")
    idx_ai_global = find_idx("RuleSet", "cv-ai-global", builder.GROUP_AI)
    idx_cn_ip = find_idx("RuleSet", "oscar-cn-ip", "DIRECT")
    if min(idx_ai_cn, idx_feishu, idx_ai_global, idx_cn_ip) < 0:
        raise RuntimeError("运行态缺少关键启用分流规则（cv-ai-cn / oscar-feishu / cv-ai-global / oscar-cn-ip）")

    if not (idx_ai_cn < idx_ai_global and idx_feishu < idx_ai_global and idx_ai_global < idx_cn_ip):
        raise RuntimeError("运行态核心分流规则顺序错误（存在前置覆盖风险）")

    # 检查 oscar-feishu 之前不可有任何把飞书域名引向非 DIRECT 的启用规则
    for r in active[:idx_feishu]:
        payload_l = str(r.get("payload") or "").lower()
        proxy_val = str(r.get("proxy") or "")
        if ("feishu" in payload_l or "larkoffice" in payload_l) and proxy_val != "DIRECT":
            raise RuntimeError("检测到位于 oscar-feishu 之前的非 DIRECT 飞书规则覆盖")

    # 校验有效 Match 只能出现在最后一条且指向 GROUP_DAILY
    match_indices = [i for i, r in enumerate(active) if str(r.get("type") or "") == "Match"]
    if not match_indices or match_indices[0] != len(active) - 1:
        raise RuntimeError("运行态存在前置 Match 规则或末尾缺少 Match 兜底")
    if str(active[-1].get("proxy") or "") != builder.GROUP_DAILY:
        raise RuntimeError(f"运行态末尾 Match 目标异常: {active[-1].get('proxy')!r}")


def _sum_feishu_direct_hits(live_rules: list[dict[str, Any]]) -> tuple[bool, int]:
    """读取运行态飞书 DIRECT 规则的 extra.hitCount 总和；返回 (has_hit_telemetry, total_hits)。"""
    has_tel = False
    total = 0
    for r in live_rules:
        extra = r.get("extra")
        if isinstance(extra, dict) and isinstance(extra.get("hitCount"), int):
            has_tel = True
            if not extra.get("disabled") and str(r.get("proxy") or "") == "DIRECT":
                payload_l = str(r.get("payload") or "").lower()
                if payload_l in ("oscar-feishu", "feishu.cn"):
                    total += int(extra["hitCount"])
    return has_tel, total


def build_updated_profiles_yaml(profiles_path: pathlib.Path, now: int) -> bytes:
    """只增改 OscarUnified 及其扩展条目并切换 current，不修改任何其他订阅或全局扩展。"""
    data = yaml.safe_load(profiles_path.read_text(encoding="utf-8"))
    items: list[dict[str, Any]] = list(data.get("items") or [])
    items = [i for i in items if i.get("uid") not in MANAGED_PROFILE_UIDS]

    ext_entries = [
        {"uid": EXT_UIDS["merge"], "type": "merge", "name": None, "file": f"{EXT_UIDS['merge']}.yaml", "updated": now},
        {"uid": EXT_UIDS["script"], "type": "script", "name": None, "file": f"{EXT_UIDS['script']}.js", "updated": now},
        {"uid": EXT_UIDS["rules"], "type": "rules", "name": None, "file": f"{EXT_UIDS['rules']}.yaml", "updated": now},
        {"uid": EXT_UIDS["proxies"], "type": "proxies", "name": None, "file": f"{EXT_UIDS['proxies']}.yaml", "updated": now},
        {"uid": EXT_UIDS["groups"], "type": "groups", "name": None, "file": f"{EXT_UIDS['groups']}.yaml", "updated": now},
        {
            "uid": PROFILE_UID,
            "type": "local",
            "name": PROFILE_NAME,
            "file": PROFILE_FILE,
            "desc": "AWS 圣何塞双协议主力 + IGG 自动容灾，统一规则/DNS/TUN",
            "selected": [
                {"name": name, "now": target}
                for name, target in verifier.EXPECTED_SELECTOR_DEFAULTS.items()
            ],
            "updated": now,
            "option": {
                "merge": EXT_UIDS["merge"],
                "script": EXT_UIDS["script"],
                "rules": EXT_UIDS["rules"],
                "proxies": EXT_UIDS["proxies"],
                "groups": EXT_UIDS["groups"],
            },
        },
    ]
    items.extend(ext_entries)
    data["current"] = PROFILE_UID
    data["items"] = items
    text = "# Profiles Config for Clash Verge\n\n" + yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    return text.encode("utf-8")


def build_updated_core_config_yaml(config_path: pathlib.Path, tun_cfg: dict[str, Any]) -> bytes:
    """同步写入 Clash Verge 核心配置（强制本机回环绑定并移除旧 dns 块防止覆盖分流 DNS）。"""
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    data["ipv6"] = False
    data["allow-lan"] = False
    data["bind-address"] = "127.0.0.1"
    data["unified-delay"] = True
    data["tcp-concurrent"] = True
    data["mode"] = "rule"
    data["tun"] = dict(tun_cfg)
    data.pop("dns", None)
    text = "# Generated by Clash Verge\n\n" + yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    return text.encode("utf-8")


def build_updated_verge_yaml(verge_path: pathlib.Path, private_cfg: dict[str, Any]) -> bytes:
    """
    采用 TUN + macOS 系统代理双开，配完整绕过名单并合并保留用户已有绕过项，关闭 PAC；
    仅关闭 OscarUnified 的 profile_dns_settings，绝不篡改全局 enable_dns_settings 或共享 dns_config.yaml。
    """
    data = yaml.safe_load(verge_path.read_text(encoding="utf-8"))
    data["enable_tun_mode"] = True
    data["enable_system_proxy"] = True
    data["proxy_auto_config"] = False
    data["proxy_host"] = "127.0.0.1"
    data["use_default_bypass"] = False

    existing_raw = str(data.get("system_proxy_bypass") or "")
    existing_entries = [x.strip() for x in re.split(r"[,;\n]+", existing_raw) if x.strip()]
    bypass: list[str] = []
    for entry in [*BASE_SYSTEM_PROXY_BYPASS, *(private_cfg.get("system_proxy_bypass_extra") or []), *existing_entries]:
        s = str(entry).strip()
        if s and s not in bypass:
            bypass.append(s)
    data["system_proxy_bypass"] = ",".join(bypass)

    pds = dict(data.get("profile_dns_settings") or {})
    pds[PROFILE_UID] = {"enabled": False}
    data["profile_dns_settings"] = pds
    text = "# Clash Verge Config\n\n" + yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    return text.encode("utf-8")


def verify_live_deployment(
    cfg: dict[str, Any],
    private_cfg: dict[str, Any],
    sock: pathlib.Path,
    *,
    scutil_fn: Callable[[], str] = read_macos_scutil_proxy,
) -> None:
    """
    上线后严格真网验收：
    1. 先检运行态规则/规则集/provider、/configs（Mixed 大小写不敏感、mixed-port>0、精确 53 劫持、完整排除路由）及规则顺序/启用态；
    2. 再清自动组 fixed、校 7 个 Selector，核验 11 组与全部备选（AWS 双线 + 健康 IGG）的新鲜真测速；
    3. 核验 macOS 系统代理（scutil --proxy）与关键绕过项；
    4. 核验防污染 DNS + Tailscale MagicDNS + 自有站点精确 DNS；
    5. 隔离环境验 system-proxy 与 tun-direct 双路真网出口（有效 IP 且 AI != 日常）与国内飞书 DIRECT 命中实证。
    """
    # 1. 等待服务运行态加载完整规则、20 个规则集与 igg-sub（最长 30s）
    deadline = time.time() + 30
    last_err = ""
    live_rules: list[dict[str, Any]] = []
    while time.time() < deadline:
        try:
            live_rules = unix_api_json(sock, "/rules").get("rules") or []
            rp = unix_api_json(sock, "/providers/rules").get("providers") or {}
            pp = unix_api_json(sock, "/providers/proxies").get("providers") or {}
            loaded_rp = sum(1 for pid in cfg["rule-providers"] if (rp.get(pid) or {}).get("ruleCount", 0) > 0)
            igg_cnt = len((pp.get("igg-sub") or {}).get("proxies") or [])
            if len(live_rules) >= 150 and loaded_rp == len(cfg["rule-providers"]) and igg_cnt > 0:
                break
            last_err = f"rules={len(live_rules)}, rp={loaded_rp}/{len(cfg['rule-providers'])}, igg={igg_cnt}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(1.0)
    else:
        raise RuntimeError(f"服务运行态未完成完整加载（可能退回最小默认配置）: {last_err}")

    # 2. 在任何 PUT/DELETE 之前严格核验 /configs 与规则顺序/启用态
    live_cfg = unix_api_json(sock, "/configs")
    if str(live_cfg.get("mode", "")).strip().casefold() != "rule":
        raise RuntimeError(f"运行态 mode 异常: {live_cfg.get('mode')}")
    if live_cfg.get("allow-lan") is not False:
        raise RuntimeError(f"运行态 allow-lan 未关闭: {live_cfg.get('allow-lan')}")
    if str(live_cfg.get("bind-address", "")).strip() not in ("127.0.0.1", "localhost"):
        raise RuntimeError(f"运行态 bind-address 未限制为本机回环: {live_cfg.get('bind-address')}")
    raw_port = live_cfg.get("mixed-port")
    if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
        raise RuntimeError(f"运行态 mixed-port 异常: {raw_port!r}")
    proxy_port = raw_port
    if live_cfg.get("ipv6") is not False:
        raise RuntimeError(f"运行态 ipv6 未关闭: {live_cfg.get('ipv6')}")
    if live_cfg.get("sniffing") is not True:
        raise RuntimeError(f"运行态 sniffing 未启用: {live_cfg.get('sniffing')}")
    tun = live_cfg.get("tun") or {}
    tun_stack = str(tun.get("stack", "")).strip().casefold()
    if tun.get("enable") is not True or tun_stack != "mixed":
        raise RuntimeError(f"运行态 TUN 异常: enable={tun.get('enable')} stack={tun.get('stack')}")
    if tun.get("auto-route") is not True:
        raise RuntimeError(f"运行态 TUN auto-route 未启用: {tun.get('auto-route')}")
    hijack = list(tun.get("dns-hijack") or [])
    if not has_port53_hijack(hijack):
        raise RuntimeError(f"运行态 TUN dns-hijack 缺少 53 端口劫持: {hijack}")
    excludes = {str(x) for x in (tun.get("route-exclude-address") or [])}
    for req_cidr in REQUIRED_TUN_EXCLUDES:
        if req_cidr not in excludes:
            raise RuntimeError(f"运行态 TUN route-exclude-address 缺少 {req_cidr}")

    verify_live_rules_order(live_rules)

    # 3. 清除全部自动组残留 fixed，校正 7 个 Selector 默认指向
    for auto_group in verifier.AUTO_GROUPS:
        gq = urllib.parse.quote(auto_group, safe="")
        unix_api_json(sock, f"/proxies/{gq}", method="DELETE")
    for sel_group, target in verifier.EXPECTED_SELECTOR_DEFAULTS.items():
        gq = urllib.parse.quote(sel_group, safe="")
        unix_api_json(sock, f"/proxies/{gq}", method="PUT", payload={"name": target})

    # 4. 等待全部 11 个策略组与全部关键备用线路收敛健康（最长 25s）
    g_deadline = time.time() + 25
    g_errs: list[str] = ["not checked"]
    while time.time() < g_deadline:
        raw_p = unix_api_json(sock, "/proxies").get("proxies") or {}
        raw_pp = unix_api_json(sock, "/providers/proxies").get("providers") or {}
        igg_names = {x.get("name") for x in (raw_pp.get("igg-sub") or {}).get("proxies") or [] if x.get("name")}
        proxies = verifier.merge_proxy_catalog(raw_p, raw_pp)
        g_errs = verifier.evaluate_groups(proxies, check_selector_defaults=True, provider_proxy_names=igg_names)
        if not g_errs:
            break
        time.sleep(1.0)
    if g_errs:
        raise RuntimeError("上线后策略组健康核验失败: " + "; ".join(g_errs))

    # 5. 核验 macOS 系统代理与绕过名单实际生效
    req_bypasses = ["127.0.0.1", "localhost", "100.64.0.0/10", "100.100.100.100", "*.ts.net"]
    for extra_b in (private_cfg.get("system_proxy_bypass_extra") or []):
        sb = str(extra_b).strip()
        if sb and sb not in req_bypasses:
            req_bypasses.append(sb)
    sp_deadline = time.time() + 6
    sp_err: Exception | None = None
    while time.time() < sp_deadline:
        try:
            verify_macos_system_proxy(scutil_fn(), proxy_port, req_bypasses)
            sp_err = None
            break
        except Exception as exc:
            sp_err = exc
            time.sleep(0.8)
    if sp_err is not None:
        raise sp_err

    # 6. 核验真实 DNS 防污染、Tailscale MagicDNS 与自有站点解析
    dns_resp = unix_api_json(sock, "/dns/query?name=codex-cloud-environments.chatgpt.com&type=A")
    dns_errs = verifier.evaluate_dns_response("live-codex-dns", dns_resp, "overseas")
    if dns_errs:
        raise RuntimeError("上线后 DNS 核验失败: " + "; ".join(dns_errs))
    ts_host = private_cfg.get("verify_tailscale_host")
    if ts_host:
        ts_resp = unix_api_json(sock, f"/dns/query?name={urllib.parse.quote(ts_host)}&type=A")
        ts_errs = verifier.evaluate_dns_response("live-tailscale-dns", ts_resp, "tailscale")
        if ts_errs:
            raise RuntimeError("上线后 Tailscale MagicDNS 核验失败: " + "; ".join(ts_errs))
    baota_dom = private_cfg.get("verify_baota_domain")
    baota_ip = private_cfg.get("verify_baota_ip")
    if baota_dom and baota_ip:
        bt_dns = unix_api_json(sock, f"/dns/query?name={urllib.parse.quote(baota_dom)}&type=A")
        bt_errs = verifier.evaluate_dns_response("live-baota-dns", bt_dns, "exact_ip", expected_ip=baota_ip)
        if bt_errs:
            raise RuntimeError("上线后自有站点 DNS 核验失败: " + "; ".join(bt_errs))

    # 7. 隔离环境核验 HTTP 系统代理 + TUN 直通两条路径真网出口（必须有效 IP 且 AI != 日常）
    exp_ai_ip = str(private_cfg.get("expected_ai_egress_ip") or "").strip()
    if not exp_ai_ip:
        raise RuntimeError("私有配置缺少 expected_ai_egress_ip，无法核验固定 EIP 主线出口")
    exp_ai_loc = str(private_cfg.get("expected_ai_egress_country") or "US").strip()
    clean_env = verifier.clean_curl_env()

    for mode_name, extra_args in (
        ("system-proxy", ["--noproxy", "", "-x", f"http://127.0.0.1:{proxy_port}"]),
        ("tun-direct", ["--noproxy", "*"]),
    ):
        r = subprocess.run(
            ["curl", "-q", "-sS", *extra_args, "--max-time", "10", "-w", "\n__CODE__=%{http_code}", "https://chatgpt.com/cdn-cgi/trace"],
            capture_output=True,
            text=True,
            env=clean_env,
        )
        if r.returncode != 0 or "__CODE__=200" not in r.stdout:
            raise RuntimeError(f"上线真网验收失败({mode_name} chatgpt): rc={r.returncode}")
        kv = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
        ai_ip = str(kv.get("ip") or "").strip()
        if kv.get("loc") != exp_ai_loc or not ai_ip or ai_ip != exp_ai_ip:
            raise RuntimeError(f"上线真网验收失败({mode_name} AI出口不匹配): loc={kv.get('loc')} has_ip={bool(ai_ip)}")

        r2 = subprocess.run(
            ["curl", "-q", "-sS", *extra_args, "--max-time", "10", "-w", "\n__CODE__=%{http_code}", "https://cloudflare.com/cdn-cgi/trace"],
            capture_output=True,
            text=True,
            env=clean_env,
        )
        if r2.returncode != 0 or "__CODE__=200" not in r2.stdout:
            raise RuntimeError(f"上线真网验收失败({mode_name} cloudflare): rc={r2.returncode}")
        kv2 = dict(line.split("=", 1) for line in r2.stdout.splitlines() if "=" in line)
        dev_ip = str(kv2.get("ip") or "").strip()
        if kv2.get("loc") in verifier.FORBIDDEN_AUTO_LOCS or not kv2.get("loc") or not dev_ip:
            raise RuntimeError(f"上线真网验收失败({mode_name} 开发下载/IGG出口异常): loc={kv2.get('loc')} has_ip={bool(dev_ip)}")
        if dev_ip == ai_ip:
            raise RuntimeError(f"上线真网验收失败({mode_name} 开发下载/IGG出口未与 AWS 主线分离)")

    # 8. 核验国内办公与自有站点直连 + 飞书 DIRECT 规则命中增量实证
    has_hit_tel, feishu_hits_before = _sum_feishu_direct_hits(unix_api_json(sock, "/rules").get("rules") or [])
    r_cn = subprocess.run(
        ["curl", "-q", "-sS", "--noproxy", "*", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code}", "https://www.feishu.cn/"],
        capture_output=True,
        text=True,
        env=clean_env,
    )
    if r_cn.returncode != 0 or r_cn.stdout.strip() not in ("200", "301", "302"):
        raise RuntimeError(f"上线真网验收失败(国内飞书直连): rc={r_cn.returncode} code={r_cn.stdout.strip()}")
    if has_hit_tel:
        _, feishu_hits_after = _sum_feishu_direct_hits(unix_api_json(sock, "/rules").get("rules") or [])
        if feishu_hits_after <= feishu_hits_before:
            raise RuntimeError(f"上线真网验收失败(国内飞书未命中 DIRECT 规则): hits {feishu_hits_before}->{feishu_hits_after}")
    if baota_dom:
        r_bt = subprocess.run(
            ["curl", "-q", "-sS", "--noproxy", "*", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code}", f"https://{baota_dom}/"],
            capture_output=True,
            text=True,
            env=clean_env,
        )
        if r_bt.returncode != 0 or r_bt.stdout.strip() not in ("200", "301", "302"):
            raise RuntimeError(f"上线真网验收失败(自有国内站点直连): rc={r_bt.returncode} code={r_bt.stdout.strip()}")


class TransactionalDeployer:
    """
    事务级部署器：
    - 互斥文件锁 + 持久化事务状态文件（回滚期日志异常绝不阻断实际恢复）；
    - 停机前采旧基线，停机收敛后再读终态建快照；写前逐目标复核防并发；
    - 回滚期按 UID 合并恢复外部改动的 profiles.yaml，重启并复核旧运行态基线。
    """

    def __init__(
        self,
        cv_dir: pathlib.Path = CV_DIR,
        backup_root: pathlib.Path = DEFAULT_BACKUP_ROOT,
        stop_fn: Callable[[], None] = wait_clash_exit,
        start_fn: Callable[[], None] = start_clash,
        wait_socket_fn: Callable[[], pathlib.Path] = wait_mihomo_socket,
        verify_live_fn: Callable[[dict[str, Any], dict[str, Any], pathlib.Path], None] = verify_live_deployment,
        verify_rollback_fn: Callable[[pathlib.Path, dict[str, Any] | None], None] = verify_rollback_runtime,
        capture_baseline_fn: Callable[[pathlib.Path], dict[str, Any]] = capture_runtime_baseline,
        write_fn: Callable[[pathlib.Path, bytes, int], None] = atomic_write_bytes,
    ) -> None:
        self.cv_dir = cv_dir
        self.backup_root = backup_root
        self.stop_fn = stop_fn
        self.start_fn = start_fn
        self.wait_socket_fn = wait_socket_fn
        self.verify_live_fn = verify_live_fn
        self.verify_rollback_fn = verify_rollback_fn
        self.capture_baseline_fn = capture_baseline_fn
        self.write_fn = write_fn

    @property
    def journal_path(self) -> pathlib.Path:
        return self.backup_root / "active-transaction.json"

    def _write_journal(self, state: dict[str, Any]) -> None:
        atomic_write_bytes(
            self.journal_path,
            json.dumps(state, ensure_ascii=False, indent=2).encode("utf-8"),
            mode=0o600,
        )

    def _safe_write_journal(self, state: dict[str, Any]) -> bool:
        """仅用于异常恢复阶段：任何日志写入异常均经 _safe_log 记录并吞掉，绝不阻断真正回滚与重启旧服务。"""
        try:
            self._write_journal(state)
            return True
        except BaseException as j_exc:
            _safe_log(f"[ROLLBACK-WARN] 写入事务日志失败（不影响实际回滚）: {type(j_exc).__name__}: {j_exc}")
            return False

    def _check_unfinished_transaction(self) -> None:
        if not self.journal_path.exists():
            return
        prev = json.loads(self.journal_path.read_text(encoding="utf-8"))
        status = prev.get("status")
        if status not in ("committed", "rolled_back"):
            rb = prev.get("rollback_script", "<unknown>")
            raise RuntimeError(
                f"检测到上次未完成事务（status={status}），已拒绝继续覆盖；请先执行恢复: python3 {rb}"
            )

    def deploy(
        self,
        cfg: dict[str, Any],
        rendered_yaml: str,
        private_cfg: dict[str, Any],
    ) -> pathlib.Path:
        self.backup_root.mkdir(parents=True, exist_ok=True)
        lock_path = self.backup_root / ".deploy.lock"
        lock_f = open(lock_path, "a+", encoding="utf-8")
        try:
            try:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("另一个部署实例正在运行，已中止并发写入。") from exc

            self._check_unfinished_transaction()

            for required in (self.cv_dir / "profiles.yaml", self.cv_dir / "config.yaml", self.cv_dir / "verge.yaml"):
                if not required.exists():
                    raise FileNotFoundError(f"缺少必要 Clash Verge 配置文件: {required.name}")

            # 停机前采集旧运行态脱敏基线
            pre_baseline = self.capture_baseline_fn(self.cv_dir)

            profiles_dir = self.cv_dir / "profiles"
            write_plan_paths: list[pathlib.Path] = [
                profiles_dir / PROFILE_FILE,
                profiles_dir / f"{EXT_UIDS['merge']}.yaml",
                profiles_dir / f"{EXT_UIDS['script']}.js",
                profiles_dir / f"{EXT_UIDS['rules']}.yaml",
                profiles_dir / f"{EXT_UIDS['proxies']}.yaml",
                profiles_dir / f"{EXT_UIDS['groups']}.yaml",
                self.cv_dir / "config.yaml",
                self.cv_dir / "verge.yaml",
                self.cv_dir / "profiles.yaml",  # 必须最后切换 current！
            ]

            backup_dir: pathlib.Path | None = None
            planned_hashes: dict[str, str] = {}
            written_targets: set[str] = set()
            stopped = False

            orig_sigterm = signal.getsignal(signal.SIGTERM)

            def _on_sigterm(_signum: int, _frame: Any) -> None:
                raise SystemExit("SIGTERM received during transactional deploy")

            try:
                signal.signal(signal.SIGTERM, _on_sigterm)
            except (ValueError, OSError):
                orig_sigterm = None

            try:
                # Step 1: 先停止 Clash Verge，确保退出阶段的全部落盘收敛后再读终态与建快照
                self.stop_fn()
                stopped = True

                # Step 2: 记录全部 9 个目标的停机后状态（含原先不存在的文件！）
                pre_state: dict[pathlib.Path, tuple[bool, str | None]] = {
                    p: (True, sha256_file(p)) if p.exists() else (False, None)
                    for p in write_plan_paths
                }
                if not pre_baseline.get("prev_mode"):
                    prev_core = yaml.safe_load((self.cv_dir / "config.yaml").read_text(encoding="utf-8")) or {}
                    if prev_core.get("mode"):
                        pre_baseline["prev_mode"] = str(prev_core.get("mode"))

                now = int(time.time())
                staged: list[tuple[pathlib.Path, bytes, int]] = [
                    (profiles_dir / PROFILE_FILE, rendered_yaml.encode("utf-8"), 0o600),
                    (profiles_dir / f"{EXT_UIDS['merge']}.yaml", EMPTY_MERGE.encode("utf-8"), 0o600),
                    (profiles_dir / f"{EXT_UIDS['script']}.js", EMPTY_SCRIPT.encode("utf-8"), 0o600),
                    (profiles_dir / f"{EXT_UIDS['rules']}.yaml", EMPTY_LIST_YAML.encode("utf-8"), 0o600),
                    (profiles_dir / f"{EXT_UIDS['proxies']}.yaml", EMPTY_LIST_YAML.encode("utf-8"), 0o600),
                    (profiles_dir / f"{EXT_UIDS['groups']}.yaml", EMPTY_LIST_YAML.encode("utf-8"), 0o600),
                    (self.cv_dir / "config.yaml", build_updated_core_config_yaml(self.cv_dir / "config.yaml", cfg["tun"]), 0o600),
                    (self.cv_dir / "verge.yaml", build_updated_verge_yaml(self.cv_dir / "verge.yaml", private_cfg), 0o600),
                    (self.cv_dir / "profiles.yaml", build_updated_profiles_yaml(self.cv_dir / "profiles.yaml", now), 0o600),
                ]

                planned_hashes = {str(target): sha256_bytes(payload) for target, payload, _ in staged}

                # Step 3: 写前持久化快照、旧基线与全部目标的 planned_hashes，彻底消除写后记摘要竞态
                backup_dir = create_snapshot(
                    write_plan_paths,
                    self.backup_root,
                    baseline=pre_baseline,
                    planned_hashes=planned_hashes,
                )
                journal_state: dict[str, Any] = {
                    "status": "snapshotted",
                    "backup_dir": str(backup_dir),
                    "rollback_script": str(backup_dir / "rollback.py"),
                    "updated_at": time.time(),
                }
                self._write_journal(journal_state)

                # Step 4: 逐目标复核预期状态（含原先不存在的文件突然出现），记入 written_targets 后再原子写入
                journal_state["status"] = "writing"
                journal_state["updated_at"] = time.time()
                self._write_journal(journal_state)

                for target, payload, mode in staged:
                    exp_exists, exp_hash = pre_state[target]
                    if exp_exists:
                        if not target.exists() or sha256_file(target) != exp_hash:
                            raise RuntimeError(f"检测到并发修改（{target.name} 摘要变化），已中止提交。")
                    else:
                        if target.exists():
                            raise RuntimeError(f"检测到并发新建文件（{target.name} 意外出现），已中止提交。")
                    record_written_target(backup_dir, target)
                    written_targets.add(str(target))
                    if not exp_exists and self.write_fn is atomic_write_bytes:
                        atomic_create_exclusive(target, payload, mode)
                    else:
                        self.write_fn(target, payload, mode)

                # Step 5: 拉起新 Clash 并执行完整真网验收
                journal_state["status"] = "verifying"
                journal_state["updated_at"] = time.time()
                self._write_journal(journal_state)

                self.start_fn()
                stopped = False
                sock = self.wait_socket_fn()
                self.verify_live_fn(cfg, private_cfg, sock)

                journal_state["status"] = "committed"
                journal_state["updated_at"] = time.time()
                self._write_journal(journal_state)
                return backup_dir

            except BaseException as exc:
                saved_sigint = None
                saved_sigterm_inner = None
                try:
                    saved_sigint = signal.signal(signal.SIGINT, signal.SIG_IGN)
                    saved_sigterm_inner = signal.signal(signal.SIGTERM, signal.SIG_IGN)
                except (ValueError, OSError):
                    pass

                files_restored = not written_targets
                service_restarted = False
                runtime_verified = False
                rb_err_msg = ""

                try:
                    _safe_log(f"[ROLLBACK] 部署中断或验收失败，正在执行事务回滚: {type(exc).__name__}: {exc}")
                    if backup_dir is not None:
                        self._safe_write_journal({
                            "status": "rolling_back",
                            "backup_dir": str(backup_dir),
                            "rollback_script": str(backup_dir / "rollback.py"),
                            "reason": type(exc).__name__,
                            "updated_at": time.time(),
                        })

                    if not stopped:
                        self.stop_fn()
                        stopped = True

                    if backup_dir is not None and written_targets:
                        restore_snapshot(
                            backup_dir,
                            written_targets=written_targets,
                            planned_hashes=planned_hashes,
                        )
                        files_restored = True

                    # 即使尚未改动任何文件（如写事务日志失败），只要旧 Clash 已被停掉，必须恢复运行！
                    self.start_fn()
                    stopped = False
                    service_restarted = True

                    rb_sock = self.wait_socket_fn()
                    self.verify_rollback_fn(rb_sock, pre_baseline)
                    runtime_verified = True

                    if backup_dir is not None:
                        self._safe_write_journal({
                            "status": "rolled_back",
                            "backup_dir": str(backup_dir),
                            "rollback_script": str(backup_dir / "rollback.py"),
                            "steps": {
                                "files_restored": files_restored,
                                "service_restarted": service_restarted,
                                "runtime_verified": runtime_verified,
                            },
                            "updated_at": time.time(),
                        })
                    _safe_log("[ROLLBACK] 已原子还原并复核旧 Clash Verge 运行态恢复正常。")
                except BaseException as rb_exc:
                    rb_err_msg = f"{type(rb_exc).__name__}: {rb_exc}"
                    if backup_dir is not None:
                        self._safe_write_journal({
                            "status": "rollback_failed",
                            "backup_dir": str(backup_dir),
                            "rollback_script": str(backup_dir / "rollback.py"),
                            "steps": {
                                "files_restored": files_restored,
                                "service_restarted": service_restarted,
                                "runtime_verified": runtime_verified,
                            },
                            "error": rb_err_msg,
                            "updated_at": time.time(),
                        })
                    rb_hint = str(backup_dir / "rollback.py") if backup_dir else "<no-backup-created>"
                    _safe_log(
                        f"[ROLLBACK-ERROR] 自动恢复失败 ({rb_err_msg})；请立即手工执行: python3 {rb_hint}"
                    )
                finally:
                    try:
                        if saved_sigint is not None:
                            signal.signal(signal.SIGINT, saved_sigint)
                        if saved_sigterm_inner is not None:
                            signal.signal(signal.SIGTERM, saved_sigterm_inner)
                    except (ValueError, OSError):
                        pass
                raise
            finally:
                if orig_sigterm is not None:
                    try:
                        signal.signal(signal.SIGTERM, orig_sigterm)
                    except (ValueError, OSError):
                        pass
        finally:
            try:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            lock_f.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="事务级部署统一配置到 Clash Verge Rev 并执行全 7 关沙盒 + 真网验收（无跳过旁路，失败自动回滚）。"
    )
    parser.add_argument("--aws-nodes", type=pathlib.Path, default=builder.DEFAULT_AWS_NODES)
    parser.add_argument("--private-config", type=pathlib.Path, default=builder.DEFAULT_PRIVATE_CFG)
    args = parser.parse_args()

    aws_nodes = builder.load_aws_nodes(args.aws_nodes)
    private_cfg = yaml.safe_load(args.private_config.read_text(encoding="utf-8"))
    cfg = builder.build_unified_config(aws_nodes, private_cfg)
    rendered = builder.render_yaml(cfg)

    print("[1/4] 静态校验 verge-mihomo -t（零 error）...")
    builder.validate_with_mihomo(rendered, builder.DEFAULT_MIHOMO_BIN, CV_DIR)
    print("      OK!")

    print("[2/4] 强制隔离沙盒全 7 关验收（使用同一份内存候选，不可跳过，零影响现网）...")
    rc = verifier.run_sandbox_verification(
        aws_nodes_path=args.aws_nodes,
        private_cfg_path=args.private_config,
        cv_dir=CV_DIR,
        mihomo_bin=builder.DEFAULT_MIHOMO_BIN,
        run_agy=True,
        prebuilt_cfg=cfg,
        private_cfg_override=private_cfg,
    )
    if rc != 0:
        raise RuntimeError("隔离沙盒全链路验收未通过，已硬拦截现网部署！")

    print("[3/4] 事务备份、原子写入与重启真网验收（失败自动回滚）...")
    deployer = TransactionalDeployer()
    backup_dir = deployer.deploy(cfg, rendered, private_cfg)
    print(f"[4/4] 部署与真网验收全部通过！独立离线回滚脚本：{backup_dir / 'rollback.py'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

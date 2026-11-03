# Clash Verge 个人分流

为 Oscar 的 AI、门店办公、开发建站和海外运营准备的 Clash Verge Rev / Mihomo 增强脚本。

**推荐入口：[personal-routing.js](clash-verge/personal-routing.js)** · **[使用说明与回滚](docs/PERSONAL-ROUTING.md)**

2026-11-03 已在本机启用并验证：13 个规则集合加载，15 个外部端点的实际分流与响应、2 个本地直连检查通过。完整范围及 Tailscale 限制见[验收记录](docs/VALIDATION-2026-11-03.md)。

旧版 [ai-routing.js](clash-verge/ai-routing.js) 保留，适合只需要国内／国外 AI 分流的场景。两个脚本选一个安装。

## 这一版补什么

- 国际 AI 继续使用已有 AI 组；Packy / api.fan 保留现有长响应修正。
- 飞书、Get笔记、国内 AI 与国内网站直连。
- Google 办公、GitHub 与开发下载、海外运营、YouTube 分成 4 个可单独选择节点的组。
- 补充局域网、开发服务、Tailscale 直连。
- 使用 13 个每日更新的规则集合，同时保留核心域名的静态补充。
- 保留原订阅节点、其他规则和最终兜底；重复执行不重复添加。

新组默认引用已有基础组，不保证底层出口固定。AI 与运营账号需要固定出口时，应手动选择具体节点，并验证服务可用性。AdsPower 内部代理和 Windows 出口仍独立管理。

## 使用

1. 打开 Clash Verge 的“订阅”，右键当前订阅 → “编辑脚本”，先保存原脚本备份。
2. 粘贴 [personal-routing.js](clash-verge/personal-routing.js) 全部内容并保存；已有其他脚本逻辑时先合并。
3. 保持“规则”模式，检查新增的 4 个 `OSCAR ·` 分组。
4. 保存／激活可能触发内核重载，预留短暂重连时间；按[使用说明](docs/PERSONAL-ROUTING.md)检查实际分流。

这是一份增强脚本，需要已有订阅，不是独立订阅链接。只安装在订阅扩展脚本一处，不能粘贴到 YAML 扩展配置。日常运行不需要 Node 或 Python。

脚本不设置 DNS、TUN、系统代理、Wi-Fi 或路由器。私有订阅与节点凭据不属于仓库内容。

## 验证

```bash
node --check clash-verge/personal-routing.js
node tests/test-ai-routing.js
node tests/test-personal-routing.js
bash scripts/audit-macos.sh
```

[本次验收记录](docs/VALIDATION-2026-11-03.md)区分本地校验与实际启用。审计脚本只读，兼容新版 macOS 服务模式，不输出节点凭据和订阅地址。

## 资料

- [个人版使用说明与回滚](docs/PERSONAL-ROUTING.md)
- [旧 AI 版执行指南](docs/AI-EXECUTION-GUIDE.md)
- [Clash Verge Rev：自定义脚本](https://www.clashverge.dev/guide/script.html)
- [Clash Verge Rev：扩展顺序](https://www.clashverge.dev/guide/extend.html)
- [Mihomo 路由规则](https://wiki.metacubex.one/config/rules/)
- [Mihomo 规则集合](https://wiki.metacubex.one/config/rule-providers/)
- [MetaCubeX 规则数据](https://github.com/MetaCubeX/meta-rules-dat)

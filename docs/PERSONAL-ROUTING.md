# Oscar 个人分流使用说明

版本日期：2026-11-03。本次检查目标：Clash Verge Rev 2.5.5、Mihomo 1.19.31。

## 默认路线

| 使用场景 | 路线 | 默认选择 |
| --- | --- | --- |
| ChatGPT / Codex、Claude、Gemini、NotebookLM、Grok | 已有 AI 组 | 沿用现有出口 |
| Packy / api.fan | 已有 AI 组 | 保留现有长响应修正 |
| DeepSeek、豆包、Kimi、飞书、Get笔记、国内网站 | DIRECT | 国内直连 |
| Google、Gmail、Drive、Docs、海外协作工具 | OSCAR · 海外办公 | 跟随 AI 组 |
| GitHub、包仓库、开发工具、Cloudflare / Vercel 等 | OSCAR · 开发下载 | 跟随普通代理组 |
| Facebook / Meta、Instagram、WhatsApp、X、LinkedIn | OSCAR · 海外运营 | 跟随 AI 组 |
| YouTube | OSCAR · 影音 | 跟随原国外媒体组 |
| 局域网、localhost、Tailscale | DIRECT | 补充域名与内网地址规则 |
| 其他流量 | 原订阅 | 保留原规则和最终 MATCH |

4 个新组都是手动选择组，可以展开改选具体节点。默认引用已有基础组；如果基础组自动切换，实际出口仍可能变化。运营账号应根据既有使用地区固定具体节点。节点名称、地区标签和测速结果不能证明服务一定可用。

海外办公默认跟随 AI，便于 Google 与 Gemini 共用出口。若机场提供仅支持 AI 的专线，应给海外办公／运营选择可访问普通网站的节点。需要保持 Google 与 Gemini 同一出口时，把两组都选成同一具体节点。

**AdsPower**：本脚本只控制经过本机 Mihomo 的连接。AdsPower 每个浏览器环境的独立代理，以及另一台 Windows 的出口，仍分别管理，不会自动被这份 Mac 脚本替换。

**Tailscale**：这些规则只控制 Mihomo 的分流，不修改系统路由、TUN 排除项或 MagicDNS，不代表 Windows 远程离线问题已修复。

## 顺序与保留范围

1. 国内 AI 直连，国际 AI 走 AI 组。
2. 本地网络与 Tailscale；随后补充 Packy、AI 核心域名和国内常用入口。
3. YouTube、GitHub、海外运营等具体服务，之后才是 Google 通用服务。
4. 国内网站集合，再是其他开发工具集合。
5. 订阅原有规则及原最终 MATCH。

使用 13 个每日更新的 MetaCubeX 规则集合，并保留核心域名的静态补充，减少首次下载失败时的影响。重复执行不会重复添加规则和分组。

旧版 `ai-cn` / `ai-global` 仅在来源确认为原 MetaCubeX 集合时迁移；其 provider 定义仍保留，避免影响其他引用。原规则除已接管的旧 AI 入口及完全相同的重复项外，按原顺序保留。前置新规则会有意优先于原订阅分类；未来添加特殊例外时应检查前面的服务集合。

原节点、DNS、TUN、端口、系统代理和路由器均由原配置管理。本版不添加广告拦截，不按整个浏览器、终端或 Node 进程指定出口，也不接管整个 AWS、CloudFront 或 Cloudflare IP 段。Apple、微软、游戏及其他影音延续原订阅，国内网站集合识别到的服务优先直连。

## 导入

1. 打开 **订阅 → 当前订阅右键 → 编辑脚本**，完整保存旧脚本作为备份。
2. 粘贴 [personal-routing.js](../clash-verge/personal-routing.js) 全部内容。当前本机脚本只有旧 AI 增强逻辑；如果之后增加了其他逻辑，先合并，不直接覆盖。
3. 保存，必要时重新激活订阅。客户端可能重载内核，已有外网连接会短暂重建；旧版经验约 2–10 秒，实际时间视客户端而定。
4. 保持**规则模式**，检查新增的 4 个 `OSCAR ·` 分组及各组节点选择。

这是一份增强脚本，需要已有订阅提供节点，不能作为独立订阅链接导入。不要粘贴到 YAML“扩展配置”，也不要同时装在全局和订阅脚本中。日常运行不需要 Node 或 Python。

本机的 `openAI` 和 `🔰 节点选择` 可以自动识别。其他订阅若使用特殊名称，在顶部 `PERSONAL_OPTIONS.aiPolicy`、`proxyPolicy` 填写实际存在的基础组名，不要填新建的 `OSCAR ·` 组名。

## 启用后检查

- `cv-ai-cn`、`cv-ai-global` 和 11 个 `oscar-` 集合均加载成功且规则数大于 0。每 24 小时尝试更新，成功与否取决于网络和上游。
- 前两条为 `RULE-SET,cv-ai-cn,DIRECT`、`RULE-SET,cv-ai-global,<AI 组>`，原 MATCH 仍在末尾。
- 在“连接”页核对实际请求：飞书／国内 AI 直连，国际 AI 进入 AI 组，Google / GitHub / Facebook / YouTube 分别进入对应新组。
- 确认本地开发、局域网和 Tailscale 实际可用。Tailscale 若仍失败，继续检查系统路由、DNS 和对端是否在线。
- 可运行 `bash scripts/audit-macos.sh` 做只读检查。脚本兼容新版服务模式，不输出订阅凭据；网页是否正常仍需真实访问验证。

本机已于 2026-11-03 启用，并完成实际访问与路由检查；详细结果及尚未验证的范围见 [VALIDATION-2026-11-03.md](VALIDATION-2026-11-03.md)。其他设备导入后仍需独立检查。

## 回滚与维护

恢复当前订阅的旧扩展脚本，然后重新激活；如手动修改过节点选择，再恢复这些选择。原始订阅不需要改写。

新增服务时先看失败域名、命中规则和实际出口。私有订阅地址、节点凭据、机器标识和服务器地址不放进公开仓库。本地备份与校验材料集中在 `.local/2026-11-03-personal-routing/`，已被 Git 忽略。

依据：[Verge 官方脚本说明](https://www.clashverge.dev/guide/script.html)、[扩展顺序](https://www.clashverge.dev/guide/extend.html)、[Mihomo 规则](https://wiki.metacubex.one/config/rules/)、[规则集合](https://wiki.metacubex.one/config/rule-providers/)、[MetaCubeX 上游](https://github.com/MetaCubeX/meta-rules-dat)。

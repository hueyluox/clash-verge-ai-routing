# Clash Verge AI Routing

一套面向 AI 重度用户的 Clash Verge Rev / Mihomo 分流方案。目标是让国际 AI 使用稳定的合规地区出口、国内 AI 直连，同时完整保留机场订阅原有规则。

## 核心策略

- 国际 AI：使用独立且稳定的代理策略组，避免自动切换导致出口 IP 频繁变化。
- 国内 AI：直接连接。
- 普通外网：使用低延迟的自动选择组。
- 规则来源：引用 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 的 MRS 规则集，每 24 小时自动更新。
- 安全边界：不修改订阅源文件，不上传订阅地址、节点、密码、Token、路由器信息或本机标识。

```text
国内 AI ───────────────→ DIRECT
国际 AI ───────────────→ 稳定 AI 策略组
普通外网 ──────────────→ 低延迟自动选择
订阅原有规则 ──────────→ 保持不变
```

## 为什么不手写几十条域名

AI 服务会不断增加登录、上传、CDN、WebSocket 和 API 域名。静态清单很快过期。此方案使用 Mihomo 的 `rule-provider`：

- `category-ai-cn.mrs`：国内 AI，直连。
- `category-ai-chat-!cn.mrs`：国际 AI，进入 AI 策略组。

Mihomo 按规则从上到下匹配，因此这两个规则集会插入订阅规则最前面，原规则仍完整保留。

## 快速使用

1. 阅读 [AI 执行指南](docs/AI-EXECUTION-GUIDE.md)。
2. 在 Clash Verge Rev 中确认实际存在的策略组名称，例如 `openAI`、`🤖 AI` 或 `PROXY`。
3. 将 [ai-routing.js](clash-verge/ai-routing.js) 作为当前订阅的扩展脚本；脚本会自动识别常见策略组名称。
4. 激活订阅前先保存备份，并告知用户：代理内核可能重载，已有外网连接通常会在 2–10 秒内重建。
5. 激活后运行：

```bash
bash scripts/audit-macos.sh
```

预期结果是 `cv-ai-cn` 指向 `DIRECT`，`cv-ai-global` 指向 AI 策略组，并位于规则列表最前面。

## 推荐的策略组使用方式

- AI 策略组：手动选择一个稳定、信誉良好的受支持地区节点。稳定性和出口 IP 信誉通常比相差几十毫秒更重要。
- 普通外网：香港、新加坡、日本等低延迟节点可使用 `url-test`。
- 漏网流量：建议跟随普通外网策略组，不要无理由强制走远距离美国节点。
- 国内服务：保持 `DIRECT`。

## DNS

开启 TUN + Fake-IP 时，大部分应用 DNS 会被 Mihomo 接管。系统界面显示的 DNS、路由器 DNS 和 Mihomo 上游 DNS 是不同控制层，并不表示每次查询会依次请求三遍。

不要为了“统一 DNS”盲目修改路由器。优先确认 Mihomo 的 DNS 劫持和规则实际生效；路由器 DNS 会影响全网设备，修改前必须说明影响。

## 路由器与双重 NAT

AI 网页和 API 通常不需要处理双重 NAT。桥接光猫、切换 AP 模式、修改 WAN/DNS 或 Wi-Fi 加密都可能造成全网中断，不属于本仓库的自动安装步骤。只有用户明确要求，并在操作前得到中断提醒，才应处理这些设置。

## 回滚

恢复扩展脚本备份并重新激活订阅即可。不要删除或覆盖原始订阅文件。

## 参考

- [Mihomo Rule Providers](https://wiki.metacubex.one/en/config/rule-providers/)
- [Mihomo Routing Rules](https://wiki.metacubex.one/en/config/rules/)
- [MetaCubeX Rules Data](https://github.com/MetaCubeX/meta-rules-dat)

请遵守所在地法律法规以及相关服务的使用条款。

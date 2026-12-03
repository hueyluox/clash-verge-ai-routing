// Oscar 的 Clash Verge Rev 个人分流增强脚本，2026-12-03。
// 安装位置：订阅 → 当前订阅右键 → 编辑脚本。
// 只增加策略组与分流；订阅节点、DNS、TUN、端口、原始兜底均由原配置管理。

const PERSONAL_OPTIONS = {
  // 留空会识别常用名称；特殊订阅可填写实际存在的策略组名。
  aiPolicy: "",
  proxyPolicy: "",
};

const PERSONAL_GROUPS = {
  office: "OSCAR · 海外办公",
  development: "OSCAR · 开发下载",
  operations: "OSCAR · 海外运营",
  media: "OSCAR · 影音",
};

const RULE_SOURCE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/";
const AI_CANDIDATES = ["openAI", "OpenAI", "🤖 AI", "AI", "AI Proxy", "🤖 OpenAI", "💬 ChatGPT"];
const PROXY_CANDIDATES = ["🔰 节点选择", "🚀 节点选择", "节点选择", "PROXY", "Proxy", "代理选择"];

const PERSONAL_RULESETS = [
  { id: "cv-ai-cn", file: "category-ai-cn", target: "direct" },
  { id: "cv-ai-global", file: "category-ai-chat-!cn", target: "ai" },
  { id: "oscar-feishu", file: "feishu", target: "direct" },
  { id: "oscar-youtube", file: "youtube", target: "media" },
  { id: "oscar-github", file: "github", target: "development" },
  { id: "oscar-facebook", file: "facebook", target: "operations" },
  { id: "oscar-instagram", file: "instagram", target: "operations" },
  { id: "oscar-whatsapp", file: "whatsapp", target: "operations" },
  { id: "oscar-twitter", file: "twitter", target: "operations" },
  { id: "oscar-linkedin", file: "linkedin", target: "operations" },
  { id: "oscar-google", file: "google", target: "office" },
  // 国内镜像站先直连，再匹配开发工具集合。
  { id: "oscar-cn", file: "cn", target: "direct" },
  { id: "oscar-dev", file: "category-dev", target: "development" },
];

function unique(values) {
  return Array.from(new Set(values));
}

function resolvePolicy(config, explicit, candidates) {
  const groups = config["proxy-groups"] || [];
  const names = groups.map(function (group) { return group.name; });
  if (explicit) {
    if (names.indexOf(explicit) < 0) throw new Error("个人分流：找不到指定策略组「" + explicit + "」。");
    return explicit;
  }
  return candidates.find(function (name) { return names.indexOf(name) >= 0; });
}

function addSelector(config, name, preferred, general, ai) {
  const existing = config["proxy-groups"].find(function (group) { return group.name === name; });
  // 再次执行时保留用户对个人策略组的编辑。
  if (existing) return;
  if ((config.proxies || []).some(function (proxy) { return proxy.name === name; })) {
    throw new Error("个人分流：策略组与节点重名，请先更名「" + name + "」。");
  }
  config["proxy-groups"].push({
    name: name,
    type: "select",
    proxies: unique([preferred, general, ai]),
    "include-all": true,
  });
}

function main(config, profileName) {
  if (!config || !Array.isArray(config["proxy-groups"]) || !Array.isArray(config.rules)) {
    throw new Error("个人分流：需要已有策略组和规则的 Clash 订阅。");
  }
  const general = resolvePolicy(config, PERSONAL_OPTIONS.proxyPolicy, PROXY_CANDIDATES);
  const ai = resolvePolicy(config, PERSONAL_OPTIONS.aiPolicy, AI_CANDIDATES.concat(PROXY_CANDIDATES));
  if (!ai || !general) {
    throw new Error("个人分流：无法识别 AI／普通代理组，请在 PERSONAL_OPTIONS 填写实际策略组名。");
  }
  if (Object.keys(PERSONAL_GROUPS).some(function (key) {
    return PERSONAL_GROUPS[key] === ai || PERSONAL_GROUPS[key] === general;
  })) {
    throw new Error("个人分流：基础代理组不能填写 OSCAR 策略组，以免循环引用。");
  }

  const targets = Object.assign({ ai: ai, direct: "DIRECT" }, PERSONAL_GROUPS);
  const providers = config["rule-providers"] || {};
  // 先检查命名冲突，再修改配置。绝不接管不属于本方案的规则来源。
  PERSONAL_RULESETS.forEach(function (item) {
    const existing = providers[item.id];
    if (existing && existing.url !== RULE_SOURCE + item.file + ".mrs") {
      throw new Error("个人分流：规则集合名称已被其他来源使用「" + item.id + "」。");
    }
  });

  const media = resolvePolicy(config, "", ["🌍 国外媒体", "🎥 国外媒体", "国外媒体"]) || general;
  addSelector(config, PERSONAL_GROUPS.office, ai, general, ai);
  addSelector(config, PERSONAL_GROUPS.development, general, general, ai);
  addSelector(config, PERSONAL_GROUPS.operations, ai, general, ai);
  addSelector(config, PERSONAL_GROUPS.media, media, general, ai);

  PERSONAL_RULESETS.forEach(function (item) {
    providers[item.id] = {
      type: "http",
      behavior: "domain",
      format: "mrs",
      interval: 86400,
      proxy: general,
      path: "./ruleset/" + item.id + ".mrs",
      url: RULE_SOURCE + item.file + ".mrs",
    };
  });
  config["rule-providers"] = providers;

  const rules = ["RULE-SET,cv-ai-cn,DIRECT", "RULE-SET,cv-ai-global," + ai];
  function domains(values, target) {
    values.forEach(function (domain) { rules.push("DOMAIN-SUFFIX," + domain + "," + target); });
  }
  function exact(values, target) {
    values.forEach(function (domain) { rules.push("DOMAIN," + domain + "," + target); });
  }

  // 局域网、开发服务、Tailscale。no-resolve 避免为了检查内网而解析每个外网域名。
  exact(["localhost"], "DIRECT");
  domains(["localhost", "local", "lan", "home.arpa", "ts.net", "tailscale.com"], "DIRECT");
  ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32"].forEach(function (cidr) {
    rules.push("IP-CIDR," + cidr + ",DIRECT,no-resolve");
  });
  ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"].forEach(function (cidr) {
    rules.push("IP-CIDR6," + cidr + ",DIRECT,no-resolve");
  });

  // 保留已经用于修复长响应的中转线路：不要擅自改成直连。
  domains(["api.fan", "packyapi.com", "packyapi.ai"], ai);
  // 核心域名同时保留静态规则；首次远程规则尚未下载时仍有基本覆盖。
  domains(["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai", "claude.com", "grok.com", "x.ai"], ai);
  domains(["gemini.google.com", "aistudio.google.com", "ai.google.dev", "notebooklm.google.com", "notebooklm.google", "generativelanguage.googleapis.com", "aida.googleapis.com", "client6.google.com"], ai);
  domains(["antigravity.google", "antigravity.googleapis.com", "antigravity-pa.googleapis.com", "antigravity-unleash.goog", "aicode.googleapis.com", "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"], ai);
  // 沿用现有订阅的验证入口，避免挑战页面和 AI 主站分到不同线路。
  exact(["challenges.cloudflare.com", "client-api.arkoselabs.com"], ai);
  domains(["feishu.cn", "feishucdn.com", "biji.com", "deepseek.com", "doubao.com", "kimi.com", "moonshot.cn", "amap.com"], "DIRECT");
  // 苹果国内与抖音/字节国内常用域名（oscar-cn 已覆盖，静态兜底保证未拉完远程规则集前也直连）。
  domains(["icloud.com.cn", "apple.com.cn", "amemv.com", "douyin.com", "douyinpic.com", "douyincdn.com", "douyinvod.com", "douyinstatic.com", "bytedance.com", "byteimg.com"], "DIRECT");

  // YouTube 和 Gemini 均需先于 Google 的通用规则。
  domains(["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"], targets.media);
  exact(["youtubei.googleapis.com", "youtube.googleapis.com"], targets.media);
  domains(["github.com", "githubusercontent.com", "githubassets.com", "github.io", "ghcr.io"], targets.development);
  domains(["facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com", "meta.com", "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net", "twitter.com", "x.com", "twimg.com", "t.co", "linkedin.com", "licdn.com"], targets.operations);

  PERSONAL_RULESETS.slice(2, 11).forEach(function (item) {
    rules.push("RULE-SET," + item.id + "," + targets[item.target]);
  });
  domains(["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gmail.com"], targets.office);
  domains(["notion.so", "notion.site", "notion.com", "notion-static.com", "figma.com", "figmausercontent.com", "canva.com", "slack.com", "slack-edge.com"], targets.office);
  rules.push("RULE-SET,oscar-cn,DIRECT");
  // 精确补常用开发/建站入口；不接管整个 AWS、CloudFront 或 Cloudflare IP 段。
  domains(["npmjs.org", "npmjs.com", "nodejs.org", "python.org", "pypi.org", "pythonhosted.org", "astral.sh", "docker.com", "docker.io", "go.dev", "golang.org", "pub.dev", "dart.dev", "flutter.dev", "vercel.com", "vercel.app", "netlify.com", "netlify.app", "supabase.com", "supabase.co", "cloudflare.com", "workers.dev", "pages.dev"], targets.development);
  rules.push("RULE-SET,oscar-dev," + targets.development);

  const managed = PERSONAL_RULESETS.map(function (item) { return item.id; });
  // 仅迁移确认为旧版 AI 脚本创建的规则，保留其他同名规则来源。
  [["ai-cn", "category-ai-cn"], ["ai-global", "category-ai-chat-!cn"]].forEach(function (pair) {
    const provider = providers[pair[0]];
    if (provider && provider.url === RULE_SOURCE + pair[1] + ".mrs") managed.push(pair[0]);
  });
  const added = new Set(rules);
  const preserved = config.rules.filter(function (rule) {
    if (typeof rule !== "string") return true;
    const parts = rule.split(",");
    return !(parts[0] === "RULE-SET" && managed.indexOf(parts[1]) >= 0) && !added.has(rule);
  });
  config.rules = unique(rules).concat(preserved);
  return config;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { main, PERSONAL_GROUPS, PERSONAL_RULESETS, RULE_SOURCE };
}

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { main, PERSONAL_GROUPS: groups, PERSONAL_RULESETS: sets, RULE_SOURCE } = require("../clash-verge/personal-routing.js");

function fixture() {
  return {
    mode: "rule",
    dns: { enable: true, "enhanced-mode": "fake-ip", nameserver: ["https://dns.example/dns-query"] },
    tun: { enable: true, stack: "gvisor" },
    proxies: [{ name: "test-node", type: "socks5", server: "127.0.0.1", port: 9 }],
    "proxy-groups": [
      { name: "openAI", type: "select", proxies: ["test-node"] },
      { name: "🔰 节点选择", type: "select", proxies: ["test-node"] },
      { name: "🌍 国外媒体", type: "select", proxies: ["🔰 节点选择"] },
    ],
    "rule-providers": {
      unrelated: { type: "inline", behavior: "domain", payload: ["+.custom.example"] },
      "ai-cn": { url: RULE_SOURCE + "category-ai-cn.mrs", type: "http", behavior: "domain", format: "mrs" },
      "ai-global": { url: RULE_SOURCE + "category-ai-chat-!cn.mrs", type: "http", behavior: "domain", format: "mrs" },
    },
    rules: [
      "RULE-SET,ai-cn,DIRECT", "RULE-SET,ai-global,openAI",
      "DOMAIN-SUFFIX,custom.example,DIRECT", "DOMAIN-SUFFIX,api.fan,openAI",
      "DOMAIN-SUFFIX,unknown.example,🔰 节点选择", "MATCH,🔰 节点选择",
    ],
  };
}

const before = fixture();
const result = main(structuredClone(before), "test");
assert.deepEqual(result.rules.slice(0, 2), ["RULE-SET,cv-ai-cn,DIRECT", "RULE-SET,cv-ai-global,openAI"]);
for (const key of ["dns", "tun", "proxies", "mode"]) assert.deepEqual(result[key], before[key]);
assert.deepEqual(result["proxy-groups"].slice(0, 3), before["proxy-groups"]);
assert.deepEqual(result["rule-providers"].unrelated, before["rule-providers"].unrelated);
assert.deepEqual(result.rules.slice(-3), [before.rules[2], before.rules[4], before.rules[5]]);
assert.equal(result.rules.filter(r => r === "DOMAIN-SUFFIX,api.fan,openAI").length, 1);
assert.equal(result.rules.filter(r => r.startsWith("RULE-SET,ai-")).length, 0);
assert.equal(result.rules.filter(r => r.startsWith("MATCH,")).length, 1);
assert.deepEqual(main(structuredClone(result), "again"), result, "再次执行必须完全一致");

// 用户对新组的选择项编辑需要保留。
const custom = structuredClone(result);
custom["proxy-groups"].find(g => g.name === groups.office).proxies = ["test-node"];
assert.deepEqual(main(structuredClone(custom), "custom"), custom);

// 不识别、来源重名及节点重名不能生成引用错误的配置。
assert.throws(() => main({ "proxy-groups": [], rules: [] }, "missing"), /无法识别/);
const collision = fixture();
collision["rule-providers"]["oscar-google"] = { url: "https://example.com/custom.mrs" };
const collisionBefore = structuredClone(collision);
assert.throws(() => main(collision, "collision"), /其他来源/);
assert.deepEqual(collision, collisionBefore);
const nodeCollision = fixture();
nodeCollision.proxies[0].name = groups.office;
assert.throws(() => main(nodeCollision, "collision"), /重名/);

// 只有 provider 的订阅仍能通过 include-all 获得节点，不依赖内嵌 proxies。
const providerOnly = fixture();
delete providerOnly.proxies;
providerOnly["proxy-providers"] = { nodes: { type: "file", path: "./nodes.yaml" } };
for (const g of providerOnly["proxy-groups"]) { delete g.proxies; g.use = ["nodes"]; }
assert.ok(main(providerOnly, "provider-only")["proxy-groups"].slice(3).every(g => g["include-all"]));

// 脚本在没有 Node module/require 的环境中也能执行 main。
const context = vm.createContext({ console: { log() {} } });
vm.runInContext(fs.readFileSync(path.join(__dirname, "../clash-verge/personal-routing.js"), "utf8"), context);
assert.equal(context.main(fixture(), "plain-js").rules[1], result.rules[1]);

// 可选：使用刚下载的上游 .list 检查规则集合与静态补充的实际优先级。
const listDir = process.env.OSCAR_RULE_LIST_DIR;
const providerLists = {};
if (listDir) {
  for (const item of sets) {
    providerLists[item.id] = fs.readFileSync(path.join(listDir, item.file + ".list"), "utf8")
      .split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith("#"));
  }
}
function matchesList(domain, pattern) {
  if (pattern.startsWith("+.")) return domain === pattern.slice(2) || domain.endsWith(pattern.slice(1));
  if (pattern.startsWith("*.")) return domain.endsWith(pattern.slice(1));
  return domain === pattern;
}
function route(domain) {
  for (const rule of result.rules) {
    const [type, value, target] = rule.split(",");
    if (type === "DOMAIN" && domain === value) return target;
    if (type === "DOMAIN-SUFFIX" && (domain === value || domain.endsWith("." + value))) return target;
    if (type === "RULE-SET" && (providerLists[value] || []).some(p => matchesList(domain, p))) return target;
    if (type === "MATCH") return value;
  }
}
const cases = [
  ["chatgpt.com", "openAI"], ["api.openai.com", "openAI"], ["api.anthropic.com", "openAI"],
  ["claude.ai", "openAI"], ["grok.com", "openAI"], ["api.x.ai", "openAI"],
  ["gemini.google.com", "openAI"], ["generativelanguage.googleapis.com", "openAI"], ["notebooklm.google.com", "openAI"],
  ["antigravity.google", "openAI"], ["antigravity.googleapis.com", "openAI"], ["antigravity-pa.googleapis.com", "openAI"],
  ["antigravity-unleash.goog", "openAI"], ["aicode.googleapis.com", "openAI"],
  ["daily-cloudcode-pa.googleapis.com", "openAI"], ["cloudcode-pa.googleapis.com", "openAI"],
  ["api.fan", "openAI"], ["www.packyapi.com", "openAI"], ["packyapi.ai", "openAI"],
  ["challenges.cloudflare.com", "openAI"],
  ["api.deepseek.com", "DIRECT"], ["doubao.com", "DIRECT"], ["kimi.com", "DIRECT"],
  ["open.feishu.cn", "DIRECT"], ["biji.com", "DIRECT"], ["printer.local", "DIRECT"], ["host.example.ts.net", "DIRECT"],
  ["icloud.com.cn", "DIRECT"], ["www.icloud.com.cn", "DIRECT"], ["apple.com.cn", "DIRECT"],
  ["amemv.com", "DIRECT"], ["douyin.com", "DIRECT"], ["p3-sign.douyinpic.com", "DIRECT"],
  ["douyincdn.com", "DIRECT"], ["douyinvod.com", "DIRECT"], ["douyinstatic.com", "DIRECT"],
  ["bytedance.com", "DIRECT"], ["byteimg.com", "DIRECT"],
  ["mail.google.com", groups.office], ["drive.google.com", groups.office], ["accounts.google.com", groups.office],
  ["docs.google.com", groups.office], ["notion.so", groups.office],
  ["youtube.com", groups.media], ["youtubei.googleapis.com", groups.media], ["video.googlevideo.com", groups.media],
  ["business.facebook.com", groups.operations], ["instagram.com", groups.operations], ["linkedin.com", groups.operations],
  ["x.com", groups.operations], ["whatsapp.com", groups.operations],
  ["api.github.com", groups.development], ["raw.githubusercontent.com", groups.development],
  ["registry.npmjs.org", groups.development], ["pypi.org", groups.development], ["dash.cloudflare.com", groups.development],
  ["vercel.com", groups.development], ["api.example.com", "🔰 节点选择"], ["custom.example", "DIRECT"],
];
if (listDir) cases.push(["registry.npmmirror.com", "DIRECT"], ["jd.com", "DIRECT"], ["feishuimg.com", "DIRECT"]);
for (const [domain, expected] of cases) assert.equal(route(domain), expected, domain);
console.log(JSON.stringify({ status: "passed", domainCases: cases.length, upstreamLists: Boolean(listDir), managedRules: result.rules.length - 3, addedGroups: 4, managedProviders: sets.length }));

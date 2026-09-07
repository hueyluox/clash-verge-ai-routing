// Clash Verge Rev enhancement script for AI routing.
// It preserves subscription rules and prepends maintained MetaCubeX rule sets.

const AI_POLICY_CANDIDATES = [
  "openAI",
  "OpenAI",
  "🤖 AI",
  "AI",
  "AI Proxy",
  "PROXY",
  "Proxy",
  "🔰 节点选择",
  "节点选择",
];

const DOWNLOAD_POLICY_CANDIDATES = [
  "🔰 节点选择",
  "节点选择",
  "PROXY",
  "Proxy",
  "openAI",
];

function findExistingPolicy(config, candidates) {
  const groups = Array.isArray(config["proxy-groups"])
    ? config["proxy-groups"]
    : [];
  const names = groups.map(function (group) {
    return group.name;
  });

  return candidates.find(function (candidate) {
    return names.includes(candidate);
  });
}

function main(config, profileName) {
  const aiPolicy = findExistingPolicy(config, AI_POLICY_CANDIDATES);
  const downloadPolicy = findExistingPolicy(
    config,
    DOWNLOAD_POLICY_CANDIDATES,
  );

  if (!aiPolicy) {
    console.log(
      "[AI routing] No compatible proxy group was found; configuration left unchanged.",
    );
    return config;
  }

  const providers = config["rule-providers"] || {};

  providers["cv-ai-cn"] = {
    type: "http",
    behavior: "domain",
    format: "mrs",
    interval: 86400,
    path: "./ruleset/cv-ai-cn.mrs",
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-cn.mrs",
  };

  providers["cv-ai-global"] = {
    type: "http",
    behavior: "domain",
    format: "mrs",
    interval: 86400,
    path: "./ruleset/cv-ai-global.mrs",
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-chat-!cn.mrs",
  };

  if (downloadPolicy) {
    providers["cv-ai-cn"].proxy = downloadPolicy;
    providers["cv-ai-global"].proxy = downloadPolicy;
  }

  config["rule-providers"] = providers;

  const originalRules = Array.isArray(config.rules) ? config.rules : [];
  const preservedRules = originalRules.filter(function (rule) {
    return !(
      typeof rule === "string" &&
      (rule.indexOf("RULE-SET,cv-ai-cn,") === 0 ||
        rule.indexOf("RULE-SET,cv-ai-global,") === 0)
    );
  });

  config.rules = [
    "RULE-SET,cv-ai-cn,DIRECT",
    "RULE-SET,cv-ai-global," + aiPolicy,
  ].concat(preservedRules);

  console.log(
    "[AI routing] Applied to profile " +
      profileName +
      " with policy " +
      aiPolicy,
  );
  return config;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { main, findExistingPolicy };
}

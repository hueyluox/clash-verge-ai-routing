const assert = require("node:assert/strict");
const { main } = require("../clash-verge/ai-routing.js");

const originalRule = "DOMAIN-SUFFIX,example.com,DIRECT";
const existingProvider = {
  type: "http",
  behavior: "domain",
  url: "https://example.com/existing.mrs",
};

const config = {
  proxies: [{ name: "US-01", type: "ss" }],
  "proxy-groups": [
    { name: "openAI", type: "select", proxies: ["US-01"] },
    { name: "🔰 节点选择", type: "select", proxies: ["US-01"] },
  ],
  "rule-providers": { existing: existingProvider },
  rules: [originalRule, "MATCH,🔰 节点选择"],
};

const result = main(structuredClone(config), "test-profile");

assert.equal(result.rules[0], "RULE-SET,cv-ai-cn,DIRECT");
assert.equal(result.rules[1], "RULE-SET,cv-ai-global,openAI");
assert.ok(result.rules.includes(originalRule));
assert.deepEqual(result["rule-providers"].existing, existingProvider);
assert.equal(result["rule-providers"]["cv-ai-cn"].format, "mrs");
assert.equal(
  result["rule-providers"]["cv-ai-global"].proxy,
  "🔰 节点选择",
);

const secondPass = main(result, "test-profile");
assert.equal(
  secondPass.rules.filter(function (rule) {
    return rule.indexOf("RULE-SET,cv-ai-") === 0;
  }).length,
  2,
);

const unsupported = {
  "proxy-groups": [{ name: "Custom", type: "select", proxies: ["US-01"] }],
  rules: [originalRule],
};
const unchanged = main(structuredClone(unsupported), "unsupported-profile");
assert.deepEqual(unchanged, unsupported);

console.log("AI routing tests passed.");

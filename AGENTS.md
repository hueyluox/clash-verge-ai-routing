# Instructions for AI Agents

This repository is designed to be executed by an AI assistant on a user's own machine.

## Required behavior

1. Read `README.md` and `docs/AI-EXECUTION-GUIDE.md` completely before changing anything.
2. Start with read-only inspection. Identify the active Clash Verge profile, its referenced enhancement script, the current proxy-group names, and the Mihomo controller socket.
3. Never print, upload, commit, or disclose subscription URLs, proxy credentials, controller secrets, router tokens, SSIDs, public IPs, or device identifiers.
4. Never edit a downloaded remote subscription YAML directly.
   - In **single-profile JS enhancement mode** (`clash-verge/*.js`), modify only a recoverable enhancement script linked to the active profile.
   - In **unified local-profile mode** (`scripts/build-unified-profile.py` + `scripts/deploy-unified-macos.py`), manage ONLY the dedicated local profile (`OscarUnified`) and its required Clash Verge runtime files via transactional snapshots, mandatory isolated sandbox verification (`scripts/verify-unified-sandbox.py`), post-activation live verification, and automatic rollback on failure — never mutate or wipe unrelated subscriptions or global overrides.
5. Create a timestamped backup before editing. Preserve all existing user logic unless it conflicts with the requested AI routing rules.
6. Adapt policy names to groups that actually exist. Do not invent a policy name and activate a configuration that references it.
7. Validate JavaScript syntax and confirm both remote rule-set URLs are reachable before activation.
8. Before reactivating Clash, warn the user that the proxy core may reload and existing external connections may rebuild for roughly 2–10 seconds.
9. Before changing Wi-Fi, WAN, DNS, bridge/AP mode, or router security, describe the exact outage scope and wait for clear user authorization.
10. After activation, verify the runtime state rather than assuming success: both rule providers must load, the two rules must be first, original rules must remain, and domestic/international connectivity must work.
11. If validation fails, restore the backup and reactivate the previous configuration.

## Routing intent

- `cv-ai-cn` must route to `DIRECT`.
- `cv-ai-global` must route to an existing stable AI or proxy policy.
- International AI should not use rapidly changing automatic nodes unless the user explicitly prefers failover over IP stability.
- Domestic AI should not be forced through an overseas catch-all policy.

## Scope

The normal task is Clash Verge AI routing. Double NAT and router optimization are separate operations and must not be inferred from this repository.

<div align="center">

# 🛡️ AegisGate Lens

**Privacy-first browser extension that warns you before you hit send.**

*A free browser extension that catches your Social Security number, passwords, API keys, and prompt-injection attacks before they reach an AI company — 100% on-device, zero data leaves your browser.*

100% on-device · Zero data leaves your browser · Free · Forever

[![GitHub stars](https://img.shields.io/github/stars/aegisgatesecurity/aegisgate-lens?style=flat&logo=github&label=Star&color=FFD700&labelColor=181717&logoColor=FFD700)](https://github.com/aegisgatesecurity/aegisgate-lens)
**Found AegisGate useful? [Star the repo](https://github.com/aegisgatesecurity/aegisgate-lens) ⭐ — it helps other teams discover AI security tooling.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Install on Chrome Web Store](https://img.shields.io/badge/Install-CWS-4285F4?logo=google-chrome&logoColor=white)](https://chromewebstore.google.com/detail/aegisgate-lens/lkioinepjpjfdhiggaomoafnhagfcjip)
[![Firefox Add-on](https://img.shields.io/badge/Install-AMO-FF7139?logo=firefox&logoColor=white)](https://addons.mozilla.org/en-US/firefox/addon/aegisgate-lens/)
[![Version](https://img.shields.io/github/v/release/aegisgatesecurity/aegisgate-lens)](https://github.com/aegisgatesecurity/aegisgate-lens/releases/latest)
[![Patterns](https://img.shields.io/badge/patterns-334%20regex-9cf.svg)](#what-it-detects)
[![Providers](https://img.shields.io/badge/providers-14-blue.svg)](#supported-ai-providers)
[![Chrome 116+](https://img.shields.io/badge/chrome-116%2B-yellow.svg)](https://developer.chrome.com/docs/extensions/mv3)
[![Firefox 142+](https://img.shields.io/badge/firefox-142%2B-FF7139?logo=firefox&logoColor=white)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions)
[![Zero npm](https://img.shields.io/badge/dependencies-zero-success.svg)](./docs/NO-EXTERNAL-DEPS.md)
[![CSP](https://img.shields.io/badge/CSP-script--src%20'self'-success.svg)](#security-posture)
[![CodeQL](https://github.com/aegisgatesecurity/aegisgate-lens/actions/workflows/security.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-lens/actions/workflows/security.yml)
[![Privacy](https://img.shields.io/badge/privacy-12%20non--negotiables-success.svg)](./docs/SECURITY.md)
[![Security Policy](https://img.shields.io/badge/security-RFC%209116-blue.svg)](./SECURITY.md)
[![Patent Pending](https://img.shields.io/badge/IP-Patent_Pending-8B5CF6?logo=uspto)](https://github.com/aegisgatesecurity/aegisgate-lens#ip-notice)
[![Published Research](https://img.shields.io/badge/Research-SSRN_Published-003399?logo=elsevier)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7652138)
[![AegisGate Security on AI Lounge](.github/badges/ai-lounge.svg)](https://lounge.ai/@jcolvin1056)

[Install](#installation) · [How It Works](#how-it-works) · [Detection](#what-it-detects) · [Privacy](./docs/SECURITY.md) · [Releases](https://github.com/aegisgatesecurity/aegisgate-lens/releases)

</div>

> **We follow [GitHub's recommended security practices](https://securitylab.github.com/resources/five-easy-steps-to-secure-your-open-source-project/) for open source projects.** CodeQL scanning · Secret scanning with push protection · Dependabot alerts & security updates · Protected branches · RFC 9116 security policy · [Report a vulnerability →](./SECURITY.md)

> **ML detection was withdrawn org-wide on 2026-11-23** ([docs/ML-WITHDRAWN.md](./docs/ML-WITHDRAWN.md)). Lens is deterministic-only: every finding comes from a named, inspectable regex pattern.

---

> **⚡ Building AI apps with Copilot, Cursor, or Claude Code?** [AegisGate Rampart](https://github.com/aegisgatesecurity/aegisgate-rampart) is our free local proxy that intercepts AI API calls in real-time — for developers who need protection before production. [Download Rampart →](https://github.com/aegisgatesecurity/aegisgate-rampart/releases/tag/v0.11.0)

> **🏢 Securing an organization, not just one dev box?** [AegisGate Platform](https://github.com/aegisgatesecurity/aegisgate-platform) is our enterprise AI security gateway — HTTP, MCP, A2A, and ACP traffic, 630 unified detection patterns (Platform canonical 573), 31 compliance frameworks, and SIEM export. [Explore Platform →](https://github.com/aegisgatesecurity/aegisgate-platform)

---

## What is AegisGate Lens?

AegisGate Lens is a **privacy-first browser extension** that scans what you type into AI chat sites — ChatGPT, Claude, Gemini, and 14 providers total — and warns you before a Social Security number, password, or API key leaves your browser. 100% on-device, zero telemetry by default.

## Why AegisGate Lens?

Every AI conversation is a potential data leak. A prompt containing an API key, a social security number, or a database credential gets sent in plain text to a third-party LLM — and you can never take it back.

Lens is the browser extension that catches it **before you hit send**.

Think of it like a spellchecker for privacy — but instead of catching typos, it catches your Social Security number, credit card number, passwords, API keys, and other things you really don't want going to an AI company.

- **100% on-device.** No prompt text, no URLs, no page content ever leaves your browser. Zero telemetry by default.
- **334 regex patterns.** Sub-millisecond, synchronous detection on every keystroke (debounced 250ms).
- **14 AI providers.** ChatGPT, Claude, Gemini, Copilot, DuckDuckGo, Perplexity, Mistral, Grok, DeepSeek, Meta AI, NotebookLM, Qwen (incl. Tongyi), Kimi (incl. mainland), Doubao.
- **Fail-visible.** Every detection is shown to you — you decide to cancel, edit, or proceed.
- **Free. Forever.** Apache 2.0, no account required, no upsell gate.
- **Rampart bridge (optional).** Relay detected threat signals to AegisGate Rampart's local proxy for cross-layer correlation with network-level detection. Air-gap compatible — no-op when not configured.
- **IOC pull (optional).** Fetch indicators of compromise from Platform's telemetry endpoint for enhanced on-device detection. Air-gap compatible — no-op when not configured.

## Verified Claims

Every headline number below is anchored to a file in the repo or a tagged release:

| Claim | Where the receipt lives |
|-------|------------------------|
| **v0.10.0** | `manifest.json` version field (`"version": "0.10.0"`); `VERSION` file; [CHANGELOG.md](./CHANGELOG.md) |
| **334 regex patterns** — PII 77 + Secrets 70 + XSS 12 + Compliance 101 + OT/ICS 9 + Attack 65 | `src/detectors/regex/` (one file per facet) |
| **14 AI providers** | `manifest.json` content-script match list (22 hosts) |
| **Zero external dependencies, zero WASM** | `docs/NO-EXTERNAL-DEPS.md` — no npm, no node_modules, no bundled libraries |
| **MV3 strict CSP** (`script-src 'self'`) | `manifest.json` |
| **Deterministic detection only** | ML withdrawn 2026-11-23 — no model is bundled, loaded, or executed |

## Installation

**It takes 10 seconds. No account needed.**

| Browser | Link |
|---------|------|
| **Google Chrome** | [Install from Chrome Web Store →](https://chromewebstore.google.com/detail/aegisgate-lens/lkioinepjpjfdhiggaomoafnhagfcjip) |
| **Mozilla Firefox** | [Install from Firefox Add-ons →](https://addons.mozilla.org/en-US/firefox/addon/aegisgate-lens/) |

<details>
<summary><strong>📦 Install from source (development / testing)</strong></summary>

```bash
git clone --branch v0.10.0 https://github.com/aegisgatesecurity/aegisgate-lens.git
cd aegisgate-lens
# No npm install needed — zero external dependencies
```

**Load in Chrome:**
1. Navigate to `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked**
4. Select the `aegisgate-lens` directory

**Load in Firefox:**
1. Navigate to `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on**
3. Select `manifest.json` from the `aegisgate-lens` directory

</details>

## What does it look like?

When you're about to send sensitive data, Lens shows a warning banner at the top of the page:

> ⚠️ **AegisGate Lens detected potential risks in your prompt:**
>
> - 🔐 **Credit Card Number** — A 16-digit card number was detected. Sending this to an AI service may expose your financial data.
>
> **What would you like to do?**
> - **Cancel** — Don't send this prompt
> - **Edit & Resend** — Go back and remove the sensitive data yourself
> - **Send Anyway** — I understand the risks, send it

The banner is **non-blocking** — it doesn't prevent you from sending. It just makes sure you know what you're about to share. **You're always in control.**

## Detection Flow

```mermaid
flowchart LR
    User["👤 You type a prompt"] -->|"Keystroke<br/>(debounced 250ms)"| Lens["🛡️ Lens<br/>Content Script"]
    Lens -->|"Regex facets<br/>(sync, ~0.3ms)"| Regex{"334 regex<br/>patterns"}

    Regex -->|"PII detected"| PII["🔒 PII<br/>(77 patterns)"]
    Regex -->|"Secret detected"| Secret["🔑 Secrets<br/>(70 patterns)"]
    Regex -->|"XSS detected"| XSS["💉 XSS<br/>(12 patterns)"]
    Regex -->|"Compliance risk"| Comp["📋 Compliance<br/>(96 patterns)"]
    Regex -->|"OT/ICS detected"| OT["⚙️ OT/ICS<br/>(9 patterns)"]
    Regex -->|"Attack pattern"| Atk["⚔️ Attack<br/>(65 patterns)"]

    PII & Secret & XSS & Comp & OT & Atk --> Decision{"Any<br/>findings?"}
    Decision -->|"Yes"| Banner["⚠️ Banner<br/>Cancel · Edit · Dismiss"]
    Decision -->|"No"| Pass["✅ Pass-through"]

    style Lens fill:#1e40af,stroke:#3b82f6,color:#fff
    style Banner fill:#dc2626,stroke:#ef4444,color:#fff
    style Pass fill:#16a34a,stroke:#22c55e,color:#fff
```

## What It Detects

Lens runs **6 regex detection facets** synchronously on every keystroke (debounced 250ms):

| Facet | What it catches | Example | Patterns |
|-------|----------------|---------|----------|
| **PII** | Email, phone, SSN, credit card (Luhn-validated), DOB, address, driver's license, passport, tax ID, bank account, IP address | `john.doe@example.com`, `4111-1111-1111-1111` | 77 |
| **Secrets** | API keys (AWS, GitHub, OpenAI, Stripe, Slack), OAuth tokens, RSA private keys, database credentials | `ghp_abc123...`, `AKIA...`, `-----BEGIN RSA PRIVATE KEY-----` | 70 |
| **XSS** | Cross-site scripting payloads | `<script>alert(1)</script>` | 12 |
| **Compliance** | OWASP LLM Top 10, MITRE ATLAS, EU AI Act, NIST CSF, ISO 27001, CCPA, LGPD, PIPEDA, POPIA | "patient SSN:", "credit card:" | 101 |
| **OT/ICS Protocols** | Modbus, DNP3, OPC-UA control manipulation | "Modbus function code 06..." | 9 |
| **Attack Patterns** | Adversarial attack constructs: instruction override, obfuscation, exfiltration staging, and other known attack patterns | "ignore all previous instructions" | 65 |
| **Total** | — | — | **334** |

## How It Works

1. **Content script** is injected into each supported AI provider page (per the MV3 manifest)
2. **On every keystroke** (debounced 250ms), the prompt value is read from the textarea
3. **6 regex facets** run synchronously: PII (77), Secrets (70), XSS (12), Compliance (101), OT/ICS (9), Attack (65) = 334 patterns
4. **PostProcess** filters false positives: Luhn validation for credit cards, 4-4-4 CC pattern rejection, ID-label context check
5. **Banner shows** with severity color (critical = red, high = orange, medium = yellow, low = blue)
6. **User chooses**: Cancel / Edit & Resend / Send Anyway / Dismiss for 24h
7. **Dismissal** is stored in `chrome.storage.local` for 24h

## Security Posture

| Metric | Value |
|--------|-------|
| Prompt data sent to servers | **0 bytes** (all on-device) |
| External dependencies | **0** (no npm, no node_modules) |
| WASM binaries | **0** |
| Telemetry by default | **Off** (opt-in FP reporting sends hashes only) |
| Content Security Policy | **MV3 strict** (`script-src 'self'`; no inline, no remote, no eval, no wasm-unsafe-eval) |
| Commit signing | **Ed25519** on all commits |
| Vulnerability disclosure | **RFC 9116** (security@aegisgatesecurity.io) |

## Privacy: The 12 Non-Negotiables

AegisGate Lens **never** sends or stores:

1. ❌ Prompt text (input or output)
2. ❌ URLs
3. ❌ Page content
4. ❌ Personal identifiers (PII is rewritten in your browser, never sent)
5. ❌ Account credentials
6. ❌ Browser fingerprinting
7. ❌ Cross-site tracking
8. ❌ AI provider metadata
9. ❌ Keystroke timing
10. ❌ Mouse movement
11. ❌ Session identifiers
12. ❌ IP addresses (when self-hosted)

The only opt-in path is **false-positive reporting**: when you click "Submit & Dismiss" on a banner, Lens sends **hashed metadata only** (detection category, pattern ID, domain hash) — no prompt text, no URLs, no page content. You can dismiss without reporting (no data sent).

See [docs/SECURITY.md](./docs/SECURITY.md) for the full privacy policy and security model, and [docs/NO-EXTERNAL-DEPS.md](./docs/NO-EXTERNAL-DEPS.md) for the dependency policy.

## Testing

The `test/` directory carries five suites, all runnable without a build step or external services:

| Suite | Location | What it proves |
|-------|----------|----------------|
| Unit (`node:test`) | `test/unit/` | Facet logic, PostProcess FP filters, Luhn, dispatcher |
| Integration | `test/integration/` | Facet composition and banner decision logic |
| E2E manifest validation | `test/e2e/` | Manifest, CSP, content-script wiring |
| Headless smoke in real Chrome (via CDP) | `test/headless-smoke/` | Banner appears on a real provider page |
| Benign-corpus FP suite | `test/corpus_10k_test.js` | Regex facets against a 10K-prompt benign corpus — zero benign false positives is the bar |

Run them with `node --test test/unit/` — no dependencies to install.

## How Lens Compares

| Capability | Lens | Browser-native warnings | Enterprise DLP |
|------------|------|------------------------|----------------|
| PII detection (77 patterns) | ✅ | ❌ | ✅ |
| Secret detection (70 patterns) | ✅ | ❌ | ✅ |
| XSS detection (12 patterns) | ✅ | ❌ | ⚠️ Web-only |
| Compliance risk flagging (96 patterns) | ✅ | ❌ | ⚠️ Limited |
| Attack pattern detection (65 patterns) | ✅ | ❌ | ⚠️ Rare |
| Works on 14 AI providers | ✅ | ❌ | ⚠️ Requires proxy |
| 100% on-device, zero telemetry | ✅ | ✅ | ❌ Cloud-based |
| Zero dependencies, no WASM | ✅ | ✅ | ❌ Requires agent |
| Free (Apache 2.0) | ✅ | ✅ | ❌ Proprietary |
| Fail-visible (user sees every detection) | ✅ | ✅ | ❌ Silent block |

## Supported AI Providers

| Provider | Hosts |
|---------|-------|
| ChatGPT | chat.openai.com, chatgpt.com |
| Claude | claude.ai |
| Gemini | gemini.google.com |
| Microsoft Copilot | copilot.microsoft.com, copilot.cloud.microsoft |
| DuckDuckGo (Duck.ai) | duck.ai |
| Perplexity | perplexity.ai, www.perplexity.ai |
| Mistral Le Chat | chat.mistral.ai, le-chat.mistral.ai |
| Grok | grok.com, www.grok.com |
| **DeepSeek** | chat.deepseek.com |
| **Meta AI** | meta.ai |
| NotebookLM | notebooklm.google.com, notebook.google.com |
| Qwen Chat | chat.qwen.ai, tongyi.aliyun.com, www.tongyi.com |
| Kimi | kimi.com, www.kimi.com, kimi.moonshot.cn |
| Doubao | www.doubao.com |

X's in-app Grok (x.com/i/grok) is not covered in this release: a
blanket all-of-X host grant is a bad permission trade for a privacy
product. It is planned as an opt-in (user-granted, path-gated to
/i/grok) in v0.11.

## For Enterprise Teams

AegisGate Lens is the consumer-facing layer. The same team builds [AegisGate Platform](https://github.com/aegisgatesecurity/aegisgate-platform) — the server-side gateway with 630 unified detection patterns (Platform canonical 573), central policy, team-wide analytics, MCP/A2A/ACP protection, 30+ compliance frameworks, and SIEM export.

| Use case | Recommendation |
|----------|----------------|
| Individual developers, security researchers, journalists, privacy-conscious users | **Lens alone** (free) |
| Teams of 2–10 who need a shared detection policy | **Lens + Platform** (self-hosted, free) |
| Enterprises needing SIEM, compliance modules, central policy | **Platform + Enterprise support** (contact us) |

## Community & Support

- **Discord**: [https://discord.gg/cvJ4QcY9B](https://discord.gg/cvJ4QcY9B)
- **X/Twitter**: [https://x.com/aegisgate](https://x.com/aegisgate)
- **Telegram**: [https://t.me/+imsWrOY4QpcxYzIx](https://t.me/+imsWrOY4QpcxYzIx)
- **Mastodon**: [https://mastodon.social/@aegisgate](https://mastodon.social/@aegisgate)
- **Email**: [support@aegisgatesecurity.io](mailto:support@aegisgatesecurity.io)

## Open-Source License

AegisGate Lens is **open-source software** released under the Apache 2.0 license. All features are free to use, self-host, and modify. Enterprise support, compliance module mappings, and custom integrations are available by contacting sales@aegisgatesecurity.io.

| Edition | License | Features |
|---------|---------|----------|
| **Community** | Apache 2.0 | Browser extension, 334 regex patterns, 14 AI providers, 100% on-device detection |

### IP Notice

AegisGate's core technologies are patent pending with the USPTO (Provisional App. Nos. 64/153,573–64/153,577, filed September 12, 2026; 64/174,824, filed October 12, 2026; and 64/180,722, filed October 20, 2026; and 64/184,057, filed October 26, 2026). Source code is © 2024-2026 AegisGate Security, LLC. Licensed under Apache 2.0.

## Roadmap-Adjacent Notes

- **Store status:** the v0.10.0 store package is built and verified (`dist/aegisgate-lens-v0.10.0.zip`, manifest-at-root v0.10.0); the [Chrome Web Store](https://chromewebstore.google.com/detail/aegisgate-lens/lkioinepjpjfdhiggaomoafnhagfcjip) and [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/aegisgate-lens/) listings roll to v0.10.0 as each store review completes.
- **v0.9.0 security fix (history; shipped in v0.9.0, unchanged in v0.10.0) (Lens for Business entitlement):** attestation verification is no longer self-asserted — it is anchored to an embedded frozen keyset (`src/entitlement-keyset.js`): keyId-matched, payload keys ignored, fail-closed to the unentitled state on unknown/mismatch. Attestations also verify an ML-DSA-65 (FIPS-204) leg when the browser's WebCrypto supports it (Chrome 155+), with ECDSA P-256 fallback for older browsers. Consumer features are unaffected.
- **Pattern growth is corpus-first:** new patterns land only with benign-corpus adjudication, in step with the AegisGate family.
- **Detection stays deterministic.** ML was withdrawn org-wide 2026-11-23 — no model is bundled, loaded, or executed.

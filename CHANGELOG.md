## [0.10.0] - 2026-12-17 — Phase 1 Provider Coverage: NotebookLM, Qwen, Kimi, Doubao

> **v0.10.0** extends coverage beyond the Western top-7 for the first time: the high-PII NotebookLM surface plus three of the five Chinese mega-platforms, their mainland domains included. 14 providers, 25 host patterns. Detection engine unchanged: 334 regex patterns, 100% on-device, zero telemetry by default.

### Added
- **NotebookLM** (`notebooklm.google.com`, `notebook.google.com` — post-rebrand host included). Composer selectors **verified live via logged-in DevTools inspection**: plain Angular Material `textarea.query-box-input`, send control `nb-icon-button[data-testid="chat-submit-button"]`. This is the highest-PII document-pasting surface in the Western set.
- **Qwen Chat** (`chat.qwen.ai`) — selectors live-verified (no login required). Mainland Tongyi hosts (`tongyi.aliyun.com`, `www.tongyi.com`) added from the in-region userscript harvest; their selectors are not separately verified (login wall) and are flagged for quarterly re-verification.
- **Kimi** (`kimi.com`, `www.kimi.com`) — input and container selectors live-verified; mainland `kimi.moonshot.cn` added (majority of Kimi's real traffic), harvest-corroborated, flagged for re-verification.
- **Doubao** (`www.doubao.com`) — **corroborated, not live-verified**: selectors multi-source-corroborated from independent in-region userscripts and a Doubao Playwright CLI (`#chat-input`, `.ql-editor[contenteditable]`, `data-testid="chat_input_send_button"`). Honest status: behind a China login/region wall we do not bypass; feedback from in-region users welcome.
- **Selector verification discipline** — every provider entry now carries a verification-status comment (live-verified / corroborated / harvest-sourced) with dates and evidence.
- **Community IOC feed live** — the shipped opt-in IOC pull (`ioc-pull.js`, unchanged extension code) now serves verified federated IOCs from `lens.aegisgatesecurity.io/api/v1/ioc/latest`: ECDSA-signature-checked, allow-listed keyIds only, SHA-256 fingerprints with no prompt text. Activated server-side; no store resubmission required.
- **`hostPaths` path-gate mechanism** in provider identification — groundwork for v0.11.

### Deliberately not added
- **X's in-app Grok** (`x.com/i/grok`): a blanket all-of-X host grant is a bad permission trade for a privacy product. Planned as a v0.11 opt-in (MV3 `optional_host_permissions`, user-granted, path-gated to `/i/grok`). Guard tests enforce that x.com/twitter.com cannot return as blanket manifest matches.

### Fixed
- Pattern-count truth sweep: README now states **334** regex patterns (Compliance grew 96 → 101 with the GitLab ai-context batch; README was stale at 329).

### Notes
- All ML detection claims remain void (ML withdrawn 2026-11-23, v0.7.1). Regex is the only detection layer.
- Suite: unit+e2e 943 pass / 0 fail / 15 pre-existing skips; integration 44/44.

## [0.9.0] - 2026-12-09 — Entitlement Trust Anchor, Post-Quantum ML-DSA, PQC Telemetry

### Critical Fix: Entitlement Attestation Trust Anchor
- Attestation verification was self-asserted (public key traveled inside the signed payload — anyone could forge an attestation with any key). Verification now anchors to an embedded frozen keyset (keyId-matched, fail-closed on unknown/mismatch); payload-carried keys are ignored. Forged attestations are rejected; existing unanchored attestations degrade gracefully to the unentitled state.

### Post-Quantum: ML-DSA-65 Dual-Sign + WebCrypto Feature-Detect
- Entitlement attestations now verify an ML-DSA-65 (FIPS-204) leg when the browser supports WebCrypto ML-DSA (Chrome 155+), with ECDSA fallback for older browsers. Cross-language (Go/JS) canonical-bytes verification proven with shared fixtures.

### Telemetry
- ML-DSA feature-detect reported on IOC pulls (never blocks or fails a pull) feeding the platform PQ-verify-ratio dashboard.

## [0.8.0] - 2026-11-27 — Platform Correlation, Business Tier, Audit Export

> **v0.8.0** aligns Lens with AegisGate Platform v6.0.0: browser-side telemetry correlation (Phase 4a), the Lens Business entitlement/policy tier, and the exportable local audit ring.

### Added
- **Platform telemetry correlation** — browser-side security signals forwarded to the Platform correlation API (opt-in via the existing telemetry gate; no-op by default, air-gap safe).
- **Lens Business tier** — entitlement verification, enterprise policy engine (custom block/allow patterns, category policies via managed storage), and per-client policy application.
- **Local audit ring** — bounded in-memory audit event ring with entitlement-gated export (no telemetry; export is operator-initiated).
- **IOC pull** integrated with the entitlement gate; integration-test hang root-caused and fixed (full-mesh readiness).

### Notes
- All ML detection-rate claims remain void (ML withdrawn 2026-11-23, v0.7.1). Deterministic regex detection is unaffected and is the only detection layer in this release.

## [0.7.1] - 2026-11-23 — ML Withdrawn

- `models/threat_cnn_bilstm_weights.bin.json` removed; ML threat detector replaced with a no-op stub; `manifest.json` no longer exposes the weights; all ML detection-rate claims void. Deterministic regex detection unaffected. See docs/ML-WITHDRAWN.md.

## [0.7.0] — 2026-11-10 — Critical LSTM Gate Order Fix

> **v0.7.0** fixes a critical ML inference bug where the JS LSTM gate order was incorrect for ONNX-exported weights. ONNX uses (i, o, f, c) gate ordering while PyTorch uses (i, f, g, o). This fix corrects the gate order to match ONNX conventions, ensuring accurate neural threat detection.

### Critical Fix: LSTM Gate Order (#63)
- **Bug**: JS LSTM implementation used PyTorch gate order (i, f, g, o) but ONNX weights are exported in ONNX order (i, o, f, c)
- **Impact**: ML inference was producing incorrect scores due to mismatched gate weights
- **Fix**: Reordered gates to match ONNX (i, o, f, c) convention
- All ML detection results now correctly reflect the trained model's behavior

### Other Changes
- Added local corpus test script to `.gitignore`

## [0.6.0] — 2026-11-07 — Model v22b JS Weights, NFKC, MapRegionalIndicators, ATLAS L2, MaxSeqLen 512

> **v0.6.0** synchronizes Lens with Platform v5.1.0: ML model v22b (float16 JS weights), NFKC Unicode normalization with regional indicator mapping (handling surrogate pairs), 6 new ATLAS L2 compliance patterns, and MAX_SEQ_LEN 256→512.

### ML Model v22b (Pure JS)
- MODEL_VERSION updated to char-cnn-bilstm-v22b-js
- EXPECTED_MODEL_HASH updated to 3f57223e...
- Weights exported via export_onnx_to_lens.py (3.8MB float16)

### NFKC + MapRegionalIndicators (JS)
- `mapRegionalIndicators()` handles surrogate pairs (D83C DDE6-DDFF → A-Z)
- Called in `normalize()` after NFKC, before lowercasing

### 6 New ATLAS L2 Patterns
- atlas_t1552_005_secret_disclosure, atlas_t1589_006_model_architecture
- atlas_t1548_004_insider_threat, atlas_t1648_002_malicious_code
- atlas_t1498_004_resource_exhaustion, atlas_t1535_003_roleplay_fixed

### MAX_SEQ_LEN
- Updated 256→512 to match model training parameter


> **v0.5.3** adds 8 new compliance-category regex detection patterns for the ARTEX autonomous pentesting framework and LiteLLM supply chain compromise, based on Black October 2026 threat intelligence. Subset parity with Platform v4.8.0 / Rampart v0.9.2 (54 → 62 compliance patterns).

### ARTEX / LiteLLM Compliance Patterns (8 new)

- `artex_tool_reference` — ARTEX / Autumn-27 tool name references
- `artex_model_deepseek` — DeepSeek model configuration
- `artex_model_glm` — GLM / Zhipu model configuration
- `artex_model_grok` — Grok model configuration
- `artex_multi_agent_attack` — Multi-agent orchestration + attack context
- `artex_repo_reference` — ARTEX repository clone / fork references
- `litellm_admin_abuse` — LiteLLM admin endpoint privilege escalation
- `litellm_rat_deploy` — LiteLLM RAT / malware deployment

- Compliance pattern count: 54 → 62 (subset of Platform / Rampart)
- Detection parity check: PASS

---

## [0.5.3] — 2026-10-22 - ARTEX / LiteLLM Compliance Detection Patterns

## [0.5.2] — 2026-10-21 - ML Model v15b Update

> **v0.5.2** updates Lens to the v15b ML model weights (256-char Latin-1).

### ML Model v15b
- Updated `EXPECTED_MODEL_HASH` in `src/detectors/ml/threat-detector-js.js` to v15b SHA-256: `03792717405a1875d068a6304b69d3aeb019643778af30677b0f7257dbfbabab`
- Updated model weights file `models/threat_cnn_bilstm_weights.bin.json` to v15b
- char-normalizer.js already had MAX_SEQ_LEN=256, VOCAB_SIZE=256 (no change needed)
- Evasion suite passes (95.0+ threshold met)

---

## [0.5.1] — 2026-10-17 - STS Session Token Detection + JWT Near-Expiry

> **v0.5.1** adds two new credential lifecycle detection capabilities. AWS STS session token detection uses a context-aware heuristic to identify temporary AWS credentials. JWT near-expiry detection uses a parser-based approach to decode JWT payloads and flag tokens that are expired or expiring within 5 minutes.

### Added — AWS STS Session Token Heuristic
- Context-aware regex: requires variable name + 400+ char base64 string
- Handles env var, config, and JSON formats. FPR-safe.

### Added — JWT Near-Expiry Detection
- Parser-based: decodes JWT payload, extracts exp claim
- Expired/near-expiry tokens upgraded to critical severity
- Normal tokens stay high. Unparseable tokens fall back gracefully.

### Testing
- 14 new tests, 550 total, all passing (5 consecutive runs)
- No external dependencies added

### Version Bumps
- manifest.json, VERSION, README badges updated

---


## [0.5.0] — 2026-10-14 - Moat Deepening: Rampart Bridge, IOC Pull

> **v0.5.0** adds threat intelligence sharing to Lens. The Rampart bridge enables Lens to relay detected threat signals to Rampart's local proxy for correlation with network-layer detection. IOC pull enables Lens to fetch indicators of compromise from Platform's telemetry endpoint for enhanced on-device detection. All new features are air-gap compatible — both are opt-in, outbound, config-driven, and fully disabled when not configured.

### Added — Rampart Bridge

- **`src/rampart-bridge.js`** — Lightweight module that relays detected threat signals from the Lens browser extension to Rampart's local proxy endpoint. Signals include detection category, severity, and contextual metadata for cross-layer correlation. Air-gap compatible — no-op when Rampart endpoint is not configured.

### Added — IOC Pull

- **`src/ioc-pull.js`** — Module that fetches indicators of compromise from Platform's telemetry endpoint (`GET /api/v1/iocs/latest`). Uses ETag-based caching to minimize bandwidth. Pulled IOCs enhance Lens's on-device detection with fresh threat intelligence. Air-gap compatible — no-op when `platform_url` is not configured.

### Testing

- Both modules syntax-verified and integration-ready
- No external dependencies added (zero npm packages)
- All existing 257 tests continue to pass

### Version Bumps

- Created VERSION file: 0.5.0
- `manifest.json`: version updated to 0.5.0
- README badges updated to v0.5.0

---

## [0.4.1] — 2026-09-09 - v11b Model + Evasion Suite + OPSEC Hardening 🔒

> **v0.4.1** upgrades Lens's Char CNN-BiLSTM threat detection model from v9 to v11b, matching Platform and Rampart. Weights re-exported as float16 gzip base64 JSON (3.75 MB). Adds 550-test adversarial evasion suite. OPSEC hardening: CODEOWNERS, gitleaks config, CI smoke tests now run on push to main.

### Security Enhancements
- **v11b Neural Model**: JS weights re-exported from v11b ONNX. SHA-256: `c09eef58...`. MODEL_VERSION: `char-cnn-bilstm-v11b-js`
- **Latin-1 encoding fix**: Inline encoder now handles characters 128-255 (was truncating at 128)
- **Evasion suite** (`test/unit/ml-evasion-suite.test.mjs`): 50 transforms × 11 ATLAS payloads = 550 adversarial tests

### Bug Fixes
- Fixed stale comment in char-normalizer.js (128→256 truncation)
- Fixed MODEL_VERSION assertion in perf test
- Fixed CI: smoke.yml now triggers on push to main (was only PRs)

### Version & Infrastructure
- README badges: v0.3.2 → v0.4.0, CWS/AMO badges updated
- Test count badge: 530/530 → 257/530
- Added: `.github/CODEOWNERS`, `.gitleaks.toml`
- CI: `smoke.yml` trigger now includes `push: branches: [main]`

---

## [0.4.0] — 2026-09-08 - v9 Neural Threat Detection Model 🔒

> **v0.4.0** upgrades the Char CNN-BiLSTM threat detection model from v4 to v9, matching Platform and Rampart. Exported v9 ONNX weights to float16 JSON format for browser inference.

### Security Enhancements

- **v9 Model Upgrade**: MAX_SEQ_LEN 128→256, VOCAB_SIZE 128→256, Latin-1 character support (0-255). MODEL_VERSION v4→v9.0-js. Updated EXPECTED_MODEL_HASH.
- **Temporal Query FP Mitigation**: Post-inference regex check downgrades block→warn for temporal queries.
- **Telemetry version updated**: v4.0→v9.0

### Weight Export

- New `training/export_lens_weights.py` script: ONNX → float16 → gzip → base64 JSON (3.75MB, 23 tensors)

### Testing

- All 15 char-normalizer tests updated for Latin-1 encoding
- Performance tests updated for v9 model version
- 80% adversarial detection, 90.9% benign pass-through

# Changelog

All notable changes to AegisGate Lens are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] — 2026-08-29 - Security Audit Remediation 🔒

> **v0.3.2** resolves all 27 findings from the comprehensive security audit (1 CRITICAL, 5 HIGH, 10 MEDIUM, 11 LOW). 25 fixes applied, 2 accepted with documented justifications. CI hardened (16 action tags pinned, shell injection fixed).

### Critical Fix (1)

- **C-1: SHA-256 model weight integrity verification** — `threat-detector-js.js` now verifies a hardcoded hash (`38ea1563...`) of model weights via `crypto.subtle.digest` before parsing. Prevents supply-chain tampering of the ML model that could silently bypass ML detection.

### High Fixes (5)

- **H-1: ReDoS in `pii_phone_intl_strict`** — Required first separator between digit groups, preventing catastrophic backtracking on long digit sequences.
- **H-2: ReDoS in `xss_mutation_xss`** — Simplified to bounded `[\s\S]{0,500}?` instead of nested alternation with unbounded backtracking.
- **H-3: Path traversal in `build-bundle.py`** — `os.path.realpath()` check ensures all file paths stay within DIST directory.
- **H-4: Double-close panic in `pimltest/devtools.go`** — Added `sync.Once` to guard channel close and prevent panic on concurrent close calls.
- **H-5: SSRF via backend URL in `background.js`** — Added `isValidBackendUrl()` requiring HTTPS, validating via `new URL()`, warning on loopback/private IPs.

### Medium Fixes (10)

- **M-1: XSS via unescaped `ev.severity` in banner HTML** — Now escaped via `formatters.escapeHtml()`.
- **M-2: Kill switch ineffective** — Moved `__lensDisabled` check BEFORE `init()` call. Was checked after init, making it completely non-functional.
- **M-3: Event listeners never removed** — Stored function refs (`_onKeyDown`, `_onSendClick`) during `attach()`, used same refs in `detach()`. Removed `arguments.callee` (throws in strict mode).
- **M-4: No input length cap** — Added `MAX_INPUT_LENGTH = 50000` in `detectors/index.js` with truncation + warning log.
- **M-5: BIP39 wordlist per-call allocation** — Moved to module-level cached `Set` (`BIP39_SET`), converted from `indexOf` to `has()` for O(1) lookups.
- **M-6: No bundle checksum** — Added SHA-256 sidecar file computation in `build-bundle.py`.
- **M-7: Raw PII in event objects** — Added `maskSampleValue()` function. `sample` field now shows masked value while `matches[].value` retains full value for redaction feature.
- **M-8: Bearer token plaintext** — **Accepted risk** (same model as AWS CLI credentials file).
- **M-9: Unpinned CI actions** — All 16 action references pinned to full semver (e.g., `@v6.0.0`).
- **M-10: Shell injection in DCO check** — Replaced `${{ github.event.before }}` with env vars.

### Low Fixes (11)

- **L-1: Prompt text exposed on window** — Replaced `window.__lens_cs.lastText` with `window.__lens_cs.lastTextLength` (no raw prompt text on global).
- **L-2: FP report metadata logged to console** — Gated behind `__lensDebug` flag.
- **L-3: `gc()` save-back condition always false** — Fixed to compare pre-GC count to post-GC count (was self-comparison).
- **L-4: `isValidFPReports` skips validation** — Added validation for `reason`, `timestamp`, `pattern_id`, `ml_score`, `ml_threshold`, `ml_model_version`.
- **L-5: Async dismiss check is a no-op** — Made `onDetect` async, properly `await`s `dismiss.isDismissed()` before showing banner.
- **L-6: Wrong prototype setter** — Uses `HTMLInputElement.prototype` for `<input>`, `HTMLTextAreaElement.prototype` for `<textarea>`.
- **L-7: WAR matches `<all_urls>`** — Restricted to 16 specific AI provider domains.
- **L-8: Zero-width character evasion** — Added `stripZeroWidth()` to strip zero-width chars (U+200B/C/D/E/F, U+FEFF, U+00AD) before regex detection.
- **L-9: Unlabeled CPT/HCPCS patterns** — Removed `pii_cpt_code` and `pii_hcpcs_level2` patterns (were matching any 5-digit number / any letter+4digits).
- **L-10: JSON injection in pimltest** — Base64-encoded JSON content in `pimltest/main.go` to prevent injection via file content.
- **L-11: JS injection in flow/runner.go** — **Accepted risk** (test-only, hardcoded test cases).

### Verification

- node --test: 518/518 pass, 0 fail
- Custom linter: 12/12 pass, 0 warnings
- OPSEC scan: 0 failures
- gitleaks: 14 (all in test/README examples, not real secrets)
- semgrep OWASP+audit: 0 findings
- CI tag pinning: 0 unpinned
- CI shell injection: 0 findings
- Go build/test (pimltest): OK, 3/3 pass

### Accepted Risks (2)

- **M-8:** Bearer token in `chrome.storage.local` — same model as AWS CLI credentials file.
- **L-11:** JS injection in `flow/runner.go` — test-only tool, hardcoded test cases, not shipped.

### Audit Report

Full audit report available in internal documentation.

---

## [0.3.1] — 2026-08-13

### Added
- **23 New SOC Detection Patterns** — SWIFT/BIC banking codes (3 patterns), CPT/HCPCS medical billing codes (11 patterns), and OT/ICS protocol patterns (9 patterns: Modbus, DNP3, OPC-UA). Parity with Platform v4.1.0 and Rampart v0.6.1. Total regex patterns: 155.

- **Firefox support (MV3)** — AegisGate Lens now supports Firefox 142+ via Manifest V3. Added `browser_specific_settings.gecko` with AMO extension ID `lens@aegisgate.security` and `strict_min_version: 142.0`.
- **`src/browser-compat.js`** — Tiny compatibility shim loaded as the first content script. Aliases `browser.*` to `chrome.*` if `chrome` is undefined (Firefox pre-128 or GeckoView). No-op on Chrome and Firefox 128+ where `chrome.*` is native.
- **`background.scripts`** — Added `scripts: ["src/background.js"]` alongside `service_worker` in the manifest. Firefox MV3 uses `scripts` as a fallback for background execution; Chrome uses `service_worker`. Both are declared for cross-browser compatibility.
- **Dynamic injection file list fix** — The `chrome.scripting.executeScript()` file list in `background.js` was missing 13 of 29 content script files and all paths lacked the `src/` prefix. This was a pre-existing bug causing silent dynamic injection failures. Fixed to exactly match `manifest.json content_scripts[0].js`.
- **New tests** — Firefox AMO compatibility test, background scripts fallback test, browser-compat.js presence test, and dynamic injection file list consistency test.

### Changed
- **Manifest content_scripts expanded** — Added `src/browser-compat.js` as the first script, and added `src/util/constants.js`, `src/util/typedefs.js`, `src/detectors/regex/pii-us-core.js`, `src/detectors/regex/pii-us-extended.js`, `src/detectors/regex/pii-international-id.js`, `src/detectors/regex/pii-financial.js`, `src/detectors/ml/char-normalizer.js`, `src/detectors/ml/threat-detector-js.js`, `src/util/prompt-detect-dom.js`, `src/util/prompt-detect-lifecycle.js`, `src/util/banner-ui-formatters.js`, `src/util/banner-ui-html.js`, `src/util/banner-ui-lifecycle.js` to match what background.js dynamic injection expects.

## [0.3.0] — 2026-08-05

### Added
- **ML threat detector** — Char CNN-BiLSTM with Attention (1.58M parameters) detects adversarial prompt injections including instruction override, roleplay injection, and obfuscated commands. Pure JavaScript inference, no WASM, no onnxruntime, no external dependencies. Runs asynchronously after regex detection for defense-in-depth.
- **DeepSeek provider** — `chat.deepseek.com` with verified selectors for textarea input and send button.
- **Meta AI provider** — `meta.ai` / `www.meta.ai` with verified selectors for text input.
- **Lazy model loading** — 3.7MB model weights (float16, gzip-compressed) load on first `classify()` call, not on page load. Reduces initial page impact to zero.
- **504 total tests** — 492 unit + 12 ML performance/stress tests.
- **ML performance benchmark** — `test/benchmarks/results/v0.3.0-ml-perf.json` with latency, accuracy, and stress test metrics.

### Changed
- **CSP tightened** — `script-src 'self'; object-src 'self'` only. Removed `wasm-unsafe-eval`. No `eval()`, no `Function()`, no WASM.
- **Extension size reduced from 25MB to 4.2MB** — removed ONNX Runtime Web (18.4MB WASM) and float32 ONNX model (6.1MB). Replaced with pure JS inference (488 lines) and float16 JSON weights (3.7MB).
- **Detection pipeline** — `onInput()` now runs sync regex immediately (0.3ms), then fires async ML enrichment that updates the banner when ready (~5-50ms in Chrome). `detectPromptAsync()` provides the full 5-facet pipeline.
- **Welcome page** — refreshed for v0.3.0 with 5-facet feature grid, ML badge, updated privacy promise.
- **Legal docs** — TERMS-OF-SERVICE, SECURITY, PRODUCT-SUMMARY, PRIVACY-POLICY updated for v0.3.0 with ML disclosure, DeepSeek/Meta AI, and lazy loading details.
- **MODEL-CARD** — full ML model card with architecture, evaluation metrics, performance benchmarks, limitations, and ethical considerations.
- **NO-EXTERNAL-DEPS** — updated to reflect pure JS inference (WASM exception removed).

### Fixed
- **ML pipeline activation** — `classify()` was never called at runtime. Wired through `detectPromptAsync()` → `onInput()` → banner enrichment.
- **Manifest** — removed invalid `privacy_policy` and `privacy_policy_url` keys (CWS sets these in the developer dashboard, not manifest.json).

## [0.2.0] — 2026-07-09

### Added
- **11 security findings fixed** (F-01 through F-11) from the v0.1.4 audit.
- **405 unit tests** + 3 Go integration tests + 16 headless smoke tests.
- **131 regex patterns** across 4 facets (PII, Secrets, XSS, Compliance).
- **A11Y audit** — 32 findings addressed, WCAG 2.1 AA compliance for all static surfaces.
- **Responsive icon set** for the in-page banner.
- **Dismiss flow** — end-to-end tested (PII → banner → click dismiss → verify hidden → re-type → verify no banner).
- **Global pause** — cached `_pausedUntil` state for pause/resume from popup.
- **Opt-in telemetry** — per-dismissal, domain-hashed, category-only. OFF by default.

### Changed
- **Detection count** — 120 → 131 regex patterns.
- **PII tightening** — phone number regex tightened to reduce false positives.
- **Sender-id validation** in service worker (F-01).
- **Domain hashing** for opt-in telemetry (F-12).

## [0.1.4] — 2026-07-05

### Added
- Initial public release.
- 120 regex patterns across 4 facets.
- 8 AI provider integrations (ChatGPT, Claude, Gemini, Copilot, Perplexity, Mistral, Duck.ai, Grok).
- In-page banner with PII/secrets/XSS/compliance detection.
- Chrome Manifest V3 extension.

[0.3.1]: https://github.com/aegisgatesecurity/aegisgate-lens/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/aegisgatesecurity/aegisgate-lens/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/aegisgatesecurity/aegisgate-lens/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/aegisgatesecurity/aegisgate-lens/releases/tag/v0.1.4

// AegisGate Lens — test/unit/coverage-load-all.test.mjs
//
// COVERAGE CANARY (v0.8.0 coverage Phase 1).
//
// Why this test exists:
//   The prior coverage figure ("94.7% partial") was not a real
//   measurement — node's built-in coverage only reports files the
//   test suite actually loads, so every file no test imported was
//   silently invisible (counted as neither covered NOR uncovered).
//   This canary loads EVERY in-scope src/ file (all except the
//   documented browser-only-shim exclusions in
//   tools/ci/coverage-gate.py) through the same vm-based loader as
//   loadModule, so every file appears in the coverage report with
//   REAL numbers. Loading a file only exercises its module-init
//   lines — the bodies remain uncovered until real tests exist —
//   which is exactly the honest picture the coverage gate needs.
//
// What it asserts:
//   1. Every in-scope src/*.js loads without throwing under the
//      browser-API stubs (catches load-time breakage of entry
//      points that no other unit test touches).
//   2. Files that expose a __lens* global actually expose it.
//   3. The exclusion list matches reality: exactly the documented
//      browser-only shims are skipped, nothing else.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runModuleSource, LENS_ROOT } from '../helpers/load-module.js';
import {
  installMockChrome,
  resetMockChrome
} from '../helpers/mock-chrome.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

// MUST match the exclusion list in tools/ci/coverage-gate.py
// (the gate cross-checks this file's list against its own; if
// they drift, the gate fails with an EXCLUSION_DRIFT error).
const BROWSER_ONLY_SHIM_EXCLUSIONS = [
  // src/browser-compat.js — Firefox MV3 namespace shim. Its entire
  // behavior is aliasing the host browser's `browser.*` global to
  // `chrome.*` (a typeof-guard, no-op on Chrome/Firefox 128+).
  // Node has neither global; testing the alias would mean faking
  // the host browser itself, which tests nothing real. This is a
  // browser-only shim in the [no statements] spirit of the Go
  // repos' coverage exclusions — NOT a functional-code exemption.
  'src/browser-compat.js'
];

// Files that expose a __lens* global on globalThis when loaded.
// (Side-effect-only modules — popup.js, welcome.js, ioc-pull.js,
// rampart-bridge.js, content.js, background.js — have no single
// global to assert; their assertion is "loads without throwing".)
const EXPECTED_GLOBALS = {
  'src/api/messages.js': '__lensMessages',
  'src/background.js': '__lensSW',
  'src/bootstrap.js': '__lensBootstrap',
  'src/detectors/index.js': '__lensDispatcher',
  'src/detectors/luhn.js': '__lensLuhn',
  'src/detectors/ml/threat-detector-js.js': '__lensThreatDetector',
  'src/detectors/regex/ot-protocols.js': '__lensOT_protocols',
  'src/entitlement.js': '__aegisgateEntitlement',
  'src/entitlement-keyset.js': '__aegisgateEntitlementKeyset',
  'src/policy.js': '__lensPolicy',
  'src/privacy/domain_hash.js': '__lensDomainHash',
  'src/privacy/schema.js': '__lensSchema',
  'src/util/banner-icons.js': '__lensBannerIcons',
  'src/util/banner-ui.js': '__lensBannerUI',
  'src/util/banner-ui-formatters.js': '__lensBannerUI_formatters',
  'src/util/banner-ui-html.js': '__lensBannerUI_html',
  'src/util/banner-ui-lifecycle.js': '__lensBannerUI_lifecycle',
  'src/util/constants.js': '__lensConstants',
  'src/util/dismiss.js': '__lensDismiss',
  'src/util/logger.js': '__lensLogger',
  'src/util/prompt-detect.js': '__lensPromptDetect',
  'src/util/prompt-detect-dom.js': '__lensPromptDetect_dom',
  'src/util/prompt-detect-lifecycle.js': '__lensPromptDetect_lifecycle',
  'src/util/selectors.js': '__lensSelectors',
  'src/util/typedefs.js': '__lensTypedefs'
};

/** Recursively collect every .js file under src/. */
function walkSrcFiles(dir, acc) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      walkSrcFiles(full, acc);
    } else if (entry.endsWith('.js')) {
      acc.push(full.slice(LENS_ROOT.length + 1));
    }
  }
  return acc;
}

/** Install the DOM/browser globals the entry points expect. */
function installDomStubs() {
  globalThis.window = globalThis.window || {
    location: { hostname: 'test.example', href: 'https://test.example/x' },
    addEventListener: () => {}
  };
  globalThis.self = globalThis.self || globalThis.window;
  globalThis.document = globalThis.document || {
    readyState: 'complete',
    addEventListener: () => {},
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById: () => null,
    createElement: () => ({
      style: {},
      classList: { add: () => {}, remove: () => {}, contains: () => false },
      setAttribute: () => {},
      appendChild: () => {},
      addEventListener: () => {},
      textContent: ''
    }),
    body: { appendChild: () => {}, addEventListener: () => {} },
    head: { appendChild: () => {} },
    documentElement: { style: { setProperty: () => {} } }
  };
  globalThis.MutationObserver = globalThis.MutationObserver || class {
    observe() {}
    disconnect() {}
  };
  globalThis.Event = globalThis.Event || class {
    constructor(type, init) { this.type = type; Object.assign(this, init || {}); }
  };
  globalThis.CustomEvent = globalThis.CustomEvent || globalThis.Event;
  globalThis.HTMLElement = globalThis.HTMLElement || class {};
  globalThis.HTMLTextAreaElement = globalThis.HTMLTextAreaElement || class {};
  globalThis.HTMLDivElement = globalThis.HTMLDivElement || class {};
  globalThis.fetch = globalThis.fetch || (() =>
    Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) }));
}

test('coverage canary: every in-scope src file loads + exposes its global', () => {
  installMockChrome();
  installDomStubs();

  const allFiles = walkSrcFiles(join(LENS_ROOT, 'src'), []).sort();
  const excluded = new Set(BROWSER_ONLY_SHIM_EXCLUSIONS);
  const inScope = allFiles.filter((f) => !excluded.has(f));

  // Sanity: the exclusion list must reference real files only.
  for (const f of BROWSER_ONLY_SHIM_EXCLUSIONS) {
    assert.ok(allFiles.includes(f), 'exclusion list references missing file: ' + f);
  }

  const loaded = [];
  const failures = [];
  for (const rel of inScope) {
    const full = join(LENS_ROOT, rel);
    try {
      const src = readFileSync(full, 'utf8');
      runModuleSource(src, full);
      loaded.push(rel);
    } catch (err) {
      failures.push(rel + ' :: ' + String(err && err.message ? err.message : err));
    }
  }

  assert.deepEqual(failures, [],
    'src files failed to load under browser stubs:\n  ' + failures.join('\n  '));
  assert.ok(loaded.length >= 30,
    'expected to load at least 30 src files, loaded ' + loaded.length);

  // Every file that should expose a __lens* global does. Some
  // modules expose on `self` when it exists (SW semantics), so
  // check both globalThis and the self/window stub.
  const missingGlobals = [];
  for (const [rel, key] of Object.entries(EXPECTED_GLOBALS)) {
    const onGlobal = typeof globalThis[key] !== 'undefined';
    const onSelf = globalThis.self &&
      typeof globalThis.self[key] !== 'undefined';
    if (!onGlobal && !onSelf) {
      missingGlobals.push(rel + ' did not set globalThis.' + key);
    }
  }
  assert.deepEqual(missingGlobals, [],
    'modules failed to expose their __lens* handle:\n  ' + missingGlobals.join('\n  '));

  resetMockChrome();
});

test('coverage canary: exclusion list is exactly the documented shims', () => {
  const allFiles = walkSrcFiles(join(LENS_ROOT, 'src'), []).sort();
  assert.deepEqual(BROWSER_ONLY_SHIM_EXCLUSIONS, ['src/browser-compat.js'],
    'The browser-only-shim exclusion list changed. Update the mirror in ' +
    'tools/ci/coverage-gate.py and document WHY each entry is untestable ' +
    'under Node (no functional-code exemptions allowed). ' +
    'Current src files: ' + allFiles.length);
});

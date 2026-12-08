// AegisGate Lens — test/unit/welcome-bootstrap.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): welcome.js (the first-install
// page controller) and bootstrap.js (the load-order contract) against
// the shared mock-dom stub. welcome.js is exercised end-to-end: the
// DOMContentLoaded handler binds the real buttons, clicking them
// persists the canonical opt-in shape, and the welcome tab closes.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource, resetGlobals } from '../helpers/load-module.js';
import { resetMockChrome } from '../helpers/mock-chrome.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const WELCOME_BODY = `
  <div><span id="lens-version-tag">?</span></div>
  <button id="opt-in">Opt in</button>
  <button id="dismiss">Dismiss</button>
`;

const WELCOME_SRC = readFileSync(join(LENS_ROOT, 'src/welcome/welcome.js'), 'utf8');
const BOOTSTRAP_SRC = readFileSync(join(LENS_ROOT, 'src/bootstrap.js'), 'utf8');

/**
 * Fresh welcome page.
 * opts.getManifest / opts.manifestThrow / opts.noRuntime /
 * opts.noStorage / opts.storageSeed / opts.noTabsGetCurrent
 */
function freshWelcome(opts) {
  opts = opts || {};
  resetGlobals();
  const chrome = resetMockChrome();
  if (opts.storageSeed) Object.assign(chrome.storage.local._data, opts.storageSeed);
  if (opts.noStorage) delete chrome.storage;
  if (opts.noRuntime) delete chrome.runtime;
  else if (opts.manifestThrow) chrome.runtime.getManifest = () => { throw new Error('m'); };
  else if (opts.getManifest) chrome.runtime.getManifest = opts.getManifest;
  if (opts.noTabsGetCurrent) delete chrome.tabs.getCurrent;
  const dom = installMockDom({
    hostname: 'chatgpt.com',
    readyState: opts.readyState || 'loading',
    bodyHTML: WELCOME_BODY
  });
  const logs = { info: [], warn: [], error: [] };
  globalThis.__lensLogger = {
    info: (m) => logs.info.push(m),
    warn: (m) => logs.warn.push(m),
    error: (m) => logs.error.push(String(m))
  };
  const removed = [];
  chrome.tabs.getCurrent = (cb) => cb({ id: 42 });
  chrome.tabs.remove = (id, cb) => { removed.push(id); if (cb) cb(); };
  runModuleSource(WELCOME_SRC, join(LENS_ROOT, 'src/welcome/welcome.js'));
  if (dom.document.readyState === 'loading') dom.document._fireDOMContentLoaded();
  return {
    chrome, dom, logs, removed,
    el: (id) => dom.document.getElementById(id),
    versionTag: () => dom.document.getElementById('lens-version-tag').textContent
  };
}

// ----------------------------------------------------------------------
// welcome.js
// ----------------------------------------------------------------------

test('welcome: version tag mapped from the manifest semver', async () => {
  const p = freshWelcome({ getManifest: () => ({ version: '0.3.0' }) });
  assert.equal(p.versionTag(), 'v0.3.0');
  const q = freshWelcome({ getManifest: () => ({ version: '9.9.9' }) });
  assert.equal(q.versionTag(), 'v9.9.9');
  // Manifest read error → fallback
  const r = freshWelcome({ manifestThrow: true });
  assert.equal(r.versionTag(), 'v0.1.4');
  // No chrome at all → fallback
  const s = freshWelcome({ noRuntime: true, noStorage: true });
  assert.equal(s.versionTag(), 'v0.1.4');
});

test('welcome: opt-in persists the canonical shape and closes the tab', async () => {
  const p = freshWelcome({ getManifest: () => ({ version: '0.3.0' }) });
  await sleep(10);
  p.el('opt-in').click();
  await sleep(10);
  const stored = p.chrome.storage.local._data['aegisgate_lens_opt_in'];
  assert.ok(stored, 'persisted under the canonical key');
  assert.equal(stored.enabled, true);
  assert.equal(typeof stored.last_changed_at, 'number');
  assert.equal(stored.lens_version, 'v0.3.0');
  // The tab was closed via chrome.tabs.remove
  assert.deepEqual(p.removed, [42]);
  assert.ok(p.logs.info.some((m) => m.includes('opted in')));
  assert.equal(p.dom.window._closed, true, 'window.close fallback also ran');
});

test('welcome: dismiss persists detect-only mode and closes', async () => {
  const p = freshWelcome();
  await sleep(10);
  p.el('dismiss').click();
  await sleep(10);
  const stored = p.chrome.storage.local._data['aegisgate_lens_opt_in'];
  assert.equal(stored.enabled, false);
  assert.deepEqual(p.removed, [42]);
  assert.ok(p.logs.info.some((m) => m.includes('dismissed opt-in')));
});

test('welcome: storage failure still closes the tab (user can re-opt via popup)', async () => {
  const p = freshWelcome({ noStorage: true });
  await sleep(10);
  p.el('opt-in').click();
  await sleep(10);
  assert.ok(p.logs.error.some((m) => m.includes('failed to persist')),
    'persistence failure logged: ' + JSON.stringify(p.logs.error));
  assert.deepEqual(p.removed, [42], 'tab closed even on failure');
});

test('welcome: no chrome.tabs.getCurrent → window.close() fallback', async () => {
  const p = freshWelcome({ noTabsGetCurrent: true });
  await sleep(10);
  // Patch getCurrent away AFTER load (the click handler re-reads chrome)
  delete p.chrome.tabs.getCurrent;
  p.el('dismiss').click();
  await sleep(10);
  assert.equal(p.dom.window._closed, true);
  assert.deepEqual(p.removed, [], 'tabs.remove not called');
});

test('welcome: getCurrent callback without a tab falls back to window.close', async () => {
  const p = freshWelcome();
  p.chrome.tabs.getCurrent = (cb) => cb(null);
  await sleep(10);
  p.el('dismiss').click();
  await sleep(10);
  assert.equal(p.dom.window._closed, true);
  assert.deepEqual(p.removed, []);
});

test('welcome: missing buttons do not break the page controller', async () => {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'x', readyState: 'loading', bodyHTML: '<div>no buttons</div>' });
  runModuleSource(WELCOME_SRC, join(LENS_ROOT, 'src/welcome/welcome.js'));
  dom.document._fireDOMContentLoaded();
  await sleep(10);
  assert.ok(dom.document.getElementById('lens-version-tag') === null);
});

// ----------------------------------------------------------------------
// bootstrap.js
// ----------------------------------------------------------------------

test('bootstrap: MODULE_REGISTRY is the documented 19-entry contract', () => {
  resetGlobals();
  const dom = installMockDom({});
  runModuleSource(BOOTSTRAP_SRC, join(LENS_ROOT, 'src/bootstrap.js'));
  const boot = globalThis.__lensBootstrap;
  assert.equal(boot.version, '0.3.0');
  assert.equal(boot.MODULE_REGISTRY.length, 19);
  // Every entry has the full descriptor shape
  for (const m of boot.MODULE_REGISTRY) {
    assert.ok(m.name && m.file && Array.isArray(m.dependsOn) && m.summary,
      'complete registry entry: ' + m.name);
  }
  // Spot-check the dependency edges
  const byName = Object.fromEntries(boot.MODULE_REGISTRY.map((m) => [m.name, m]));
  assert.ok(byName.__lensPII.dependsOn.includes('__lensLuhn'));
  assert.ok(byName.__lensPromptDetect.dependsOn.includes('__lensDispatcher'));
  assert.ok(byName.__lensContent.dependsOn.includes('__lensBannerUI'));
});

test('bootstrap: verify() topologically orders the registry', () => {
  resetGlobals();
  const dom = installMockDom({});
  runModuleSource(BOOTSTRAP_SRC, join(LENS_ROOT, 'src/bootstrap.js'));
  const boot = globalThis.__lensBootstrap;
  const report = boot.verify();
  assert.equal(report.ok, true);
  assert.deepEqual(report.missing, []);
  assert.equal(report.cycle, false);
  assert.equal(report.loadOrder.length, 19);
  // In the topological order, every dependency precedes its dependent
  const pos = new Map(report.loadOrder.map((n, i) => [n, i]));
  for (const m of boot.MODULE_REGISTRY) {
    for (const dep of m.dependsOn) {
      assert.ok(pos.get(dep) < pos.get(m.name),
        dep + ' must load before ' + m.name);
    }
  }
});

test('bootstrap: whenReady fires immediately when the global exists', () => {
  resetGlobals();
  const dom = installMockDom({});
  runModuleSource(BOOTSTRAP_SRC, join(LENS_ROOT, 'src/bootstrap.js'));
  const boot = globalThis.__lensBootstrap;
  let called = 0;
  boot.whenReady('__lensBootstrap', () => called++);
  assert.equal(called, 1);
});

test('bootstrap: whenReady retries until the global appears', async () => {
  resetGlobals();
  const dom = installMockDom({});
  runModuleSource(BOOTSTRAP_SRC, join(LENS_ROOT, 'src/bootstrap.js'));
  const boot = globalThis.__lensBootstrap;
  let called = 0;
  boot.whenReady('__lensLateModule', () => called++, 1000);
  assert.equal(called, 0);
  globalThis.__lensLateModule = { ready: true };
  await sleep(60);
  assert.equal(called, 1);
  delete globalThis.__lensLateModule;
});

test('bootstrap: whenReady timeout logs an error via __lensLogger', async () => {
  resetGlobals();
  const dom = installMockDom({});
  runModuleSource(BOOTSTRAP_SRC, join(LENS_ROOT, 'src/bootstrap.js'));
  const boot = globalThis.__lensBootstrap;
  const errors = [];
  globalThis.__lensLogger = { error: (m) => errors.push(m) };
  let called = 0;
  boot.whenReady('__lensNeverArrives', () => called++, 30);
  await sleep(150);
  assert.equal(called, 0, 'callback never fired');
  assert.ok(errors.some((m) => m.includes('timed out waiting for __lensNeverArrives')),
    'timeout logged: ' + JSON.stringify(errors));
});

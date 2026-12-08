// AegisGate Lens — test/unit/popup-dom.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): popup.js against the shared
// mock-dom stub (test/helpers/mock-dom.js). These tests drive the
// popup IIFE end-to-end: real elements with ids, real change/click
// dispatch, real storage round-trips through mock-chrome, and the
// SW-message / storage-fallback / timeout race in readOptIn().
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource } from '../helpers/load-module.js';
import {
  installMockChrome,
  resetMockChrome
} from '../helpers/mock-chrome.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const POPUP_SRC = readFileSync(join(LENS_ROOT, 'src/popup/popup.js'), 'utf8');

// Every id popup.js looks up. All present in popup.html.
const POPUP_BODY_HTML = `
  <div id="status"><span id="status-value">?</span></div>
  <div id="telemetry"><span id="telemetry-value">?</span></div>
  <div id="version"><span id="version-value">?</span></div>
  <div id="upgrade-banner" class="hidden"></div>
  <div id="pause"><span id="pause-value">?</span></div>
  <input type="checkbox" id="show-indicator-toggle" />
  <button id="pause-1h">1h</button>
  <button id="pause-1d">1d</button>
  <div id="business" hidden="hidden"></div>
  <button id="export-audit">export</button>
`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Fresh popup environment: new chrome mock, new DOM, popup.js loaded.
 * Returns handles for assertions.
 */
function freshPopup(opts) {
  opts = opts || {};
  const chrome = resetMockChrome();
  // Seed storage BEFORE loading popup.js: the initial readShowIndicator /
  // readPausedUntil calls run synchronously at module load, and
  // MockStorage.get snapshots values at call time.
  if (opts.storage) Object.assign(chrome.storage.local._data, opts.storage);
  const dom = installMockDom({
    hostname: 'chat.openai.com',
    readyState: opts.readyState || 'complete',
    bodyHTML: POPUP_BODY_HTML
  });
  chrome.runtime.getManifest = () =>
    opts.manifestThrow ? (() => { throw new Error('boom'); })()
      : (opts.manifest || { version: '0.3.0' });
  if (opts.sendMessage) chrome.runtime.sendMessage = opts.sendMessage;
  if (opts.noRuntime) delete chrome.runtime;
  if (opts.noStorage) delete chrome.storage;
  runModuleSource(POPUP_SRC, join(LENS_ROOT, 'src/popup/popup.js'));
  if (opts.readyState === 'loading') dom.document._fireDOMContentLoaded();
  return {
    chrome, dom,
    el: (id) => dom.document.getElementById(id),
    statusValue: () => dom.document.getElementById('status-value').textContent,
    telemetryValue: () => dom.document.getElementById('telemetry-value').textContent,
    versionValue: () => dom.document.getElementById('version-value').textContent
  };
}

// ----------------------------------------------------------------------

test('popup: happy path — SW reports opt-in enabled', async () => {
  const p = freshPopup({
    sendMessage: (msg, cb) => {
      assert.equal(msg.type, 'GET_OPT_IN_STATE');
      assert.equal(msg.version, '0.1.1');
      cb({
        type: 'OPT_IN_STATE',
        payload: {
          opted_in: true, enabled: true,
          last_changed_at: 123, lens_version: '0.3.0'
        }
      });
    }
  });
  await sleep(20);
  assert.equal(p.statusValue(), 'Active');
  assert.equal(p.telemetryValue(), 'Opted in');
  assert.equal(p.versionValue(), '0.3.0');
  // Upgrade banner revealed for every Lens user
  assert.ok(!p.el('upgrade-banner').classList.contains('hidden'));
  // Opted in: the status row does NOT get the .off class
  assert.ok(!p.el('status').classList.contains('off'));
});

test('popup: SW reports disabled — Detect-only + .off class', async () => {
  const p = freshPopup({
    sendMessage: (msg, cb) => cb({
      type: 'OPT_IN_STATE',
      payload: { enabled: false, last_changed_at: null, lens_version: null }
    })
  });
  await sleep(20);
  assert.equal(p.statusValue(), 'Detect-only');
  assert.equal(p.telemetryValue(), 'Off (opt-in available)');
  assert.ok(p.el('status').classList.contains('off'));
});

test('popup: SW non-object response and wrong type both fall to defaults', async () => {
  for (const resp of [undefined, { type: 'NOPE', payload: {} }, { type: 'OPT_IN_STATE' }]) {
    const p = freshPopup({ sendMessage: (m, cb) => cb(resp) });
    await sleep(20);
    assert.equal(p.statusValue(), resp === undefined ? 'Detect-only' : 'Detect-only');
  }
});

test('popup: SW lastError → falls back to direct storage read (object shape)', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => {
      p.chrome.runtime.lastError = { message: 'SW asleep' };
      cb(undefined);
    }
  });
  p.chrome.storage.local._data['aegisgate_lens_opt_in'] = {
    enabled: true, last_changed_at: 5, lens_version: '0.3.0'
  };
  await sleep(30);
  assert.equal(p.statusValue(), 'Active');
});

test('popup: storage fallback — bare boolean (v0.1.0-beta shape) = enabled', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => {
      p.chrome.runtime.lastError = { message: 'no SW' };
      cb(undefined);
    }
  });
  p.chrome.storage.local._data['aegisgate_lens_opt_in'] = true;
  await sleep(30);
  assert.equal(p.statusValue(), 'Active');
});

test('popup: storage fallback — unknown-shape value = disabled', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => {
      p.chrome.runtime.lastError = { message: 'no SW' };
      cb(undefined);
    }
  });
  p.chrome.storage.local._data['aegisgate_lens_opt_in'] = 'weird-string';
  await sleep(30);
  assert.equal(p.statusValue(), 'Detect-only');
});

test('popup: no chrome at all → Error state, UI still usable', async () => {
  const p = freshPopup({ noRuntime: true, noStorage: true });
  await sleep(40);
  assert.equal(p.statusValue(), 'Error');
  assert.equal(p.telemetryValue(), 'Storage unavailable');
});

test('popup: timeout path — SW never answers within 500ms, storage answers', async () => {
  const p = freshPopup({
    // Swallow the first (SW message) callback; answer only when the
    // popup re-reads storage after the belt-and-suspenders timeout.
    sendMessage: () => { /* never calls back */ }
  });
  p.chrome.storage.local._data['aegisgate_lens_opt_in'] = {
    enabled: true, last_changed_at: 1, lens_version: null
  };
  await sleep(600);
  assert.equal(p.statusValue(), 'Active');
});

test('popup: version from manifest, and manifest read error', async () => {
  const p1 = freshPopup({ manifest: { version: '0.5.3' } });
  await sleep(10);
  assert.equal(p1.versionValue(), '0.5.3');

  const p2 = freshPopup({ manifestThrow: true });
  await sleep(10);
  assert.equal(p2.versionValue(), 'error reading manifest');

  // No chrome.runtime.getManifest → 'unknown'
  const p3 = freshPopup({ noRuntime: true });
  await sleep(10);
  assert.equal(p3.versionValue(), 'unknown');
});

// ----------------------------------------------------------------------
// show-indicator toggle
// ----------------------------------------------------------------------

test('popup: show-indicator toggle reads stored value and persists changes', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: false } }),
    storage: { aegisgate_lens_show_indicator: false }
  });
  await sleep(20);
  // readShowIndicator applied the stored false to the checkbox
  assert.equal(p.el('show-indicator-toggle').checked, false);

  // User toggles it on: click flips checked then fires change
  const cb = p.el('show-indicator-toggle');
  cb.checked = true;
  cb.dispatchEvent(new p.dom.Event('change'));
  await sleep(20);
  assert.equal(
    p.chrome.storage.local._data['aegisgate_lens_show_indicator'], true);
});

test('popup: show-indicator toggle defaults to ON when key missing', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  await sleep(20);
  assert.equal(p.el('show-indicator-toggle').checked, true);
});

test('popup: show-indicator persistence failure rolls the checkbox back', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  await sleep(20);
  const cbEl = p.el('show-indicator-toggle');
  cbEl.checked = false;
  // Make storage.set fail via lastError
  cbEl.dispatchEvent(new p.dom.Event('change'));
  const setCall = p.chrome.storage.local.set;
  p.chrome.storage.local.set = (obj, cb2) => {
    p.chrome.runtime.lastError = { message: 'quota' };
    setTimeout(() => cb2(), 0);
  };
  cbEl.checked = true;
  cbEl.dispatchEvent(new p.dom.Event('change'));
  await sleep(30);
  // Rollback: the displayed state must match the last PERSISTED state
  // (false), so the checkbox flips back from true to false.
  assert.equal(cbEl.checked, false);
  // restore to avoid confusing later assertions in this subtest
  p.chrome.storage.local.set = setCall;
});

// ----------------------------------------------------------------------
// pause buttons
// ----------------------------------------------------------------------

test('popup: pause buttons persist a future timestamp and render it', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  await sleep(20);

  // Pause for 1h
  const before = Date.now();
  p.el('pause-1h').click();
  await sleep(20);
  const stored = p.chrome.storage.local._data['aegisgate_lens_pause_until'];
  assert.ok(typeof stored === 'number' && stored > before);
  assert.ok(stored <= before + 3600000 + 5000);
  // Status line shows something other than 'Not paused'
  assert.notEqual(p.el('pause-value').textContent, 'Not paused');
  assert.match(p.el('pause-value').textContent, /^until /);

  // Pause for 1d (24h)
  p.el('pause-1d').click();
  await sleep(20);
  const stored24 = p.chrome.storage.local._data['aegisgate_lens_pause_until'];
  assert.ok(stored24 > before + 23 * 3600000);

  // 'Not paused' renders when the stored value is 0 or in the past
  p.chrome.storage.local._data['aegisgate_lens_pause_until'] = 0;
  const fresh = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  await sleep(20);
  assert.equal(fresh.el('pause-value').textContent, 'Not paused');
  fresh.chrome.storage.local._data['aegisgate_lens_pause_until'] = 1;
  const fresh2 = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  await sleep(20);
  assert.equal(fresh2.el('pause-value').textContent, 'Not paused');
});

test('popup: pause persistence failure keeps the old status line', async () => {
  const p = freshPopup({
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  await sleep(20);
  assert.equal(p.el('pause-value').textContent, 'Not paused');
  p.chrome.storage.local.set = () => {
    p.chrome.runtime.lastError = { message: 'full' };
    throw new Error('sync throw');
  };
  p.el('pause-1h').click();
  await sleep(20);
  // setPausedUntil caught the throw and resolved {ok:false}; the
  // status line was NOT updated away from the pre-click state.
  assert.equal(p.el('pause-value').textContent, 'Not paused');
});

// ----------------------------------------------------------------------
// Lens Business audit export
// ----------------------------------------------------------------------

function freshBusiness(resp) {
  return freshPopup({
    sendMessage: (msg, cb) => {
      if (msg.type === 'BUSINESS_STATE' && resp !== null) {
        cb(resp);
        return;
      }
      cb(undefined);
    }
  });
}

test('popup: business section revealed only with audit_export entitlement', async () => {
  const p = freshBusiness({
    type: 'BUSINESS_STATE',
    payload: { unlocked: true, features: ['audit_export'] }
  });
  await sleep(20);
  assert.equal(p.el('business').hidden, false);

  // Locked (features present but not audit_export) → stays hidden
  const q = freshBusiness({
    type: 'BUSINESS_STATE',
    payload: { unlocked: true, features: ['something_else'] }
  });
  await sleep(20);
  assert.equal(q.el('business').hidden, true);
});

test('popup: audit export click downloads JSON and revokes the object URL', async () => {
  const created = [];
  const revoked = [];
  globalThis.URL.createObjectURL = (b) => { created.push(b); return 'blob:test-1'; };
  globalThis.URL.revokeObjectURL = (u) => revoked.push(u);
  const clicks = [];
  try {
    const p = freshBusiness({
      type: 'BUSINESS_STATE',
      payload: { unlocked: true, features: ['audit_export'] }
    });
    await sleep(20);
    // Patch the click on dynamically created anchors
    const doc = p.dom.document;
    const origCreate = doc.createElement.bind(doc);
    doc.createElement = (tag) => {
      const el = origCreate(tag);
      if (String(tag).toLowerCase() === 'a') el.click = () => clicks.push(el);
      return el;
    };
    p.chrome.runtime.sendMessage = (msg, cb) => {
      if (msg.type === 'EXPORT_AUDIT') {
        cb({ type: 'ACK', payload: { ok: true, json: '[{"a":1}]' } });
        return;
      }
      cb(undefined);
    };
    p.el('export-audit').click();
    await sleep(20);
    assert.equal(clicks.length, 1);
    assert.match(clicks[0].download, /^aegisgate-lens-audit-.*\.json$/);
    assert.equal(clicks[0].href, 'blob:test-1');
    assert.equal(created.length, 1);
    assert.deepEqual(revoked, ['blob:test-1']);
  } finally {
    delete globalThis.URL.createObjectURL;
    delete globalThis.URL.revokeObjectURL;
  }
});

test('popup: audit export failure alerts the user', async () => {
  const p = freshBusiness({
    type: 'BUSINESS_STATE',
    payload: { unlocked: true, features: [] } // empty features = all
  });
  await sleep(20);
  assert.equal(p.el('business').hidden, false);
  p.chrome.runtime.sendMessage = (msg, cb) => {
    if (msg.type === 'EXPORT_AUDIT') {
      cb({ type: 'ERROR', payload: { ok: false, error: 'denied' } });
      return;
    }
    cb(undefined);
  };
  p.el('export-audit').click();
  await sleep(20);
  assert.deepEqual(p.dom.window._alerts, ['denied']);
});

test('popup: readyState=loading defers onLoad until DOMContentLoaded', async () => {
  const p = freshPopup({
    readyState: 'loading',
    sendMessage: (m, cb) => cb({ type: 'OPT_IN_STATE', payload: { enabled: true } })
  });
  // Before DOMContentLoaded nothing is rendered
  assert.equal(p.statusValue(), '?');
  p.dom.document._fireDOMContentLoaded();
  await sleep(20);
  assert.equal(p.statusValue(), 'Active');
});

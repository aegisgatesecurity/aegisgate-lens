// AegisGate Lens — test/unit/sw-lifecycle.test.mjs
//
// Cluster A coverage (v0.8.0 coverage Phase 2): the service-worker
// lifecycle, sensor initialization, and error paths of
// src/background.js that the message-transport tests
// (sw-messages.test.mjs) do not reach:
//
//   - importScripts load paths (success + failure)
//   - storage helper failure paths (no chrome, lastError, sync throw)
//   - backend URL validation (SSRF guard, invalid/loopback URLs)
//   - sendToBackend error paths (no fetch, HTTP error, abort, sync throw)
//   - generateUUID without crypto
//   - the DETECTION audit ring + Platform correlation forwarding
//   - EXPORT_AUDIT / BUSINESS_STATE handlers (Lens Business)
//   - OPEN_LENS_POPUP handler (openPopup ok/reject/throw/unavailable)
//   - router error paths (foreign sender, invalid envelope, unknown
//     type, handler throw)
//   - initSensorModules: managed config precedence, optInRequired
//     gate, entitlement bootstrap, policy snapshot, module-missing warns
//   - onInstalled / onStartup / tabs.onUpdated (dynamic injection)
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import {
  loadModule,
  loadSideEffectModule,
  resetGlobals,
  LENS_ROOT,
} from '../helpers/load-module.js';
import { resetMockChrome } from '../helpers/mock-chrome.js';

// ============================================================
// Fresh-SW loader
// ============================================================

let fetchLog = [];

function defaultFetch(url, opts) {
  fetchLog.push({ url, opts });
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
}

/**
 * Install a fresh mock chrome + fetch and (re)load background.js.
 *
 * opts:
 *   - importScripts: 'real'   -> define importScripts that loads the
 *                    four real modules (covers the success path)
 *                |  'throw'  -> importScripts that throws (failure path)
 *                |  'none'   -> do not define importScripts at all
 *   - iocPull / rampart / entitlement: module handles to install on
 *     globalThis BEFORE background.js loads (background picks them up
 *     from self.__aegisgate* at load time)
 *   - fetch: custom fetch impl (default: 200 OK recorder)
 *   - managed: data for chrome.storage.managed
 *   - noManaged: remove chrome.storage.managed entirely
 *   - constants: load src/util/constants.js first (real C values)
 */
function freshSW(opts = {}) {
  resetGlobals();
  const chromeMock = resetMockChrome();
  globalThis.self = globalThis;
  delete globalThis.__aegisgateIOCPull;
  delete globalThis.__aegisgateRampartBridge;
  delete globalThis.__aegisgateEntitlement;
  delete globalThis.__lensConstants;

  if (opts.noManaged) delete chromeMock.storage.managed;
  else if (opts.managed) Object.assign(chromeMock.storage.managed._data, opts.managed);

  fetchLog = [];
  globalThis.fetch = opts.fetch || defaultFetch;

  const mode = opts.importScripts || 'none';
  delete globalThis.importScripts;
  if (mode === 'real') {
    globalThis.importScripts = function (...files) {
      for (const f of files) loadSideEffectModule(f);
    };
  } else if (mode === 'throw') {
    globalThis.importScripts = function () { throw new Error('network error'); };
  }

  if (opts.iocPull) globalThis.__aegisgateIOCPull = opts.iocPull;
  if (opts.rampart) globalThis.__aegisgateRampartBridge = opts.rampart;
  if (opts.entitlement) globalThis.__aegisgateEntitlement = opts.entitlement;
  if (opts.constants) loadSideEffectModule('src/util/constants.js');

  const sw = loadModule('src/background.js', '__lensSW');
  return { sw, chrome: chromeMock };
}

async function settle(ms = 20) {
  await new Promise((r) => setTimeout(r, ms));
}

const V = '0.3.0';
function detMsg(over = {}) {
  return {
    type: 'DETECTION', version: V,
    payload: Object.assign({
      timestamp: Math.floor(Date.now() / 1000),
      domain_hash: 'aabbccddeeff0011',
      facet: 'regex', category: 'pii', severity: 'low', count: 1,
    }, over),
  };
}
function fpMsg(reports) {
  return {
    type: 'FP_REPORTS', version: V,
    payload: { reports },
  };
}
const okReport = { domain_hash: 'aabbccddeeff0011', category: 'pii', facet: 'regex', severity: 'low' };

function sendRoute(msg, sender, sendResponse) {
  return globalThis.__onMessageHandler(msg, sender || { id: 'test-extension-id' }, sendResponse);
}

// ============================================================
// Load-time paths
// ============================================================

test('SW load: importScripts loads sensor modules when undefined', () => {
  const { sw } = freshSW({ importScripts: 'real' });
  assert.ok(sw, '__lensSW exposed');
  assert.ok(globalThis.__aegisgateIOCPull, 'ioc-pull loaded via importScripts');
  assert.ok(globalThis.__aegisgateRampartBridge, 'rampart-bridge loaded via importScripts');
  assert.ok(globalThis.__aegisgateEntitlement, 'entitlement loaded via importScripts');
});

test('SW load: importScripts failure is caught and logged, SW still boots', () => {
  const { sw } = freshSW({ importScripts: 'throw' });
  assert.ok(sw, '__lensSW exposed despite importScripts failure');
  assert.equal(globalThis.__aegisgateIOCPull, undefined);
});

// ============================================================
// Storage helper failure paths
// ============================================================

test('storageGet: resolves null when chrome is entirely absent', async () => {
  const { sw, chrome } = freshSW();
  const savedChrome = globalThis.chrome;
  delete globalThis.chrome;
  const st = await sw.getOptIn();
  assert.equal(st.enabled, false);
  assert.equal(st.lastChangedAt, null);
  globalThis.chrome = savedChrome;
  assert.ok(chrome);
});

test('storageGet: resolves null on chrome.runtime.lastError', async () => {
  const { sw } = freshSW();
  const origGet = globalThis.chrome.storage.local.get;
  globalThis.chrome.storage.local.get = (keys, cb) => {
    globalThis.chrome.runtime.lastError = { message: 'QUOTA_BYTES exceeded' };
    setTimeout(() => cb({}), 0);
  };
  const st = await sw.getOptIn();
  assert.equal(st.enabled, false);
  globalThis.chrome.storage.local.get = origGet;
});

test('storageGet: resolves null when chrome.storage.local.get throws synchronously', async () => {
  const { sw } = freshSW();
  const origGet = globalThis.chrome.storage.local.get;
  globalThis.chrome.storage.local.get = () => { throw new Error('storage corrupted'); };
  const st = await sw.getOptIn();
  assert.equal(st.enabled, false);
  globalThis.chrome.storage.local.get = origGet;
});

test('storageSet: resolves false on lastError, enqueue still resolves', async () => {
  const { sw } = freshSW();
  const origSet = globalThis.chrome.storage.local.set;
  globalThis.chrome.storage.local.set = (obj, cb) => {
    globalThis.chrome.runtime.lastError = { message: 'write failed' };
    setTimeout(() => cb && cb(), 0);
  };
  const r = await sw.enqueueFP([okReport]);
  assert.equal(r, false, 'storageSet resolves false on lastError');
  globalThis.chrome.storage.local.set = origSet;
});

test('storageSet: resolves false when chrome.storage.local.set throws synchronously', async () => {
  const { sw } = freshSW();
  const origSet = globalThis.chrome.storage.local.set;
  globalThis.chrome.storage.local.set = () => { throw new Error('storage corrupted'); };
  const r = await sw.enqueueFP([okReport]);
  assert.equal(r, false);
  globalThis.chrome.storage.local.set = origSet;
});

// ============================================================
// Backend URL validation (H-5 SSRF guard) + bearer token
// ============================================================

test('getBackend via drainQueue: uses stored valid HTTPS backend', async () => {
  const { sw } = freshSW();
  await sw.setOptIn(true);
  await globalThis.chrome.storage.local.set({
    aegisgate_lens_backend_url: 'https://platform.example.com:9091/',
    aegisgate_lens_bearer_token: 'sekrit-token',
  });
  await sw.enqueueFP([okReport]);
  const res = await sw.drainQueue();
  assert.equal(res.sent, 1);
  assert.equal(fetchLog.length, 1);
  assert.ok(fetchLog[0].url.startsWith('https://platform.example.com:9091/lens/telemetry/fp-report'),
    'stored backend used, trailing slash stripped: ' + fetchLog[0].url);
  assert.equal(fetchLog[0].opts.headers.Authorization, 'Bearer sekrit-token');
});

test('getBackend via drainQueue: falls back to default on invalid (http) stored URL', async () => {
  const { sw } = freshSW();
  await sw.setOptIn(true);
  await globalThis.chrome.storage.local.set({ aegisgate_lens_backend_url: 'http://insecure.example.com' });
  await sw.enqueueFP([okReport]);
  await sw.drainQueue();
  assert.ok(fetchLog[0].url.startsWith('https://lens.aegisgatesecurity.io/'),
    'http:// rejected, default used: ' + fetchLog[0].url);
});

test('getBackend via drainQueue: unparseable stored URL falls back to default', async () => {
  const { sw } = freshSW();
  await sw.setOptIn(true);
  await globalThis.chrome.storage.local.set({ aegisgate_lens_backend_url: 'https://' });
  await sw.enqueueFP([okReport]);
  await sw.drainQueue();
  assert.ok(fetchLog[0].url.startsWith('https://lens.aegisgatesecurity.io/'));
});

test('getBackend via drainQueue: loopback URL is allowed (self-hosted) and used', async () => {
  const { sw } = freshSW();
  await sw.setOptIn(true);
  await globalThis.chrome.storage.local.set({ aegisgate_lens_backend_url: 'https://127.0.0.1:8443' });
  await sw.enqueueFP([okReport]);
  await sw.drainQueue();
  assert.ok(fetchLog[0].url.startsWith('https://127.0.0.1:8443/lens/telemetry/fp-report'),
    'loopback accepted for self-hosted Platform: ' + fetchLog[0].url);
});

// ============================================================
// sendToBackend error paths
// ============================================================

test('sendToBackend: resolves failure when fetch is not available', async () => {
  const { sw } = freshSW();
  const savedFetch = globalThis.fetch;
  delete globalThis.fetch;
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.success, false);
  assert.equal(r.reason, 'fetch not available');
  globalThis.fetch = savedFetch;
});

test('sendToBackend: non-ok HTTP status surfaces as reason', async () => {
  const { sw } = freshSW({
    fetch: () => Promise.resolve({ ok: false, status: 503 }),
  });
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.success, false);
  assert.equal(r.reason, 'HTTP 503');
});

test('sendToBackend: AbortError surfaces as the 10s-timeout reason', async () => {
  const { sw } = freshSW({
    fetch: () => {
      const e = new Error('The operation was aborted');
      e.name = 'AbortError';
      return Promise.reject(e);
    },
  });
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.success, false);
  assert.equal(r.reason, 'aborted (10s timeout)');
});

test('sendToBackend: legacy abort code 20 also maps to the timeout reason', async () => {
  const { sw } = freshSW({
    fetch: () => { const e = new Error('aborted'); e.code = 20; return Promise.reject(e); },
  });
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.reason, 'aborted (10s timeout)');
});

test('sendToBackend: generic network failure surfaces err.message', async () => {
  const { sw } = freshSW({
    fetch: () => Promise.reject(new Error('ECONNREFUSED')),
  });
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.success, false);
  assert.equal(r.reason, 'ECONNREFUSED');
});

test('sendToBackend: synchronous fetch throw is caught and reported', async () => {
  const { sw } = freshSW({
    fetch: () => { throw new Error('fetch is poisoned'); },
  });
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.success, false);
  assert.equal(r.reason, 'fetch is poisoned');
});

test('sendToBackend: empty bearer token sends no Authorization header', async () => {
  const { sw } = freshSW();
  const r = await sw.sendToBackend('https://x.example', [okReport], '');
  assert.equal(r.success, true);
  assert.equal(fetchLog[0].opts.headers.Authorization, undefined);
  const body = JSON.parse(fetchLog[0].opts.body);
  assert.equal(body.lens_event_version, '0.3.0');
  assert.equal(body.reports.length, 1);
});

// ============================================================
// generateUUID
// ============================================================

test('generateUUID: RFC-4122 v4 shape even without crypto', async () => {
  const { sw } = freshSW();
  const savedCrypto = globalThis.crypto;
  delete globalThis.crypto;
  const uuid = sw.generateUUID();
  assert.match(uuid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.notEqual(sw.generateUUID(), uuid, 'UUIDs are unique (Math.random path)');
  globalThis.crypto = savedCrypto;
});

// ============================================================
// DETECTION: audit ring + Platform correlation (opt-in)
// ============================================================

function entitlementStub(features, unlocked = true) {
  return {
    init: async () => unlocked,
    isUnlocked: () => unlocked,
    hasFeature: (f) => unlocked && features.includes(f),
    _getState: () => ({ attestation: { features } }),
    ingest: async () => true,
  };
}

test('handleDetection: valid detection appends to the audit ring (audit_export entitlement)', async () => {
  const rec = { ingested: null };
  const ent = entitlementStub(['audit_export']);
  ent.ingest = async (att, src) => { rec.ingested = { att, src }; return true; };
  const { sw } = freshSW({ entitlement: ent });
  let resp = null;
  sw.handleDetection(detMsg(), {}, (r) => { resp = r; });
  await settle();
  assert.equal(resp.type, 'ACK');
  const stored = globalThis.chrome.storage.local._data.aegisgate_lens_audit_ring;
  assert.ok(Array.isArray(stored) && stored.length === 1, 'audit ring entry stored');
  assert.equal(stored[0].category, 'pii');
  assert.equal(stored[0].severity, 'low');
});

test('handleDetection: audit ring is capped at MAX_EVENTS_RING', async () => {
  const { sw } = freshSW({ entitlement: entitlementStub(['audit_export']), constants: true });
  // Pre-seed the ring at the cap
  const cap = (globalThis.__lensConstants && globalThis.__lensConstants.MAX_EVENTS_RING) || 1000;
  const ring = [];
  for (let i = 0; i < cap; i++) ring.push({ timestamp: 't', facet: 'f', category: 'c', severity: 'low', count: 1 });
  await globalThis.chrome.storage.local.set({ aegisgate_lens_audit_ring: ring });
  sw.handleDetection(detMsg(), {}, () => {});
  await settle();
  const stored = globalThis.chrome.storage.local._data.aegisgate_lens_audit_ring;
  assert.equal(stored.length, cap, 'ring stays at the cap');
  assert.equal(stored[stored.length - 1].category, 'pii', 'newest entry kept');
});

test('handleDetection: no entitlement -> no audit ring write', async () => {
  const { sw } = freshSW(); // ENTITLEMENT null
  sw.handleDetection(detMsg(), {}, () => {});
  await settle();
  assert.equal(globalThis.chrome.storage.local._data.aegisgate_lens_audit_ring, undefined);
});

test('handleDetection: platform correlation forwards the signal when enabled', async () => {
  const { sw } = freshSW({ managed: { platformCorrelationEnabled: true } });
  // Fire onInstalled so initSensorModules sets platformCorrelationEnabled
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(40);
  fetchLog.length = 0;
  sw.handleDetection(detMsg({ category: 'secrets', severity: 'high' }), {}, () => {});
  await settle();
  const call = fetchLog.find((c) => c.url.includes('/api/v1/lens-signals'));
  assert.ok(call, 'correlation signal POSTed: ' + JSON.stringify(fetchLog.map((c) => c.url)));
  const body = JSON.parse(call.opts.body);
  assert.equal(body.hashed_domain, 'aabbccddeeff0011');
  assert.equal(body.category, 'secrets');
  assert.equal(body.severity, 'high');
  assert.equal(body.action, 'warned');
  assert.ok(!('text' in body) && !('prompt' in body), 'no prompt text in signal');
});

test('handleDetection: correlation fetch failure never breaks the ACK', async () => {
  const { sw } = freshSW({
    managed: { platformCorrelationEnabled: true },
    fetch: () => { throw new Error('sync boom'); },
  });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(40);
  let resp = null;
  sw.handleDetection(detMsg(), {}, (r) => { resp = r; });
  await settle();
  assert.equal(resp.type, 'ACK', 'detection still ACKed when correlation throws');
});

// ============================================================
// EXPORT_AUDIT / BUSINESS_STATE (Lens Business)
// ============================================================

test('router: EXPORT_AUDIT routes to the export handler (regression: was unreachable)', async () => {
  const { sw } = freshSW({ entitlement: entitlementStub(['audit_export']) });
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'EXPORT_AUDIT', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
  assert.equal(resp.payload.ok, true);
  assert.equal(resp.payload.count, 0);
  assert.equal(resp.payload.json, '[]');
});

test('handleExportAudit: invalid envelope -> ERROR', async () => {
  freshSW({ entitlement: entitlementStub(['audit_export']) });
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'EXPORT_AUDIT', payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ERROR');
  // The router's envelope check fires first (defense in depth); the
  // export handler is only reachable with a well-formed envelope.
  assert.equal(resp.payload.error, 'invalid envelope');
});

test('handleExportAudit: no entitlement -> ERROR', async () => {
  freshSW();
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'EXPORT_AUDIT', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ERROR');
  assert.match(resp.payload.error, /entitlement/);
});

test('router: BUSINESS_STATE reports unlocked + features', async () => {
  const { sw } = freshSW({ entitlement: entitlementStub(['audit_export', 'policy_enforcement']) });
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'BUSINESS_STATE', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
  assert.equal(resp.payload.unlocked, true);
  assert.deepEqual(resp.payload.features.sort(), ['audit_export', 'policy_enforcement']);
});

test('router: BUSINESS_STATE locked without entitlement', async () => {
  const { sw } = freshSW();
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'BUSINESS_STATE', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
  assert.equal(resp.payload.unlocked, false);
  assert.deepEqual(resp.payload.features, []);
});

// ============================================================
// OPEN_LENS_POPUP handler
// ============================================================

test('handleOpenLensPopup: opens popup and ACKs', async () => {
  const { sw, chrome } = freshSW();
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'OPEN_LENS_POPUP', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
  assert.equal(chrome.action.calls, 1);
});

test('handleOpenLensPopup: openPopup rejection is caught, still ACKs', async () => {
  const { sw, chrome } = freshSW();
  chrome.action.mode = 'reject';
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'OPEN_LENS_POPUP', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
  await settle();
  assert.equal(chrome.action.calls, 1);
});

test('handleOpenLensPopup: sync-throwing openPopup is caught, still ACKs', async () => {
  const { sw, chrome } = freshSW();
  chrome.action.mode = 'throw-sync';
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'OPEN_LENS_POPUP', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
});

test('handleOpenLensPopup: missing chrome.action logs and still ACKs', async () => {
  const { sw } = freshSW();
  delete globalThis.chrome.action;
  const resp = await new Promise((resolve) => {
    sendRoute({ type: 'OPEN_LENS_POPUP', version: V, payload: {} }, null, resolve);
  });
  assert.equal(resp.type, 'ACK');
});

// ============================================================
// Router error paths
// ============================================================

test('router: rejects messages from a foreign sender id', () => {
  freshSW();
  let resp = null;
  const keepOpen = sendRoute({ type: 'PING', version: V, payload: {} }, { id: 'someone-else' }, (r) => { resp = r; });
  assert.equal(keepOpen, false);
  assert.equal(resp.type, 'ERROR');
  assert.equal(resp.payload.error, 'foreign sender');
});

test('router: rejects an invalid envelope', () => {
  freshSW();
  let resp = null;
  const keepOpen = sendRoute({ type: 'PING' }, null, (r) => { resp = r; });
  assert.equal(keepOpen, false);
  assert.equal(resp.payload.error, 'invalid envelope');
});

test('router: unknown message type -> ERROR unknown type', () => {
  freshSW();
  let resp = null;
  const keepOpen = sendRoute({ type: 'SOMETHING_ELSE', version: V, payload: {} }, null, (r) => { resp = r; });
  assert.equal(keepOpen, false);
  assert.equal(resp.payload.error, 'unknown type');
});

test('router: a throwing handler is caught and answered with internal error', () => {
  freshSW();
  let resp = null;
  const keepOpen = globalThis.__onMessageHandler(
    { type: 'PING', version: V, payload: {} }, { id: 'test-extension-id' },
    () => { throw new Error('sendResponse exploded'); },
  );
  assert.equal(keepOpen, false, 'channel closed after internal error');
});

test('router: sender without id is not rejected on identity grounds', () => {
  freshSW();
  let resp = null;
  globalThis.__onMessageHandler({ type: 'PING', version: V, payload: {} }, {}, (r) => { resp = r; });
  assert.equal(resp.type, 'PONG');
});

// ============================================================
// USER_ACTION invalid + persistence cap
// ============================================================

test('handleUserAction: invalid envelope -> ERROR', () => {
  const { sw } = freshSW();
  let resp = null;
  sw.handleUserAction({ type: 'USER_ACTION', version: V }, {}, (r) => { resp = r; });
  assert.equal(resp.type, 'ERROR');
  assert.equal(resp.payload.error, 'invalid user_action message');
});

test('handleUserAction: persists action and caps the list', async () => {
  const { sw } = freshSW({ constants: true });
  const cap = (globalThis.__lensConstants && globalThis.__lensConstants.MAX_USER_ACTIONS) || 100;
  const pre = [];
  for (let i = 0; i < cap; i++) pre.push({ action: 'old', domain_hash: 'x', timestamp: 1 });
  await globalThis.chrome.storage.local.set({ aegisgate_lens_user_actions: pre });
  let resp = null;
  sw.handleUserAction({ type: 'USER_ACTION', version: V,
    payload: { action: 'dismiss', domain_hash: 'aabbccddeeff0011', timestamp: 123 } }, {}, (r) => { resp = r; });
  assert.equal(resp.type, 'ACK');
  await settle();
  const stored = globalThis.chrome.storage.local._data.aegisgate_lens_user_actions;
  assert.equal(stored.length, cap, 'list capped');
  assert.equal(stored[stored.length - 1].action, 'dismiss');
});

// ============================================================
// initSensorModules (via onInstalled / onStartup)
// ============================================================

test('initSensorModules: defaults keep sensors off and publish inactive policy', async () => {
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const ramp = { baseUrlSet: [] };
  ramp.setBaseUrl = (u) => { ramp.baseUrlSet.push(u); };
  const { sw, chrome } = freshSW({ iocPull: ioc, rampart: ramp, entitlement: entitlementStub([]) });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.equal(ioc.initCalls.length, 1, 'IOC Pull initialized');
  assert.equal(ioc.initCalls[0].enabled, false, 'air-gap default: IOC off');
  const policy = chrome.storage.local._data.aegisgate_lens_policy;
  assert.ok(policy, 'policy snapshot published');
  assert.equal(policy.active, false, 'no policy_enforcement entitlement -> inactive');
});

test('initSensorModules: managed policy enables sensors and sets Rampart base URL', async () => {
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const ramp = { baseUrlSet: [], avail: null };
  ramp.setBaseUrl = (u) => { ramp.baseUrlSet.push(u); };
  ramp.checkAvailability = (cb) => { ramp.avail = true; cb(true); };
  const { sw, chrome } = freshSW({
    iocPull: ioc, rampart: ramp,
    entitlement: entitlementStub(['policy_enforcement']),
    managed: {
      iocPullEnabled: true,
      rampartCorrelationEnabled: true,
      rampartBaseUrl: 'http://127.0.0.1:9000',
      facetsEnabled: ['regex'],
      blockedCategories: ['secrets'],
    },
  });
  globalThis.__onStartupHandler();
  await settle(80);
  assert.ok(ramp.baseUrlSet.includes('http://127.0.0.1:9000'), 'Rampart base URL set from managed config');
  assert.equal(ioc.initCalls.length, 1);
  assert.equal(ioc.initCalls[0].enabled, true, 'managed iocPullEnabled wins');
  assert.ok(ioc.initCalls[0].apiKey === '', 'bearer token defaults to empty string');
  const policy = chrome.storage.local._data.aegisgate_lens_policy;
  assert.equal(policy.active, true, 'policy_enforcement entitlement -> active policy');
  assert.deepEqual(policy.facetsEnabled, ['regex']);
  assert.deepEqual(policy.blockedCategories, ['secrets']);
});

test('initSensorModules: managed optInRequired gates sensors off without user opt-in', async () => {
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const { sw } = freshSW({
    iocPull: ioc,
    entitlement: entitlementStub([]),
    managed: { iocPullEnabled: true, rampartCorrelationEnabled: true, optInRequired: true },
  });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.equal(ioc.initCalls.length, 1);
  assert.equal(ioc.initCalls[0].enabled, false, 'optInRequired + not opted in -> sensors OFF');
});

test('initSensorModules: optInRequired passes when the user has opted in', async () => {
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const { sw } = freshSW({
    iocPull: ioc,
    entitlement: entitlementStub([]),
    managed: { iocPullEnabled: true, optInRequired: true },
  });
  await globalThis.chrome.storage.local.set({
    aegisgate_lens_opt_in: { enabled: true, last_changed_at: 1, lens_version: '0.3.0' },
  });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.equal(ioc.initCalls.length, 1);
  assert.equal(ioc.initCalls[0].enabled, true, 'opted-in user satisfies the optInRequired gate');
});

test('initSensorModules: pull-borne entitlement is ingested via onEntitlement', async () => {
  const rec = { ingested: null };
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const ent = entitlementStub([]);
  ent.ingest = async (att, src) => { rec.ingested = { att, src }; return true; };
  freshSW({ iocPull: ioc, entitlement: ent, managed: { iocPullEnabled: true } });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.equal(ioc.initCalls.length, 1);
  assert.equal(typeof ioc.initCalls[0].onEntitlement, 'function');
  ioc.initCalls[0].onEntitlement({ features: ['audit_export'] });
  await settle();
  assert.deepEqual(rec.ingested, { att: { features: ['audit_export'] }, src: 'pull' });
});

test('initSensorModules: missing modules log warnings, SW still runs', async () => {
  const { sw } = freshSW(); // no iocPull/rampart/entitlement stubs
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.ok(sw, 'SW survives missing sensor modules');
});

test('initSensorModules: managed storage read failure falls back to defaults', async () => {
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const { sw, chrome } = freshSW({ iocPull: ioc });
  chrome.storage.managed.setLastError({ message: 'managed storage unavailable' });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.equal(ioc.initCalls.length, 1);
  assert.equal(ioc.initCalls[0].enabled, false, 'lastError -> empty managed config -> defaults');
});

test('initSensorModules: no chrome.storage.managed resolves to empty config', async () => {
  const ioc = { initCalls: [] };
  ioc.init = (o) => { ioc.initCalls.push(o); };
  const { sw } = freshSW({ iocPull: ioc, noManaged: true });
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(80);
  assert.equal(ioc.initCalls.length, 1);
  assert.equal(ioc.initCalls[0].enabled, false);
});

// ============================================================
// onInstalled lifecycle
// ============================================================

test('onInstalled: install reason opens the welcome page', async () => {
  const { sw, chrome } = freshSW();
  globalThis.__onInstalledHandler({ reason: 'install' });
  await settle(40);
  assert.equal(chrome.tabs.tabs.length, 1);
  assert.ok(chrome.tabs.tabs[0].url.includes('src/welcome/welcome.html'));
});

test('onInstalled: non-install reason does not open a tab; throws are caught', async () => {
  const { sw, chrome } = freshSW();
  globalThis.__onInstalledHandler({ reason: 'update' });
  await settle(40);
  assert.equal(chrome.tabs.tabs.length, 0);
  // Now make tabs.create throw synchronously -> the catch must swallow
  const origCreate = chrome.tabs.create;
  chrome.tabs.create = () => { throw new Error('tabs API gone'); };
  globalThis.__onInstalledHandler({ reason: 'install' });
  await settle(40);
  chrome.tabs.create = origCreate;
  assert.ok(sw);
});

// ============================================================
// tabs.onUpdated: dynamic content-script injection
// ============================================================

function fireTabUpdate(tabId, changeInfo, tab) {
  const listeners = globalThis.chrome.tabs.onUpdated._listeners;
  assert.ok(listeners.length >= 1, 'onUpdated listener registered');
  listeners[listeners.length - 1](tabId, changeInfo, tab);
}

test('tabs.onUpdated: injects the content script on provider navigation', async () => {
  const { sw, chrome } = freshSW();
  fireTabUpdate(7, { status: 'complete' }, { id: 7, url: 'https://chat.openai.com/c/some-chat' });
  await settle(40);
  assert.equal(chrome.scripting.calls.length, 1, 'one injection');
  const opts = chrome.scripting.calls[0];
  assert.equal(opts.target.tabId, 7);
  assert.ok(opts.files.includes('src/content.js'), 'file list includes the content entry point');
  assert.ok(opts.files[0] === 'src/browser-compat.js');
  // Second navigation on the same tab: no duplicate injection
  fireTabUpdate(7, { status: 'complete' }, { id: 7, url: 'https://chat.openai.com/c/other' });
  await settle(40);
  assert.equal(chrome.scripting.calls.length, 1, 'no duplicate injection for the same tab');
  // Sub-domain of a provider also matches
  fireTabUpdate(9, { status: 'complete' }, { id: 9, url: 'https://sub.grok.com/x' });
  await settle(40);
  assert.equal(chrome.scripting.calls.length, 2, 'sub-domain of a provider matches');
});

test('tabs.onUpdated: non-complete status, invalid URL, and non-provider domains are skipped', async () => {
  const { sw, chrome } = freshSW();
  fireTabUpdate(1, { status: 'loading' }, { id: 1, url: 'https://chat.openai.com/' });
  fireTabUpdate(2, { status: 'complete' }, { id: 2, url: 'not a url' });
  fireTabUpdate(3, { status: 'complete' }, { id: 3, url: 'https://example.com/article' });
  await settle(40);
  assert.equal(chrome.scripting.calls.length, 0, 'nothing injected');
});

test('tabs.onUpdated: injection failure is logged, not thrown', async () => {
  const { sw, chrome } = freshSW();
  chrome.scripting.failWith = new Error('cannot access contents of url');
  fireTabUpdate(5, { status: 'complete' }, { id: 5, url: 'https://perplexity.ai/search' });
  await settle(40);
  assert.equal(chrome.scripting.calls.length, 1, 'attempted');
  // The tab is marked injected even on failure (no retry storm); the
  // key assertion is that the handler did not throw.
  assert.ok(sw);
});

test('tabs.onUpdated: a throwing tab object hits the outer catch safely', async () => {
  const { sw, chrome } = freshSW();
  fireTabUpdate(5, { status: 'complete' }, undefined); // tab.url access throws
  await settle(40);
  assert.equal(chrome.scripting.calls.length, 0);
  assert.ok(sw);
});

// ============================================================
// onMessage event wiring fallback
// ============================================================

test('SW load: missing onMessage event logs a warning but still exposes the handle', () => {
  resetGlobals();
  const chromeMock = resetMockChrome();
  globalThis.self = globalThis;
  // Remove BOTH event sources -> the loader must take the warn branch.
  // (onMessage lives on MockRuntime.prototype, so shadow it with undefined.)
  chromeMock.runtime.onMessage = undefined;
  chromeMock.onMessage = undefined;
  delete globalThis.importScripts;
  fetchLog = [];
  globalThis.fetch = defaultFetch;
  const sw = loadModule('src/background.js', '__lensSW');
  assert.ok(sw, '__lensSW still exposed');
  assert.equal(globalThis.__onMessageHandler, undefined, 'no listener registered');
});

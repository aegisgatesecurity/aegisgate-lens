// AegisGate Lens — test/unit/sensor-modules-edge.test.mjs
//
// Cluster A coverage (v0.8.0 coverage Phase 2): edge cases of
// src/ioc-pull.js and src/rampart-bridge.js that the Phase-D
// integration tests (mock HTTP servers) do not reach:
//
//   ioc-pull:
//     - init()/load/save with chrome.storage entirely absent
//     - chrome.storage callbacks throwing synchronously
//     - pull() with a synchronously-throwing fetch
//     - pull() with entitlement rider + a throwing onEntitlement
//     - pull() 200 with malformed body (iocs not an array)
//     - _mergeIOCs cap + fingerprint-less entries
//     - guard paths of the check/get helpers
//
//   rampart-bridge:
//     - checkAvailability/sendSignal with sync-throwing fetch
//     - sendSignal response.json() rejecting
//     - setBaseUrl with falsy input
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadModule, resetGlobals } from '../helpers/load-module.js';
import { resetMockChrome } from '../helpers/mock-chrome.js';

function freshIOC() {
  resetGlobals();
  resetMockChrome();
  globalThis.self = globalThis;
  delete globalThis.__aegisgateIOCPull;
  return loadModule('src/ioc-pull.js', '__aegisgateIOCPull');
}

function freshRampart() {
  resetGlobals();
  resetMockChrome();
  globalThis.self = globalThis;
  delete globalThis.__aegisgateRampartBridge;
  return loadModule('src/rampart-bridge.js', '__aegisgateRampartBridge');
}

async function settle(ms = 20) {
  await new Promise((r) => setTimeout(r, ms));
}

// ============================================================
// ioc-pull: environment edges
// ============================================================

test('ioc-pull: init works with no chrome object at all (air-gap)', async () => {
  const mod = freshIOC();
  delete globalThis.chrome;
  mod.init({ enabled: false, autoStart: false });
  await settle();
  assert.equal(mod.enabled, false);
  // Pull with no chrome: disabled short-circuits anyway
  let called = false;
  mod.pull((ok) => { called = true; assert.equal(ok, false); });
  await settle();
  assert.ok(called, 'disabled pull reports failure');
});

test('ioc-pull: _loadFromStorage tolerates a throwing storage.get', async () => {
  const mod = freshIOC();
  globalThis.chrome.storage.local.get = () => { throw new Error('storage corrupted'); };
  let done = false;
  mod._loadFromStorage(() => { done = true; });
  await settle();
  assert.ok(done, 'load callback still runs when storage throws');
  assert.deepEqual(mod.iocs, []);
});

test('ioc-pull: _saveToStorage tolerates a throwing storage.set', () => {
  const mod = freshIOC();
  globalThis.chrome.storage.local.set = () => { throw new Error('quota'); };
  // Must not throw
  mod.clearCache();
  assert.deepEqual(mod.iocs, []);
});

test('ioc-pull: pull with sync-throwing fetch fails gracefully', async () => {
  const mod = freshIOC();
  globalThis.fetch = () => { throw new Error('fetch unavailable'); };
  mod.init({ enabled: true, autoStart: false });
  const result = await new Promise((res) => mod.pull((ok, n) => res([ok, n])));
  assert.deepEqual(result, [false, 0]);
  assert.equal(mod.stats.pullsFailed, 1);
});

test('ioc-pull: pull delivers the entitlement rider to onEntitlement', async () => {
  const mod = freshIOC();
  const seen = [];
  globalThis.fetch = () => Promise.resolve({
    status: 200,
    json: () => Promise.resolve({
      entitlement: { features: ['audit_export'] },
      iocs: [{ fingerprint: 'fp1', rule_id: 'r', hashed_domain: 'h' }],
      updated_at: '2026-12-08T00:00:00Z',
    }),
  });
  mod.init({ enabled: true, autoStart: false, onEntitlement: (att) => seen.push(att) });
  const result = await new Promise((res) => mod.pull((ok, n) => res([ok, n])));
  assert.deepEqual(result, [true, 1]);
  assert.deepEqual(seen, [{ features: ['audit_export'] }]);
});

test('ioc-pull: a throwing onEntitlement never blocks the pull', async () => {
  const mod = freshIOC();
  globalThis.fetch = () => Promise.resolve({
    status: 200,
    json: () => Promise.resolve({
      entitlement: { features: ['x'] },
      iocs: [{ fingerprint: 'fp1' }],
    }),
  });
  mod.init({ enabled: true, autoStart: false, onEntitlement: () => { throw new Error('consumer bug'); } });
  const result = await new Promise((res) => mod.pull((ok, n) => res([ok, n])));
  assert.deepEqual(result, [true, 1], 'pull succeeds despite consumer throwing');
});

test('ioc-pull: pull 200 with a non-array iocs body counts as failure', async () => {
  const mod = freshIOC();
  globalThis.fetch = () => Promise.resolve({ status: 200, json: () => Promise.resolve({ iocs: { oops: 1 } }) });
  mod.init({ enabled: true, autoStart: false });
  const result = await new Promise((res) => mod.pull((ok, n) => res([ok, n])));
  assert.deepEqual(result, [false, 0]);
  assert.equal(mod.stats.pullsFailed, 1);
});

test('ioc-pull: _mergeIOCs caps at maxIOCs keeping most-recently-seen', () => {
  const mod = freshIOC();
  mod.iocs = [];
  const batch = [];
  for (let i = 0; i < mod.maxIOCs + 5; i++) {
    batch.push({ fingerprint: 'fp' + i, last_seen: new Date(i * 1000).toISOString() });
  }
  batch.push({ no_fingerprint: true }); // skipped by the guard
  mod._mergeIOCs(batch);
  assert.equal(mod.iocs.length, mod.maxIOCs, 'capped');
  assert.equal(mod.iocs[0].fingerprint, 'fp' + (mod.maxIOCs + 4), 'newest kept');
  assert.equal(mod.iocs.some((i) => i.no_fingerprint), false, 'fingerprint-less entries dropped');
});

test('ioc-pull: helper guard paths', () => {
  const mod = freshIOC();
  assert.equal(mod.checkFingerprint(null), null);
  assert.equal(mod.checkFingerprint('x'), null, 'no match -> null');
  mod.iocs = [{ fingerprint: 'abc', rule_id: 'r1', hashed_domain: 'd1' }];
  assert.equal(mod.checkFingerprint('abc').rule_id, 'r1');
  assert.equal(mod.stats.iocsMatched, 1);
  assert.equal(mod.checkRuleDomain(null, 'd1'), null);
  assert.equal(mod.checkRuleDomain('r1', null), null);
  assert.equal(mod.checkRuleDomain('r1', 'd1').rule_id, 'r1');
  mod.iocs = undefined;
  assert.deepEqual(mod.getAllIOCs(), []);
  assert.equal(mod.getIOCCount(), 0);
  mod.iocs = [];
  assert.deepEqual(mod.getStats(), mod.stats);
  // Loop controls without an active timer are no-ops
  mod.stopPullLoop();
  mod.setPullInterval(60000);
  assert.equal(mod.pullTimer, null);
  mod.resetStats();
  assert.deepEqual(mod.getStats(), {
    pullsSuccessful: 0, pullsFailed: 0, iocsLoaded: 0, iocsMatched: 0, lastPullTime: null,
  });
});

test('ioc-pull: init persists cache to storage and reloads it', async () => {
  const mod = freshIOC();
  globalThis.fetch = () => Promise.resolve({
    status: 200,
    json: () => Promise.resolve({ iocs: [{ fingerprint: 'keepme' }], updated_at: 'T1' }),
  });
  mod.init({ enabled: true, autoStart: false });
  await new Promise((res) => mod.pull((ok) => res(ok)));
  assert.ok(globalThis.chrome.storage.local._data.__aegisgate_iocs);
  assert.equal(globalThis.chrome.storage.local._data.__aegisgate_iocs_last_updated, 'T1');
  // Fresh module instance loads the persisted cache (reload the
  // module WITHOUT resetting the chrome mock, which would wipe
  // the storage we just persisted)
  delete globalThis.__aegisgateIOCPull;
  const mod2 = loadModule('src/ioc-pull.js', '__aegisgateIOCPull');
  await new Promise((res) => mod2._loadFromStorage(res));
  assert.equal(mod2.iocs.length, 1);
  assert.equal(mod2.iocs[0].fingerprint, 'keepme');
  assert.equal(mod2.lastUpdated, 'T1');
  assert.equal(mod2.stats.iocsLoaded, 1);
});

// ============================================================
// rampart-bridge: environment edges
// ============================================================

test('rampart: checkAvailability with sync-throwing fetch reports unavailable', async () => {
  const mod = freshRampart();
  globalThis.fetch = () => { throw new Error('fetch gone'); };
  const avail = await new Promise((res) => mod.checkAvailability(res));
  assert.equal(avail, false);
  assert.equal(mod.rampartAvailable, false);
});

test('rampart: sendSignal with sync-throwing fetch fails gracefully', async () => {
  const mod = freshRampart();
  mod.rampartAvailable = true;
  globalThis.fetch = () => { throw new Error('fetch gone'); };
  const r = await new Promise((res) => mod.sendSignal({
    hashedDomain: 'aabb', category: 'pii', severity: 'high', ruleId: 'r', direction: 'page', action: 'warned',
  }, res));
  assert.equal(r, null);
  assert.equal(mod.stats.signalsFailed, 1);
});

test('rampart: sendSignal with a rejecting response.json() drops the connection', async () => {
  const mod = freshRampart();
  mod.rampartAvailable = true;
  globalThis.fetch = () => Promise.resolve({
    status: 200,
    json: () => Promise.reject(new Error('bad json')),
  });
  const r = await new Promise((res) => mod.sendSignal({
    hashedDomain: 'aabb', category: 'pii', severity: 'high', ruleId: 'r',
  }, res));
  assert.equal(r, null);
  assert.equal(mod.stats.signalsFailed, 1);
  assert.equal(mod.rampartAvailable, false, 'bridge marked unavailable after a transport failure');
});

test('rampart: sendSignal with a non-200 response counts a failure', async () => {
  const mod = freshRampart();
  mod.rampartAvailable = true;
  globalThis.fetch = () => Promise.resolve({ status: 500, json: () => Promise.resolve({}) });
  const r = await new Promise((res) => mod.sendSignal({
    hashedDomain: 'aabb', category: 'pii', severity: 'high', ruleId: 'r',
  }, res));
  assert.equal(r, null);
  assert.equal(mod.stats.signalsFailed, 1);
});

test('rampart: setBaseUrl ignores falsy input', () => {
  const mod = freshRampart();
  const before = mod.signalEndpoint;
  mod.setBaseUrl('');
  mod.setBaseUrl(null);
  assert.equal(mod.signalEndpoint, before);
  mod.setBaseUrl('http://127.0.0.1:9000');
  assert.equal(mod.signalEndpoint, 'http://127.0.0.1:9000/api/v1/lens-signals');
  assert.equal(mod.healthEndpoint, 'http://127.0.0.1:9000/api/v1/lens-signals/healthz');
  assert.equal(mod.rampartAvailable, false);
  assert.equal(mod.lastHealthCheck, 0);
  mod.resetStats();
  assert.deepEqual(mod.getStats(), {
    signalsSent: 0, signalsFailed: 0, escalations: 0, blocksRecommended: 0,
  });
});

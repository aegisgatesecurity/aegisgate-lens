// AegisGate Lens — test/unit/ioc-pull-pq-report.test.mjs
//
// P7 telemetry: the IOC pull reports the WebCrypto ML-DSA
// feature-detect result to the platform on every request via the
// X-Aegisgate-Lens-Mldsa header ("1"/"0"), so the platform can count
// the PQ-verify ratio (/api/v1/pqc/stats) before dropping the
// entitlement ECDSA leg (design doc §4.2). Capability probing must
// never block or fail the pull: unknown => no header.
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
  delete globalThis.__aegisgateEntitlement;
  return loadModule('src/ioc-pull.js', '__aegisgateIOCPull');
}

// okResponse wraps a 200 body with the capture of request headers.
function captureFetch(capture) {
  globalThis.fetch = (url, opts) => {
    capture.url = url;
    capture.headers = (opts && opts.headers) || {};
    return Promise.resolve({
      status: 200,
      json: () => Promise.resolve({ iocs: [{ fingerprint: 'fp1' }], updated_at: '2026-12-09T00:00:00Z' }),
    });
  };
}

test('ioc-pull: ML-DSA-capable browser reports X-Aegisgate-Lens-Mldsa: 1', async () => {
  const mod = freshIOC();
  globalThis.__aegisgateEntitlement = { supportsMLDSA: () => Promise.resolve(true) };
  const cap = {};
  captureFetch(cap);
  mod.init({ enabled: true, autoStart: false });
  const result = await new Promise((res) => mod.pull((ok, n) => res([ok, n])));
  assert.deepEqual(result, [true, 1], 'pull succeeds with the header set');
  assert.equal(cap.headers['X-Aegisgate-Lens-Mldsa'], '1');
});

test('ioc-pull: ML-DSA-incapable browser reports X-Aegisgate-Lens-Mldsa: 0', async () => {
  const mod = freshIOC();
  globalThis.__aegisgateEntitlement = { supportsMLDSA: () => Promise.resolve(false) };
  const cap = {};
  captureFetch(cap);
  mod.init({ enabled: true, autoStart: false });
  await new Promise((res) => mod.pull(() => res()));
  assert.equal(cap.headers['X-Aegisgate-Lens-Mldsa'], '0');
});

test('ioc-pull: entitlement module absent => no header, pull unaffected', async () => {
  const mod = freshIOC();
  const cap = {};
  captureFetch(cap);
  mod.init({ enabled: true, autoStart: false });
  const result = await new Promise((res) => mod.pull((ok) => res(ok)));
  assert.equal(result, true);
  assert.equal('X-Aegisgate-Lens-Mldsa' in cap.headers, false, 'no capability => no header (not counted)');
});

test('ioc-pull: rejecting/throwing capability probe never fails the pull', async () => {
  const mod = freshIOC();
  globalThis.__aegisgateEntitlement = { supportsMLDSA: () => Promise.reject(new Error('probe blew up')) };
  const cap = {};
  captureFetch(cap);
  mod.init({ enabled: true, autoStart: false });
  const result = await new Promise((res) => mod.pull((ok) => res(ok)));
  assert.equal(result, true, 'probe rejection must not fail the pull');
  assert.equal('X-Aegisgate-Lens-Mldsa' in cap.headers, false);

  // Sync-throwing probe accessor: same contract.
  const mod2 = freshIOC();
  globalThis.__aegisgateEntitlement = { supportsMLDSA: () => { throw new Error('no crypto'); } };
  const cap2 = {};
  captureFetch(cap2);
  mod2.init({ enabled: true, autoStart: false });
  const result2 = await new Promise((res) => mod2.pull((ok) => res(ok)));
  assert.equal(result2, true);
  assert.equal('X-Aegisgate-Lens-Mldsa' in cap2.headers, false);
});

test('entitlement: supportsMLDSA is a public export (telemetry accessor)', async () => {
  resetGlobals();
  globalThis.self = globalThis;
  delete globalThis.__aegisgateEntitlement;
  const ent = loadModule('src/entitlement.js', '__aegisgateEntitlement');
  assert.equal(typeof ent.supportsMLDSA, 'function', 'the IOC pull reads the public feature-detect accessor');
});

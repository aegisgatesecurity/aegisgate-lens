// AegisGate Lens — test/unit/policy-storage.test.mjs
// init()/storage coverage for the policy module (src/policy.js): the
// background service worker writes the active policy snapshot to
// chrome.storage.local; init() must load it, tolerate a missing snapshot,
// and survive a broken chrome.storage shim.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

function freshPolicy() {
  const path = require.resolve('../../src/policy.js');
  delete require.cache[path];
  return require(path);
}

function mockStorage(store) {
  globalThis.chrome = {
    storage: {
      local: {
        get: (key, cb) => cb(store && key in store ? { [key]: store[key] } : {})
      }
    }
  };
}

test('policy init: loads an active snapshot from chrome.storage', async () => {
  mockStorage({
    aegisgate_lens_policy: {
      active: true,
      facetsEnabled: { pii: false },
      blockedCategories: ['pii_ssn'],
      customBlockPatterns: [{ name: 'codename', regex: '\\bApollo\\b' }]
    }
  });
  const P = freshPolicy();
  assert.equal(await P.init(), true);
  assert.equal(P.isActive(), true);
  // The loaded snapshot drives enforcement.
  const ev = P.preScan('the Apollo project');
  assert.equal(ev.category, 'custom_block_codename');
  const kept = P.filterEvents([{ facet: 'pii', category: 'pii_ssn', value: 'x' }], '');
  assert.equal(kept.length, 1);
  const dropped = P.filterEvents([{ facet: 'pii', category: 'pii_email', value: 'x' }], '');
  assert.equal(dropped.length, 0);
});

test('policy init: missing snapshot or active=false leaves the policy inert', async () => {
  mockStorage({});
  const P1 = freshPolicy();
  assert.equal(await P1.init(), false);
  assert.equal(P1.isActive(), false);

  mockStorage({ aegisgate_lens_policy: { active: false, customBlockPatterns: [{ regex: 'x' }] } });
  const P2 = freshPolicy();
  assert.equal(await P2.init(), false);
  assert.equal(P2.isActive(), false);
  assert.equal(P2.preScan('xxx'), null, 'inactive snapshot must not enforce');
});

test('policy init: partial snapshots default their missing fields', async () => {
  mockStorage({ aegisgate_lens_policy: { active: true } });
  const P = freshPolicy();
  assert.equal(await P.init(), true);
  // No patterns configured — preScan is a no-op, filterEvents keeps all.
  assert.equal(P.preScan('anything'), null);
  const events = [{ facet: 'pii', category: 'pii_ssn', value: 'a' }];
  assert.deepEqual(P.filterEvents(events, ''), events);
});

test('policy init: a broken chrome.storage never breaks the pipeline', async () => {
  globalThis.chrome = {
    storage: {
      local: {
        get: () => { throw new Error('storage unavailable'); }
      }
    }
  };
  const P = freshPolicy();
  assert.equal(await P.init(), false);
  assert.equal(P.isActive(), false);
  assert.equal(P.preScan('anything'), null);
});

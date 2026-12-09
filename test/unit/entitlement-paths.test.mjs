// AegisGate Lens — test/unit/entitlement-paths.test.mjs
// Error-path and init() coverage for the entitlement verifier
// (src/entitlement.js): malformed signatures/public keys, DER edge cases,
// and the chrome.storage bootstrap (init) with cached + managed-license
// delivery paths.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));

// The trust-anchor keyset must be loaded before the verifier runs
// (src/entitlement.js reads globalThis.__aegisgateEntitlementKeyset
// lazily at verification time).
require('../../src/entitlement-keyset.js');

if (!globalThis.crypto || !globalThis.crypto.subtle) {
  globalThis.crypto = require('node:crypto').webcrypto;
}

function freshEntitlement() {
  const path = require.resolve('../../src/entitlement.js');
  delete require.cache[path];
  return require(path);
}

const fixture = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'entitlement-fixture.json'), 'utf8'));
const att = fixture.attestation;

// Freeze the clock inside the fixture validity window (issued
// 2026-11-26, expires 2026-12-03 + 72h grace).
const REAL_NOW = Date.now;
const FROZEN_NOW_MS = Date.parse('2026-11-28T12:00:00Z');
before(() => { Date.now = () => FROZEN_NOW_MS; });
after(() => { Date.now = REAL_NOW; });

function mockStorage(store) {
  globalThis.chrome = {
    storage: {
      local: {
        get: (key, cb) => cb(store && key in store ? { [key]: store[key] } : {}),
        set: (_obj, cb) => cb()
      }
    }
  };
}

// --- verifyAttestation error paths ---

test('entitlement: malformed signature base64 is rejected', async () => {
  const E = freshEntitlement();
  const forged = JSON.parse(JSON.stringify(att));
  forged.signature.value = '!!!not-base64!!!';
  assert.equal(await E.ingest(forged, 'test'), false);
  assert.equal(E.isUnlocked(), false);
});

test('entitlement: malformed public-key base64 is rejected', async () => {
  const E = freshEntitlement();
  const forged = JSON.parse(JSON.stringify(att));
  forged.publicKey.value = '!!!not-base64!!!';
  assert.equal(await E.ingest(forged, 'test'), false);
  assert.equal(E.isUnlocked(), false);
});

test('entitlement: a non-EC public key (wrong length/prefix) is rejected', async () => {
  const E = freshEntitlement();
  const forged = JSON.parse(JSON.stringify(att));
  // Valid base64, but 5 bytes not starting with 0x04 — not a raw P-256 point.
  forged.publicKey.value = Buffer.from([0x01, 0x02, 0x03, 0x04, 0x05]).toString('base64');
  assert.equal(await E.ingest(forged, 'test'), false);
});

test('entitlement: ill-formed attestations never reach crypto verification', async () => {
  const E = freshEntitlement();
  assert.equal(await E.ingest({ v: 2, tenantId: 'x', tier: 't' }, 'test'), false);
  assert.equal(await E.ingest({ v: 1 }, 'test'), false);
  assert.equal(await E.ingest(null, 'test'), false);
});

// --- derToRaw edge cases ---

test('entitlement: derToRaw rejects short, non-SEQUENCE, and long-form-length inputs', () => {
  const E = freshEntitlement();
  assert.equal(E._derToRaw(new Uint8Array([0x30, 0x02, 0x01])), null); // < 8 bytes
  assert.equal(E._derToRaw(new Uint8Array([0x31, 0x44, 0x02, 0x20, 0x01, 0x02, 0x03, 0x04])), null); // not SEQUENCE
  // INTEGER with long-form length (len & 0x80) — unsupported by design.
  assert.equal(E._derToRaw(new Uint8Array([0x30, 0x0a, 0x02, 0x81, 0x01, 0x01, 0x02, 0x81, 0x01, 0x02])), null);
});

test('entitlement: derToRaw handles long-form SEQUENCE lengths and short INTEGERs', () => {
  const E = freshEntitlement();
  // SEQUENCE with long-form length byte (0x81), two 1-byte INTEGERs.
  // Both integers are left-padded to 32 bytes in the raw r||s output.
  const der = new Uint8Array([0x30, 0x81, 0x44, 0x02, 0x01, 0x7f, 0x02, 0x01, 0x02]);
  const raw = E._derToRaw(der);
  assert.ok(raw, 'long-form SEQUENCE header must be handled');
  assert.equal(raw.length, 64);
  assert.equal(raw[31], 0x7f); // r right-aligned in the first 32 bytes
  assert.equal(raw[63], 0x02); // s right-aligned in the last 32 bytes
});

// --- init() bootstrap paths ---

test('entitlement init: restores a cached attestation from chrome.storage', async () => {
  mockStorage({ aegisgate_lens_entitlement: att });
  const E = freshEntitlement();
  const unlocked = await E.init();
  // The cached attestation was verified when cached; with the frozen
  // clock inside the validity window the seat stays unlocked.
  assert.equal(unlocked, true);
  assert.equal(E.isUnlocked(), true);
  assert.equal(E._getState().source, 'cached');
  assert.equal(E.hasFeature('mdm'), true);
});

test('entitlement init: no cache and no managed license leaves features locked', async () => {
  mockStorage({});
  const E = freshEntitlement();
  assert.equal(await E.init(), false);
  assert.equal(await E.init(undefined), false);
  assert.equal(E.isUnlocked(), false);
  assert.equal(E.hasFeature('mdm'), false);
});

test('entitlement init: a valid managed licenseKey is ingested', async () => {
  mockStorage({});
  const E = freshEntitlement();
  const unlocked = await E.init({ licenseKey: JSON.stringify(att) });
  assert.equal(unlocked, true, 'fixture is valid at the frozen clock time');
  assert.equal(E._getState().source, 'managed');
});

test('entitlement init: a garbage managed licenseKey never throws and stays locked', async () => {
  mockStorage({});
  const E = freshEntitlement();
  assert.equal(await E.init({ licenseKey: 'not json {' }), false);
  assert.equal(E.isUnlocked(), false);
  assert.equal(await E.init({ licenseKey: 42 }), false); // non-string licenseKey
});

test('entitlement init: a broken chrome.storage shim leaves features locked', async () => {
  globalThis.chrome = {
    storage: {
      local: {
        get: () => { throw new Error('storage unavailable'); },
        set: (_o, cb) => cb()
      }
    }
  };
  const E = freshEntitlement();
  assert.equal(await E.init(), false);
  assert.equal(E.isUnlocked(), false);
});

// AegisGate Lens — test/unit/entitlement-anchor.test.mjs
//
// Trust-anchor verification tests (Phase 0 fix, 2026-12-09): the verifier
// must accept ONLY attestations signed by a key in the embedded anchor
// keyset (src/entitlement-keyset.js), matched by keyId, and reject every
// self-asserted/forged attestation no matter how well-formed its
// signature is. Also proves the keyset-rotation path (a second anchor
// entry verifies) and the cached-state re-verification in init().
//
// The genuine-keyset acceptance proof uses the Go-generated fixture
// (test/unit/fixtures/entitlement-fixture.json) signed by the REAL
// Platform keyring (testlab/data/ioc/key.json, keyId k-e5411ec62f73dce7).
// Forged/rotation cases sign locally with node's WebCrypto.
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

if (!globalThis.crypto || !globalThis.crypto.subtle) {
  globalThis.crypto = require('node:crypto').webcrypto;
}

require('../../src/entitlement-keyset.js');

function freshEntitlement() {
  const path = require.resolve('../../src/entitlement.js');
  delete require.cache[path];
  return require(path);
}

const fixture = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'entitlement-fixture.json'), 'utf8'));
const genuineAtt = fixture.attestation;

// Freeze the clock inside the fixture validity window (issued
// 2026-11-26, expires 2026-12-03 + 72h grace).
const REAL_NOW = Date.now;
const FROZEN_NOW_MS = Date.parse('2026-11-28T12:00:00Z');
before(() => { Date.now = () => FROZEN_NOW_MS; });
after(() => { Date.now = REAL_NOW; });

// --- Local signer helpers (WebCrypto ECDSA P-256, DER-encoded like Go) ---

async function generateKey() {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { kp, sec1B64: Buffer.from(raw).toString('base64') };
}

// raw r||s (64 bytes) -> ASN.1 DER SEQUENCE (Go encoding/json-compatible
// with what the verifier's derToRaw expects).
function rawToDer(raw) {
  function intBytes(half) {
    let bytes = Array.from(half);
    while (bytes.length > 1 && bytes[0] === 0) bytes = bytes.slice(1);
    if (bytes[0] & 0x80) bytes = [0].concat(bytes);
    return bytes;
  }
  const r = intBytes(raw.slice(0, 32));
  const s = intBytes(raw.slice(32, 64));
  const body = [0x02, r.length].concat(r, [0x02, s.length], s);
  return new Uint8Array([0x30, body.length].concat(body));
}

// Sign an attestation wire object with the given key under keyId,
// producing a complete wire-format attestation (Go byte-compatible
// payload via the module's own _buildPayload, proven byte-exact against
// Go in entitlement.test.mjs).
async function signAttestation(E, att, key, keyId) {
  const wire = JSON.parse(JSON.stringify(att));
  wire.v = 1;
  wire.publicKey = { algorithm: 'ecdsa-p256', keyId, value: key.sec1B64 };
  wire.signature = { algorithm: 'ecdsa-p256', keyId, value: '' };
  const payload = new TextEncoder().encode(E._buildPayload(wire));
  const sigRaw = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: { name: 'SHA-256' } }, key.kp.privateKey, payload));
  wire.signature.value = Buffer.from(rawToDer(sigRaw)).toString('base64');
  return wire;
}

const baseShape = {
  v: 1,
  serial: 'anchor-test-serial',
  tenantId: 'anchor-corp',
  seatId: 'fleet',
  tier: 'business',
  features: ['mdm'],
  issuedAt: '2026-11-27T00:00:00Z',
  expiresAt: '2026-12-04T00:00:00Z'
};

// --- Anchor contents are pinned (the real Platform keys, not placeholders) ---

test('anchor keyset pins the real Platform keyIds and keys', () => {
  const ks = require('../../src/entitlement-keyset.js');
  // Phase 6 (PQC surface 6, 2026-12-09) added the fixture/CI ECDSA key
  // (k-88e5325edd3eba15) and the ML-DSA-65 PQ leg anchor.
  assert.deepEqual(ks.keyIds().sort(), [
    'ML-DSA-65-16c3fcad5324d329',
    'k-1933adb7765a5689',
    'k-88e5325edd3eba15',
    'k-e5411ec62f73dce7'
  ]);
  assert.equal(ks.get('k-e5411ec62f73dce7').value,
    genuineAtt.publicKey.value,
    'anchor entry must equal the Platform keyring publicKeySec1 that signed the Go fixture');
  assert.equal(ks.get('k-e5411ec62f73dce7').algorithm, 'ecdsa-p256');
  assert.equal(ks.get('ML-DSA-65-16c3fcad5324d329').algorithm, 'ml-dsa-65',
    'Phase 6 PQ anchor entry must be an ML-DSA-65 raw public key');
  assert.equal(ks.get('k-88e5325edd3eba15').algorithm, 'ecdsa-p256');
  assert.equal(ks.get('nope'), null, 'unanchored keyId resolves null');
  assert.equal(ks.get('__proto__'), null, 'prototype keys are not anchor entries');
  assert.throws(() => { 'use strict'; ks.newEntry = 1; },
    /Cannot add property/, 'keyset module object must be frozen');
});

test('anchor: genuine Platform-keyset attestation is accepted', async () => {
  const E = freshEntitlement();
  const ok = await E.ingest(genuineAtt, 'test');
  assert.equal(ok, true, 'Go fixture signed by the anchored Platform key must verify');
  assert.equal(E.isUnlocked(), true);
  assert.equal(E._getState().attestation.publicKey.keyId, 'k-e5411ec62f73dce7');
});

// --- Forged attestations are rejected ---

test('anchor: forged attestation with attacker-generated key is rejected', async () => {
  const E = freshEntitlement();
  const attacker = await generateKey();
  const forged = await signAttestation(
    E, baseShape, attacker, 'k-attacker-0000000001');
  const ok = await E.ingest(forged, 'test');
  assert.equal(ok, false, 'valid self-asserted signature must NOT unlock');
  assert.equal(E.isUnlocked(), false);
  assert.equal(E._getState().attestation, null,
    'a forged attestation must never be cached');
});

test('anchor: unknown keyId never reaches crypto verification', async () => {
  const E = freshEntitlement();
  const forged = await signAttestation(
    E, baseShape, await generateKey(), 'k-not-in-anchor');
  assert.equal(await E.ingest(forged, 'test'), false);
  assert.equal(E.isUnlocked(), false);
});

test('anchor: mismatched signature/publicKey keyId is rejected', async () => {
  const E = freshEntitlement();
  const forged = await signAttestation(
    E, baseShape, await generateKey(), 'k-e5411ec62f73dce7');
  forged.signature.keyId = 'k-1933adb7765a5689'; // envelope inconsistency
  assert.equal(await E.ingest(forged, 'test'), false);
  assert.equal(E.isUnlocked(), false);
});

test('anchor: payload key differing from the anchor entry is rejected (substitution)', async () => {
  const E = freshEntitlement();
  const forged = await signAttestation(
    E, baseShape, await generateKey(), 'k-e5411ec62f73dce7');
  // Well-formed, properly signed by the attacker, claiming an ANCHORED
  // keyId — but the payload key is the attacker's, not the anchor's.
  assert.equal(forged.publicKey.keyId, 'k-e5411ec62f73dce7');
  assert.notEqual(forged.publicKey.value,
    require('../../src/entitlement-keyset.js').get('k-e5411ec62f73dce7').value);
  assert.equal(await E.ingest(forged, 'test'), false);
  assert.equal(E.isUnlocked(), false);
});

test('anchor: non-ecdsa-p256 algorithms claiming an anchored keyId are rejected', async () => {
  const E = freshEntitlement();
  const forged = JSON.parse(JSON.stringify(genuineAtt));
  forged.publicKey.algorithm = 'rsa-4096';
  assert.equal(await E.ingest(forged, 'test'), false);
  const forged2 = JSON.parse(JSON.stringify(genuineAtt));
  forged2.signature.algorithm = 'rsa-4096';
  assert.equal(await E.ingest(forged2, 'test'), false);
});

// --- Keyset rotation path ---

test('anchor rotation: a second anchor key verifies by keyId', async () => {
  const E = freshEntitlement();
  const keyA = await generateKey();
  const keyB = await generateKey(); // the rotated-in second key
  E._setKeyset({
    get: (id) => (id === 'k-rotated-a'
      ? { algorithm: 'ecdsa-p256', value: keyA.sec1B64 }
      : (id === 'k-rotated-b'
        ? { algorithm: 'ecdsa-p256', value: keyB.sec1B64 }
        : null)),
    keyIds: () => ['k-rotated-a', 'k-rotated-b']
  });
  // Old anchor entry still works.
  const oldAtt = await signAttestation(E, baseShape, keyA, 'k-rotated-a');
  assert.equal(await E.ingest(oldAtt, 'test'), true);
  assert.equal(E.isUnlocked(), true);
  // The rotated-in second key works: acceptance follows the KEYID match,
  // not key ordering.
  E._setState(null, false, null);
  const newAtt = await signAttestation(E, baseShape, keyB, 'k-rotated-b');
  const ok = await E.ingest(newAtt, 'test');
  assert.equal(ok, true, 'attestation signed by the second anchor key must verify');
  assert.equal(E._getState().attestation.publicKey.keyId, 'k-rotated-b');
  // An attacker key claiming either rotated keyId is still rejected.
  E._setState(null, false, null);
  const forged = await signAttestation(E, baseShape, await generateKey(), 'k-rotated-b');
  assert.equal(await E.ingest(forged, 'test'), false);
  E._setKeyset(null); // restore the real anchor
});

test('anchor: missing keyset module rejects everything (fail closed)', async () => {
  const E = freshEntitlement();
  const realKeyset = globalThis.__aegisgateEntitlementKeyset;
  delete globalThis.__aegisgateEntitlementKeyset;
  try {
    E._setKeyset(null); // use the global path — which is now absent
    assert.equal(await E.ingest(genuineAtt, 'test'), false,
      'with no anchor loaded, even a genuine attestation must be rejected (fail closed)');
    assert.equal(E.isUnlocked(), false);
  } finally {
    globalThis.__aegisgateEntitlementKeyset = realKeyset;
  }
});

// --- Compat: old self-asserted attestations and stale cache ---

test('compat: a pre-fix self-asserted cached attestation is dropped by init(), not restored', async () => {
  const store = { aegisgate_lens_entitlement: genuineAtt };
  globalThis.chrome = {
    storage: {
      local: {
        get: (key, cb) => cb(key in store ? { [key]: store[key] } : {}),
        set: (_o, cb) => cb()
      }
    }
  };
  const E = freshEntitlement();
  // Genuine fixture re-verifies against the anchor → restored.
  assert.equal(await E.init(), true);
  assert.equal(E._getState().source, 'cached');

  // Pre-fix-style attestation: properly signed, but with a key NOT in
  // the anchor (the old self-asserted regime) → init() must drop it.
  const stale = await signAttestation(
    freshEntitlement(), baseShape, await generateKey(), 'k-old-platform-build');
  store.aegisgate_lens_entitlement = stale;
  const E2 = freshEntitlement();
  const unlocked = await E2.init();
  assert.equal(unlocked, false, 'un-anchored cached attestation must not unlock');
  assert.equal(E2._getState().attestation, null);
  assert.equal(E2._getState().verified, false);
  assert.equal(E2.isUnlocked(), false);
  assert.equal(E2.hasFeature('mdm'), false);
  delete globalThis.chrome;
});

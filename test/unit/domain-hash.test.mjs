// AegisGate Lens — test/unit/domain-hash.test.mjs
// Unit tests for the local domain hashing module (src/privacy/domain_hash.js).
//
// Covers the pure-JS SHA-256 fallback implementation with published FIPS
// test vectors, the hostname normalizer, and both the sync and async
// (crypto.subtle) hash paths.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { loadModule } from '../helpers/load-module.js';

// Node's own SHA-256 is the independent reference implementation.
function refSha256Hex(s) {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

function freshDomainHash() {
  return loadModule('src/privacy/domain_hash.js', '__lensDomainHash');
}

// --- SHA-256 test vectors (FIPS 180-4 / NIST examples) ---

test('domain_hash: sha256Bytes matches the reference for the empty string', () => {
  const dh = freshDomainHash();
  const hex = dh.bytesToHex(dh.sha256Bytes(''));
  assert.equal(hex, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('domain_hash: sha256Bytes matches FIPS vector "abc"', () => {
  const dh = freshDomainHash();
  const hex = dh.bytesToHex(dh.sha256Bytes('abc'));
  assert.equal(hex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('domain_hash: sha256Bytes matches FIPS 448-bit vector', () => {
  const dh = freshDomainHash();
  const hex = dh.bytesToHex(dh.sha256Bytes('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'));
  assert.equal(hex, '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

test('domain_hash: sha256Bytes matches reference for a multi-block (>64 byte) input', () => {
  const dh = freshDomainHash();
  const long = 'The quick brown fox jumps over the lazy dog. '.repeat(20);
  assert.ok(long.length > 128, 'input must span multiple 512-bit chunks');
  assert.equal(dh.bytesToHex(dh.sha256Bytes(long)), refSha256Hex(long));
});

test('domain_hash: bytesToHex zero-pads small bytes', () => {
  const dh = freshDomainHash();
  assert.equal(dh.bytesToHex(new Uint8Array([0x00, 0x0f, 0xff])), '000fff');
});

// --- Hostname normalization ---

test('domain_hash: normalizeHostname lowercases, trims, strips www.', () => {
  const dh = freshDomainHash();
  assert.equal(dh.normalizeHostname('  WWW.Example.COM  '), 'example.com');
  assert.equal(dh.normalizeHostname('www.chatgpt.com'), 'chatgpt.com');
  assert.equal(dh.normalizeHostname('plain.org'), 'plain.org');
});

test('domain_hash: normalizeHostname strips the port', () => {
  const dh = freshDomainHash();
  assert.equal(dh.normalizeHostname('example.com:8080'), 'example.com');
  assert.equal(dh.normalizeHostname('sub.example.com:443'), 'sub.example.com');
});

test('domain_hash: normalizeHostname throws TypeError on non-strings', () => {
  const dh = freshDomainHash();
  assert.throws(() => dh.normalizeHostname(123), TypeError);
  assert.throws(() => dh.normalizeHostname(null), TypeError);
  assert.throws(() => dh.normalizeHostname(undefined), TypeError);
});

// --- Sync hash ---

test('domain_hash: computeDomainHashSync truncates the full SHA-256 to 16 hex chars', () => {
  const dh = freshDomainHash();
  const h = dh.computeDomainHashSync('example.com');
  assert.match(h, /^[0-9a-f]{16}$/);
  assert.equal(h, refSha256Hex('example.com').substring(0, 16));
});

test('domain_hash: sync hash applies hostname normalization first', () => {
  const dh = freshDomainHash();
  assert.equal(
    dh.computeDomainHashSync('WWW.Example.com:443'),
    dh.computeDomainHashSync('example.com'));
});

test('domain_hash: sync hash is deterministic and host-sensitive', () => {
  const dh = freshDomainHash();
  assert.equal(dh.computeDomainHashSync('a.com'), dh.computeDomainHashSync('a.com'));
  assert.notEqual(dh.computeDomainHashSync('a.com'), dh.computeDomainHashSync('b.com'));
});

// --- Async hash (crypto.subtle path) ---

test('domain_hash: computeDomainHash (subtle) matches the sync implementation', async () => {
  const dh = freshDomainHash();
  if (!dh.subtleAvailable) {
    // The fallback test below covers this branch; the subtle reference
    // comparison only makes sense when subtle exists (it does in Node 18+).
    return;
  }
  for (const host of ['example.com', 'aegisgatesecurity.io', '']) {
    assert.equal(await dh.computeDomainHash(host), dh.computeDomainHashSync(host));
  }
});

test('domain_hash: computeDomainHash rejects non-string hostnames', async () => {
  const dh = freshDomainHash();
  await assert.rejects(() => dh.computeDomainHash(42), TypeError);
  await assert.rejects(() => dh.computeDomainHash(null), TypeError);
});

// --- Async hash (pure-JS fallback when crypto.subtle is unavailable) ---

test('domain_hash: without crypto.subtle, async hash falls back to the pure-JS impl', async () => {
  // Hide the WebCrypto global for the duration of the module load only.
  const savedCrypto = globalThis.crypto;
  delete globalThis.crypto;
  try {
    const dh = loadModule('src/privacy/domain_hash.js', '__lensDomainHash');
    assert.equal(dh.subtleAvailable, false, 'subtle must be detected as unavailable');
    const h = await dh.computeDomainHash('example.com');
    assert.match(h, /^[0-9a-f]{16}$/);
    assert.equal(h, refSha256Hex('example.com').substring(0, 16));
  } finally {
    globalThis.crypto = savedCrypto;
  }
});


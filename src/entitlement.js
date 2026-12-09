// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Lens — Entitlement Verifier ("Lens for Business", Phase 4a)
// =========================================================================
//
// Verifies Platform-signed entitlement attestations locally, offline.
// Design: research/LENS-ENTITLEMENT-DESIGN-2026-11-26.md — Platform mints
// a signed EntitlementAttestation (ECDSA P-256, same key infrastructure
// as IOC gossip bundles); it is delivered (a) riding the IOC pull
// response ("entitlement" field) or (b) as a static attestation JSON in
// MDM managed storage ("licenseKey" — bootstrap/fallback). One verifier,
// two delivery paths; the freshest valid attestation wins.
//
// Cryptography: WebCrypto ECDSA P-256 with SHA-256. The attestation's
// signature is ASN.1 DER (Go encoding); WebCrypto expects raw r||s, so
// this module converts. The canonical payload is reproduced byte-exactly
// from the received wire JSON (fields in Go's marshal order, times taken
// verbatim, HTML-escaped like Go's encoding/json) — proven against a
// Go-generated fixture (test/unit/fixtures/entitlement-fixture.json).
//
// TRUST ANCHOR (Phase 0 fix, 2026-12-09): the key inside the payload is
// NOT trusted. Verification is anchored to the hard-embedded keyset in
// src/entitlement-keyset.js: an attestation is accepted only if its
// publicKey.keyId is in the anchor AND the payload-carried key matches
// the anchor entry byte-for-byte; the signature is then checked against
// the ANCHOR key, never the payload key. Anything else (unknown keyId,
// key mismatch, self-asserted key) is rejected — gracefully: Lens stays
// in its unentitled state (consumer features unaffected).
//
// Business features degrade at expiresAt + 72h grace (ratified design).
// Consumer users are unaffected: no managed config, no pull, no license.
// =========================================================================

var ENTITLEMENT = (function () {
  'use strict';

  var GRACE_MS = 72 * 60 * 60 * 1000; // 72h grace past expiresAt (ratified)
  var STORAGE_KEY = 'aegisgate_lens_entitlement';

  var state = {
    attestation: null, // most recent VALID attestation (wire shape)
    verified: false,   // signature verified for current attestation
    source: null       // 'pull' | 'managed'
  };

  // --- Canonical payload (MUST byte-match Go EntitlementAttestation.Payload) ---

  function goEscape(s) {
    // Go's encoding/json escapes <, >, & by default (HTML escaping).
    return s.replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
  }

  function buildPayload(att) {
    // Field order mirrors the Go struct (json.Marshal is field-order
    // stable). Times are used VERBATIM from the wire — Go RFC3339Nano
    // strings round-trip unchanged, so byte-equality holds.
    var obj = {
      v: att.v,
      serial: att.serial,
      tenantId: att.tenantId,
      seatId: att.seatId,
      tier: att.tier
    };
    if (att.features && att.features.length) {
      obj.features = att.features;
    }
    obj.issuedAt = att.issuedAt;
    obj.expiresAt = att.expiresAt;
    obj.publicKey = {
      algorithm: att.publicKey.algorithm,
      keyId: att.publicKey.keyId,
      value: att.publicKey.value
    };
    // Phase 6 (PQC surface 6): the envelope rides inside the payload
    // (Go marshals it between publicKey and signature; the parsed
    // wire object re-serializes byte-identically — key order is
    // preserved by JSON.parse and all values are plain strings).
    if (att.pqcEnvelope) {
      obj.pqcEnvelope = att.pqcEnvelope;
    }
    obj.signature = { algorithm: '', keyId: '', value: '' };
    return goEscape(JSON.stringify(obj));
  }

  // buildPQCPayload: the bytes the pqcsign envelope covers — the
  // attestation with BOTH the signature and the envelope omitted
  // (mirrors Go EntitlementAttestation.PQCPayload; byte-identity is
  // proven by the Phase 6 cross-language fixture loop).
  function buildPQCPayload(att) {
    var bare = {};
    for (var k in att) {
      if (Object.prototype.hasOwnProperty.call(att, k) &&
          k !== 'signature' && k !== 'pqcEnvelope') {
        bare[k] = att[k];
      }
    }
    bare.signature = { algorithm: '', keyId: '', value: '' };
    return goEscape(JSON.stringify(bare));
  }

  // envelopeSignedBytes: the deterministic pqcsign envelope core
  // (Go pqcsign.Envelope.SignedBytes = json.Marshal of
  // {v, payloadHash, iat, exp?}). Every leg's signature covers these
  // bytes. iat/exp are reused VERBATIM from the wire (they are Go
  // time.Time marshal products), so byte-equality with Go holds.
  function envelopeSignedBytes(env) {
    var out = '{"v":' + JSON.stringify(env.v) +
      ',"payloadHash":' + JSON.stringify(env.payloadHash) +
      ',"iat":' + JSON.stringify(env.iat);
    if (env.exp) {
      out += ',"exp":' + JSON.stringify(env.exp);
    }
    return out + '}';
  }

  // --- DER (ASN.1 SEQUENCE of two INTEGERs) -> raw r||s (64 bytes) ---

  function derToRaw(der) {
    if (der.length < 8 || der[0] !== 0x30) return null;
    var idx = 2; // skip SEQUENCE header (assume short-form length < 128)
    if (der[1] & 0x80) idx = 2 + (der[1] & 0x7f);
    function readInt() {
      if (der[idx] !== 0x02) return null;
      idx++;
      var len = der[idx]; idx++;
      if (len & 0x80) return null; // long-form lengths unsupported (never produced)
      var bytes = der.slice(idx, idx + len);
      idx += len;
      // Strip leading zero padding
      var i = 0;
      while (i < bytes.length - 1 && bytes[i] === 0) i++;
      bytes = bytes.slice(i);
      while (bytes.length < 32) { // left-pad to 32
        var padded = new Uint8Array(32);
        padded.set(bytes, 32 - bytes.length);
        bytes = padded;
      }
      return bytes;
    }
    var r = readInt();
    var s = readInt();
    if (!r || !s) return null;
    var raw = new Uint8Array(64);
    raw.set(r, 0);
    raw.set(s, 32);
    return raw;
  }

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  // --- Anchor lookup (src/entitlement-keyset.js) ---

  // The embedded keyset module sets globalThis.__aegisgateEntitlementKeyset
  // (browser SW / CommonJS). Read lazily per verification so load order with
  // the verifier module never matters. Tests may inject via _setKeyset.
  var testKeyset = null; // set only by _setKeyset (test hook)

  function getKeyset() {
    if (testKeyset) return testKeyset;
    var g = (typeof globalThis !== 'undefined')
      ? globalThis : (typeof self !== 'undefined' ? self : null);
    return (g && g.__aegisgateEntitlementKeyset) || null;
  }

  // anchorFor: resolve the anchor entry an attestation claims. Returns
  // the anchor value (base64 SEC1) or null when the attestation must be
  // rejected on anchor grounds:
  //   - keyId not anchored (self-asserted / unknown key)
  //   - signature.keyId !== publicKey.keyId (envelope inconsistency)
  //   - payload-carried key differs from the anchor entry (substitution)
  //   - algorithm not ecdsa-p256
  function anchorFor(att) {
    var ks = getKeyset();
    if (!ks) return null;
    var entry = ks.get ? ks.get(att.publicKey.keyId) : ks[att.publicKey.keyId];
    if (!entry || !entry.value) return null;
    if (att.signature.keyId !== att.publicKey.keyId) return null;
    if (att.publicKey.algorithm !== 'ecdsa-p256' ||
        att.signature.algorithm !== 'ecdsa-p256') return null;
    if (att.publicKey.value !== entry.value) return null;
    return entry.value;
  }

  // --- Verification ---

  function isWellFormed(att) {
    return !!(att && att.v === 1 && att.tenantId && att.tier &&
              att.issuedAt && att.expiresAt &&
              att.publicKey && att.publicKey.keyId && att.publicKey.value &&
              att.signature && att.signature.keyId && att.signature.value);
  }

  // --- Phase 6 (PQC surface 6): pqcsign envelope verification ---

  // supportsMLDSA: feature-detect WebCrypto ML-DSA (Chrome 155+
  // stable). Cached: the probe generates a throwaway keypair once
  // per session. Pre-155 browsers (our minimum_chrome_version is
  // 116) reject the algorithm name -> false -> the verifier stays
  // on the ECDSA leg (documented compat window, design doc §4.2).
  // Tests inject a synchronous probe via _setMLDSAProbe.
  var mldsaProbe = null; // cached Promise<boolean>
  var testProbe = null;  // set only by _setMLDSAProbe (test hook)

  function supportsMLDSA() {
    if (testProbe) return Promise.resolve().then(testProbe);
    if (!mldsaProbe) {
      try {
        mldsaProbe = crypto.subtle
          .generateKey({ name: 'ML-DSA-65' }, false, ['verify'])
          .then(function () { return true; })
          .catch(function () { return false; });
      } catch (e) {
        mldsaProbe = Promise.resolve(false);
      }
    }
    return mldsaProbe;
  }

  function bytesToHex(buf) {
    var b = new Uint8Array(buf);
    var out = '';
    for (var i = 0; i < b.length; i++) {
      out += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    }
    return out;
  }

  // envelopeAnchorFor: resolve the anchor entry for one envelope leg.
  // Fail-closed, keyId-matched against the SAME embedded keyset as
  // the attestation leg:
  //   - ML-DSA-65 legs must match an entry with algorithm 'ml-dsa-65'
  //     AND the leg's keyId;
  //   - ECDSA-P256 envelope legs must reuse the attestation's
  //     publicKey keyId and match the anchor value byte-for-byte.
  function envelopeAnchorFor(att, sig) {
    var ks = getKeyset();
    if (!ks || !ks.get) return null;
    if (sig.alg === 'ML-DSA-65') {
      var pq = ks.get(sig.keyId);
      if (!pq || pq.algorithm !== 'ml-dsa-65' || !pq.value) return null;
      return pq.value;
    }
    if (sig.alg === 'ECDSA-P256') {
      if (sig.keyId !== att.publicKey.keyId) return null;
      var ec = ks.get(sig.keyId);
      if (!ec || ec.algorithm !== 'ecdsa-p256' || !ec.value) return null;
      if (ec.value !== att.publicKey.value) return null;
      return ec.value;
    }
    return null; // unknown algorithm: fail closed
  }

  function verifyOneLeg(alg, anchorB64, sigB64, msgBytes) {
    var sigRaw, keyBytes;
    try {
      keyBytes = b64ToBytes(anchorB64);
      sigRaw = b64ToBytes(sigB64);
    } catch (e) {
      return Promise.resolve(false);
    }
    if (alg === 'ECDSA-P256') {
      var raw = derToRaw(sigRaw);
      if (!raw || keyBytes.length !== 65 || keyBytes[0] !== 0x04) {
        return Promise.resolve(false);
      }
      return crypto.subtle
        .importKey('raw', keyBytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
        .then(function (key) {
          return crypto.subtle.verify(
            { name: 'ECDSA', hash: { name: 'SHA-256' } }, key, raw, msgBytes);
        })
        .catch(function () { return false; });
    }
    // ML-DSA-65: raw FIPS-204 public key + raw signature (Chrome 155+).
    return crypto.subtle
      .importKey('raw', keyBytes, { name: 'ML-DSA-65' }, false, ['verify'])
      .then(function (key) {
        return crypto.subtle.verify({ name: 'ML-DSA-65' }, key, sigRaw, msgBytes);
      })
      .catch(function () { return false; });
  }

  // verifyEnvelope: strict verification of the pqcsign dual-sign
  // envelope (Phase 6). Fail-closed at every step:
  //   - structural checks (v, payloadHash, non-empty sigs);
  //   - sha256(PQC payload) MUST equal envelope.payloadHash;
  //   - every leg must be anchored (envelopeAnchorFor) and verify
  //     over the canonical envelope core bytes;
  //   - on an ML-DSA-capable browser the PQ leg is REQUIRED (a
  //     capable browser must not silently accept a downgraded
  //     envelope); a non-capable browser skips the ML-DSA leg and
  //     verifies the ECDSA leg — the documented compat window;
  //   - at least one leg must verify.
  function verifyEnvelope(att) {
    var env = att.pqcEnvelope;
    if (!env || env.v !== 2 || typeof env.payloadHash !== 'string' ||
        !env.iat || !Array.isArray(env.sigs) || env.sigs.length === 0) {
      return Promise.resolve(false);
    }
    var pqcPayload = new TextEncoder().encode(buildPQCPayload(att));
    var msgBytes = new TextEncoder().encode(envelopeSignedBytes(env));
    return crypto.subtle
      .digest('SHA-256', pqcPayload)
      .then(function (digest) {
        if (bytesToHex(digest) !== env.payloadHash) return null; // hash mismatch
        return supportsMLDSA();
      })
      .then(function (mldsaSupported) {
        if (mldsaSupported === null) return false;
        var checks = [];
        var sawPQLeg = false;
        var anyVerified = false;
        for (var i = 0; i < env.sigs.length; i++) {
          var sig = env.sigs[i];
          if (sig.alg !== 'ML-DSA-65' && sig.alg !== 'ECDSA-P256') {
            return false; // unknown algorithm: fail closed
          }
          var anchor = envelopeAnchorFor(att, sig);
          if (!anchor) return false; // unknown keyId: fail closed
          if (sig.alg === 'ML-DSA-65') {
            sawPQLeg = true;
            if (!mldsaSupported) continue; // compat window: PQ leg unverifiable pre-155
          }
          (function (s, a) {
            checks.push(verifyOneLeg(s.alg, a, s.value, msgBytes).then(function (ok) {
              if (ok) anyVerified = true;
              return ok;
            }));
          })(sig, anchor);
        }
        return Promise.all(checks).then(function (results) {
          if (!results.every(function (r) { return r; })) return false;
          if (mldsaSupported && !sawPQLeg) return false; // capable browser, no PQ leg
          return anyVerified;
        });
      })
      .catch(function () { return false; });
  }

  function withinValidity(att, nowMs) {
    var issued = Date.parse(att.issuedAt);
    var expires = Date.parse(att.expiresAt);
    if (isNaN(issued) || isNaN(expires)) return false;
    if (nowMs < issued) return false;          // not yet valid
    if (nowMs > expires + GRACE_MS) return false; // beyond grace
    return true;
  }

  // verifyAttestation: crypto verification only (signature over payload)
  // against the ANCHOR key from src/entitlement-keyset.js — never the
  // payload-carried key. Phase 6: a dual-signed attestation (one
  // carrying a pqcsign envelope) additionally REQUIRES the envelope
  // to verify (verifyEnvelope) — the envelope is covered by the
  // attestation signature, so this is the anti-downgrade bind.
  // Returns Promise<boolean>.
  function verifyAttestation(att) {
    if (!isWellFormed(att)) return Promise.resolve(false);
    var anchored = anchorFor(att);
    if (!anchored) return Promise.resolve(false); // unknown/mismatched key
    var payload = buildPayload(att);
    var data = new TextEncoder().encode(payload);
    var sigRaw;
    try {
      sigRaw = derToRaw(b64ToBytes(att.signature.value));
    } catch (e) {
      return Promise.resolve(false);
    }
    if (!sigRaw) return Promise.resolve(false);
    var pubBytes;
    try {
      pubBytes = b64ToBytes(anchored); // ANCHOR key bytes
    } catch (e) {
      return Promise.resolve(false);
    }
    if (pubBytes.length !== 65 || pubBytes[0] !== 0x04) return Promise.resolve(false);

    return crypto.subtle
      .importKey('raw', pubBytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
      .then(function (key) {
        return crypto.subtle.verify(
          { name: 'ECDSA', hash: { name: 'SHA-256' } },
          key,
          sigRaw,
          data
        );
      })
      .then(function (ok) {
        if (!ok || !att.pqcEnvelope) return ok;
        return verifyEnvelope(att); // PQ leg: required when present
      })
      .catch(function () { return false; });
  }

  // --- Module state + storage ---

  function storageSet(key, value) {
    return new Promise(function (resolve) {
      try {
        chrome.storage.local.set({ [key]: value }, function () { resolve(); });
      } catch (e) { resolve(); }
    });
  }

  function storageGet(key) {
    return new Promise(function (resolve) {
      try {
        chrome.storage.local.get(key, function (items) {
          resolve((items && items[key]) || null);
        });
      } catch (e) { resolve(null); }
    });
  }

  // ingest: accept a candidate attestation (from the IOC pull response
  // or MDM managed config). If it verifies and is newer than the cached
  // one, it becomes the active entitlement. Returns whether the
  // business features are currently unlocked.
  function ingest(att, source) {
    if (!att) return Promise.resolve(false);
    return verifyAttestation(att).then(function (ok) {
      if (!ok) return isUnlocked();
      var now = Date.now();
      if (!withinValidity(att, now)) return isUnlocked();
      var cached = state.attestation;
      var newer = !cached ||
        Date.parse(att.issuedAt) >= Date.parse(cached.issuedAt) ||
        (source === 'pull' && state.source !== 'pull');
      if (newer) {
        state.attestation = att;
        state.verified = true;
        state.source = source;
        storageSet(STORAGE_KEY, att);
      }
      return isUnlocked();
    });
  }

  // ingestWire: accept a raw JSON string (MDM licenseKey carries the
  // attestation JSON exported from GET /api/v1/entitlement).
  function ingestWire(jsonStr, source) {
    if (!jsonStr || typeof jsonStr !== 'string') return Promise.resolve(false);
    try {
      return ingest(JSON.parse(jsonStr), source);
    } catch (e) {
      return Promise.resolve(false);
    }
  }

  // isUnlocked: synchronous business-feature check against the cached,
  // verified attestation (validity window + grace enforced).
  function isUnlocked() {
    var att = state.attestation;
    if (!att || !state.verified) return false;
    return withinValidity(att, Date.now());
  }

  function hasFeature(feature) {
    if (!isUnlocked() || !state.attestation) return false;
    var feats = state.attestation.features || [];
    // Empty features list = tier default set (all business features).
    if (feats.length === 0) return true;
    for (var i = 0; i < feats.length; i++) {
      if (feats[i] === feature) return true;
    }
    return false;
  }

  // init: restore cached entitlement, re-verify it against the ANCHOR
  // (a cached attestation was verified under the regime current at cache
  // time; the anchor must confirm it now), then ingest the MDM licenseKey
  // bootstrap (if present). Returns whether business features are on.
  function init(managed) {
    return storageGet(STORAGE_KEY).then(function (cached) {
      if (cached) {
        return verifyAttestation(cached).then(function (ok) {
          if (!ok) {
            // Not anchor-verifiable anymore (rotated-out key or forged
            // under the old self-asserted regime): drop it.
            state.attestation = null;
            state.verified = false;
            state.source = null;
            return null;
          }
          state.attestation = cached;
          state.verified = true;
          state.source = 'cached';
          return cached;
        });
      }
      return null;
    }).then(function () {
      if (managed && managed.licenseKey) {
        return ingestWire(managed.licenseKey, 'managed');
      }
      return isUnlocked();
    });
  }

  return {
    ingest: ingest,
    ingestWire: ingestWire,
    isUnlocked: isUnlocked,
    hasFeature: hasFeature,
    init: init,
    // P7 telemetry: public feature-detect accessor — the IOC pull
    // reports the WebCrypto ML-DSA capability so the platform can
    // watch the PQ-verify ratio (see ioc-pull.js).
    supportsMLDSA: supportsMLDSA,
    // test hooks
    _buildPayload: buildPayload,
    _derToRaw: derToRaw,
    _buildPQCPayload: buildPQCPayload,
    _envelopeSignedBytes: envelopeSignedBytes,
    _verifyEnvelope: verifyEnvelope,
    _supportsMLDSA: supportsMLDSA,
    _setMLDSAProbe: function (fn) { testProbe = fn; mldsaProbe = null; },
    _setKeyset: function (ks) { testKeyset = ks; },
    _getKeyset: function () { return getKeyset(); },
    _setState: function (att, verified, source) {
      state.attestation = att; state.verified = verified; state.source = source;
    },
    _getState: function () { return state; }
  };
})();

// Export: browser service-worker/global (like ioc-pull.js) + CommonJS for tests.
if (typeof self !== 'undefined') {
  self.__aegisgateEntitlement = ENTITLEMENT;
}
if (typeof globalThis !== 'undefined') {
  globalThis.__aegisgateEntitlement = ENTITLEMENT;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = ENTITLEMENT;
}

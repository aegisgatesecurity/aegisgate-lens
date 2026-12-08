// AegisGate Lens — test/unit/schema-validation.test.mjs
// Unit tests for the telemetry/detection event schema (src/privacy/schema.js).
//
// Exercises every validation branch of validateEvent /
// validateEventMetadata / buildFullEvent and the isValid* helpers,
// including the privacy whitelist (unknown fields are dropped).
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadModule } from '../helpers/load-module.js';

function freshSchema() {
  return loadModule('src/privacy/schema.js', '__lensSchema');
}

function validEvent() {
  return {
    lens_event_version: '0.1.0-beta',
    timestamp: 1700000000,
    domain_hash: '0123456789abcdef',
    facet: 'pii',
    category: 'pii_ssn',
    severity: 'high'
  };
}

// --- validateEvent: happy path ---

test('schema: validateEvent accepts a fully valid event', () => {
  const sc = freshSchema();
  const r = sc.validateEvent(validEvent());
  assert.equal(r.ok, true);
  assert.equal(r.event.category, 'pii_ssn');
  assert.equal(r.event.severity, 'high');
});

test('schema: validateEvent accepts a minimal (required-fields-only) event', () => {
  const sc = freshSchema();
  const r = sc.validateEvent(validEvent());
  assert.equal(r.ok, true);
  // Optional fields are omitted from the cleaned output.
  assert.equal('confidence' in r.event, false);
  assert.equal('user_action' in r.event, false);
  assert.equal('model_version' in r.event, false);
  assert.equal('pattern_id' in r.event, false);
  assert.equal('ml_score' in r.event, false);
  assert.equal('ml_threshold' in r.event, false);
  assert.equal('facet_results' in r.event, false);
});

test('schema: validateEvent accepts every valid optional field', () => {
  const sc = freshSchema();
  const ev = Object.assign(validEvent(), {
    confidence: 0.87,
    user_action: 'redact',
    model_version: 'regex-v1',
    pattern_id: 'credit_card_visa_v1',
    ml_score: 0.42,
    ml_threshold: 0.5,
    facet_results: { pii: 0.9, secrets: 0.1 }
  });
  const r = sc.validateEvent(ev);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.event.confidence, 0.87);
  assert.equal(r.event.user_action, 'redact');
  assert.equal(r.event.model_version, 'regex-v1');
  assert.equal(r.event.pattern_id, 'credit_card_visa_v1');
  assert.equal(r.event.ml_score, 0.42);
  assert.equal(r.event.ml_threshold, 0.5);
  assert.deepEqual(r.event.facet_results, { pii: 0.9, secrets: 0.1 });
});

// --- validateEvent: required-field rejections ---

test('schema: validateEvent rejects non-object input', () => {
  const sc = freshSchema();
  assert.equal(sc.validateEvent(null).ok, false);
  assert.equal(sc.validateEvent('string').ok, false);
  assert.equal(sc.validateEvent(42).ok, false);
});

test('schema: validateEvent rejects a wrong lens_event_version', () => {
  const sc = freshSchema();
  const ev = validEvent();
  ev.lens_event_version = '9.9.9';
  assert.equal(sc.validateEvent(ev).ok, false);
});

test('schema: validateEvent rejects bad timestamps', () => {
  const sc = freshSchema();
  for (const bad of [0, -5, 1.5, '123', undefined, null]) {
    const ev = validEvent();
    ev.timestamp = bad;
    const r = sc.validateEvent(ev);
    assert.equal(r.ok, false, 'timestamp ' + JSON.stringify(bad) + ' must be rejected');
  }
  // A positive integer timestamp is accepted.
  const ok = validEvent();
  assert.equal(sc.validateEvent(ok).ok, true);
});

test('schema: validateEvent rejects malformed domain hashes', () => {
  const sc = freshSchema();
  for (const bad of ['short', '0123456789abcdeG', '0123456789ABCDEF', 1234567890123456, null]) {
    const ev = validEvent();
    ev.domain_hash = bad;
    assert.equal(sc.validateEvent(ev).ok, false,
      'domain_hash ' + JSON.stringify(bad) + ' must be rejected');
  }
});

test('schema: validateEvent rejects an unknown facet', () => {
  const sc = freshSchema();
  const ev = validEvent();
  ev.facet = 'not_a_facet';
  assert.equal(sc.validateEvent(ev).ok, false);
});

test('schema: validateEvent rejects a category from the wrong facet', () => {
  const sc = freshSchema();
  const ev = validEvent();
  ev.category = 'secret_aws_key'; // valid category, wrong facet
  assert.equal(sc.validateEvent(ev).ok, false);
});

test('schema: validateEvent rejects an unknown severity', () => {
  const sc = freshSchema();
  const ev = validEvent();
  ev.severity = 'extreme';
  assert.equal(sc.validateEvent(ev).ok, false);
});

// --- validateEvent: optional-field rejections ---

test('schema: validateEvent rejects out-of-range confidence and ml fields', () => {
  const sc = freshSchema();
  for (const field of ['confidence', 'ml_score', 'ml_threshold']) {
    for (const bad of [-0.01, 1.01, 'high', null]) {
      const ev = validEvent();
      ev[field] = bad;
      assert.equal(sc.validateEvent(ev).ok, false,
        field + '=' + JSON.stringify(bad) + ' must be rejected');
    }
  }
  // Boundary values 0 and 1 are in range.
  for (const field of ['confidence', 'ml_score', 'ml_threshold']) {
    const ev = validEvent();
    ev[field] = field === 'ml_threshold' ? 0 : 1;
    assert.equal(sc.validateEvent(ev).ok, true, field + ' boundary must be accepted');
  }
});

test('schema: validateEvent rejects invalid user_action', () => {
  const sc = freshSchema();
  const ev = validEvent();
  ev.user_action = 'yolo';
  assert.equal(sc.validateEvent(ev).ok, false);
});

test('schema: validateEvent rejects non-string model_version and pattern_id', () => {
  const sc = freshSchema();
  const ev1 = validEvent();
  ev1.model_version = 7;
  assert.equal(sc.validateEvent(ev1).ok, false);
  const ev2 = validEvent();
  ev2.pattern_id = {};
  assert.equal(sc.validateEvent(ev2).ok, false);
});

test('schema: validateEvent rejects a non-object facet_results', () => {
  const sc = freshSchema();
  const ev = validEvent();
  ev.facet_results = 'not an object';
  assert.equal(sc.validateEvent(ev).ok, false);
  const ev2 = validEvent();
  ev2.facet_results = null;
  assert.equal(sc.validateEvent(ev2).ok, false);
});

// --- Privacy whitelist ---

test('schema: validateEvent drops unknown fields (privacy whitelist)', () => {
  const sc = freshSchema();
  const ev = Object.assign(validEvent(), {
    prompt_text: 'the user prompt must never survive validation',
    page_url: 'https://evil.example/',
    user_id: 'u-123',
    cookies: 'session=abc'
  });
  const r = sc.validateEvent(ev);
  assert.equal(r.ok, true);
  assert.equal('prompt_text' in r.event, false);
  assert.equal('page_url' in r.event, false);
  assert.equal('user_id' in r.event, false);
  assert.equal('cookies' in r.event, false);
  // The cleaned event carries exactly the whitelisted keys.
  assert.deepEqual(Object.keys(r.event).sort(), [
    'category', 'domain_hash', 'facet', 'lens_event_version', 'severity', 'timestamp'
  ]);
});

// --- validateEventMetadata ---

test('schema: validateEventMetadata accepts valid metadata', () => {
  const sc = freshSchema();
  const r = sc.validateEventMetadata({ facet: 'secrets', category: 'secret_jwt', severity: 'low' });
  assert.equal(r.ok, true);
});

test('schema: validateEventMetadata rejects non-objects, bad facets, and bad severities', () => {
  const sc = freshSchema();
  assert.equal(sc.validateEventMetadata(null).ok, false);
  assert.equal(sc.validateEventMetadata('x').ok, false);
  assert.equal(sc.validateEventMetadata({ facet: 'nope', category: 'x', severity: 'low' }).ok, false);
  assert.equal(sc.validateEventMetadata({ facet: 'pii', category: 'pii_ssn', severity: 'meh' }).ok, false);
  // A category from another facet is rejected with a descriptive error.
  const bad = sc.validateEventMetadata({ facet: 'pii', category: 'secret_jwt', severity: 'low' });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /not valid for facet pii/);
});

// --- buildFullEvent ---

test('schema: buildFullEvent assembles and validates a full event', () => {
  const sc = freshSchema();
  const r = sc.buildFullEvent(
    { facet: 'xss', category: 'xss_script_tag', severity: 'critical', confidence: 1.0, pattern_id: 'xss_v1' },
    1700000001,
    'fedcba9876543210');
  assert.equal(r.ok, true);
  assert.equal(r.event.timestamp, 1700000001);
  assert.equal(r.event.domain_hash, 'fedcba9876543210');
  assert.equal(r.event.facet, 'xss');
  assert.equal(r.event.confidence, 1.0);
  assert.equal(r.event.pattern_id, 'xss_v1');
});

test('schema: buildFullEvent propagates validation failures (bad hash / bad metadata)', () => {
  const sc = freshSchema();
  assert.equal(sc.buildFullEvent(
    { facet: 'xss', category: 'xss_script_tag', severity: 'critical' },
    1700000001, 'not-a-hash').ok, false);
  assert.equal(sc.buildFullEvent(
    { facet: 'xss', category: 'pii_ssn', severity: 'critical' }, // wrong-facet category
    1700000001, '0123456789abcdef').ok, false);
});

// --- isValid* helpers ---

test('schema: isValidFacet / isValidSeverity / isValidUserAction membership', () => {
  const sc = freshSchema();
  assert.equal(sc.isValidFacet('pii'), true);
  assert.equal(sc.isValidFacet('attack_patterns'), true);
  assert.equal(sc.isValidFacet('made_up'), false);
  for (const sev of sc.VALID_SEVERITIES) assert.equal(sc.isValidSeverity(sev), true);
  assert.equal(sc.isValidSeverity('urgent'), false);
  for (const a of sc.VALID_USER_ACTIONS) assert.equal(sc.isValidUserAction(a), true);
  assert.equal(sc.isValidUserAction('delete_everything'), false);
});

test('schema: isValidCategory handles valid, cross-facet, and unknown facets', () => {
  const sc = freshSchema();
  assert.equal(sc.isValidCategory('secrets', 'secret_aws_key'), true);
  assert.equal(sc.isValidCategory('pii', 'secret_aws_key'), false);
  assert.equal(sc.isValidCategory('made_up_facet', 'anything'), false);
});

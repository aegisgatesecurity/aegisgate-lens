// AegisGate Lens — test/unit/dismiss-storage-edge.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): dismiss.js storage edge paths
// against a controllable chrome.storage mock — session-area
// preference, chrome.runtime.lastError branches (including the
// "Extension context invalidated" reload race), GC of expired
// entries, clearAll, and the defensive catch blocks.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource, resetGlobals } from '../helpers/load-module.js';
import { MockStorage, resetMockChrome } from '../helpers/mock-chrome.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const DISMISS_SRC = readFileSync(join(LENS_ROOT, 'src/util/dismiss.js'), 'utf8');
const CONSTANTS_SRC = readFileSync(join(LENS_ROOT, 'src/util/constants.js'), 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Fresh dismiss module with a controllable chrome.storage.
 * opts.session: install chrome.storage.session (preferred area)
 * opts.failGet / failSet / failRemove: 'eci' | 'other' | 'throw'
 */
function freshDismiss(opts) {
  opts = opts || {};
  resetGlobals();
  const chrome = resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com' });
  runModuleSource(CONSTANTS_SRC, join(LENS_ROOT, 'src/util/constants.js'));

  if (opts.session) {
    chrome.storage.session = new MockStorage();
  }
  const area = opts.session ? chrome.storage.session : chrome.storage.local;
  const originalGet = area.get.bind(area);
  const originalSet = area.set.bind(area);
  const originalRemove = area.remove.bind(area);

  if (opts.failGet) {
    area.get = (keys, cb) => {
      if (opts.failGet === 'throw') throw new Error('storage exploded');
      chrome.runtime.lastError = {
        message: opts.failGet === 'eci' ? 'Extension context invalidated' : 'other failure'
      };
      if (cb) setTimeout(() => cb({}), 0);
    };
  }
  if (opts.failSet) {
    area.set = (obj, cb) => {
      if (opts.failSet === 'throw') throw new Error('quota exploded');
      chrome.runtime.lastError = {
        message: opts.failSet === 'eci' ? 'Extension context invalidated' : 'write failed'
      };
      if (cb) setTimeout(() => cb(), 0);
    };
  }
  if (opts.failRemove) {
    area.remove = (keys, cb) => {
      if (opts.failRemove === 'throw') throw new Error('remove exploded');
      chrome.runtime.lastError = { message: 'remove failed' };
      if (cb) setTimeout(() => cb(), 0);
    };
  }

  runModuleSource(DISMISS_SRC, join(LENS_ROOT, 'src/util/dismiss.js'));
  const dismiss = globalThis.__lensDismiss;
  return {
    chrome, dom, dismiss, area,
    restore() {
      area.get = originalGet;
      area.set = originalSet;
      area.remove = originalRemove;
      chrome.runtime.lastError = null;
    }
  };
}

const DH = 'abc123def4566789';

test('dismiss: prefers chrome.storage.session when present', async () => {
  const d = freshDismiss({ session: true });
  const ok = await d.dismiss.dismiss(DH, 'pii_email', 'pii_email_v1', null, null);
  assert.equal(ok, true);
  // Stored in the SESSION area, not local
  assert.ok(d.chrome.storage.session._data['aegisgate_lens_dismissals'],
    'written to session storage');
  assert.ok(!d.chrome.storage.local._data['aegisgate_lens_dismissals'],
    'local storage untouched');
  // isDismissed reads it back from the session area
  const entry = await d.dismiss.isDismissed(DH, 'pii_email', 'pii_email_v1');
  assert.ok(entry, 'read back from session area');
});

test('dismiss: full round trip — dismiss, read, TTL, listActive, clearAll', async () => {
  const d = freshDismiss();
  const ok = await d.dismiss.dismiss(DH, 'pii_credit_card', 'pii_credit_card_visa_v1',
    'own_data', { category: 'pii_credit_card' });
  assert.equal(ok, true);
  const entry = await d.dismiss.isDismissed(DH, 'pii_credit_card', 'pii_credit_card_visa_v1');
  assert.equal(entry.reason, 'own_data');
  assert.equal(entry.opt_in, true);
  assert.ok(entry.expires_at > Date.now());
  assert.deepEqual(entry.fp_report, { category: 'pii_credit_card' });

  const active = await d.dismiss.listActive();
  assert.equal(Object.keys(active).length, 1);

  const cleared = await d.dismiss.clearAll();
  assert.equal(cleared, true);
  assert.equal(Object.keys(await d.dismiss.listActive()).length, 0);
});

test('dismiss: expired entries are GC-ed on read and persisted back', async () => {
  const d = freshDismiss();
  // Seed an already-expired dismissal
  const all = {};
  all[DH + ':pii_email:pii_email_v1'] = {
    dismissed_at: Date.now() - 90000,
    expires_at: Date.now() - 1000,
    reason: null, opt_in: false, fp_report: null
  };
  all[DH + ':pii_phone:pii_phone_v1'] = {
    dismissed_at: Date.now(),
    expires_at: Date.now() + 1000,
    reason: null, opt_in: false, fp_report: null
  };
  d.area._data['aegisgate_lens_dismissals'] = all;

  const gone = await d.dismiss.isDismissed(DH, 'pii_email', 'pii_email_v1');
  assert.equal(gone, null, 'expired entry dropped');
  // The GC-ed map was persisted (L-3 fix path)
  const kept = await d.dismiss.listActive();
  assert.equal(Object.keys(kept).length, 1, 'only the live entry kept');
  assert.ok(kept[DH + ':pii_phone:pii_phone_v1']);
});

test('dismiss: getAll with "Extension context invalidated" resolves empty (reload race)', async () => {
  const d = freshDismiss({ failGet: 'eci' });
  const all = await d.dismiss.isDismissed(DH, 'pii_email', 'pii_email_v1');
  assert.equal(all, null);
  d.restore();
});

test('dismiss: getAll with a generic lastError resolves empty', async () => {
  const d = freshDismiss({ failGet: 'other' });
  assert.equal(await d.dismiss.isDismissed(DH, 'pii_email', 'pii_email_v1'), null);
  d.restore();
});

test('dismiss: getAll catching a synchronous storage throw resolves empty', async () => {
  const d = freshDismiss({ failGet: 'throw' });
  assert.equal(await d.dismiss.isDismissed(DH, 'pii_email', 'pii_email_v1'), null);
  d.restore();
});

test('dismiss: saveAll failures resolve false (both error flavors)', async () => {
  for (const flavor of ['eci', 'other', 'throw']) {
    const d = freshDismiss({ failSet: flavor });
    const ok = await d.dismiss.dismiss(DH, 'pii_email', 'pii_email_v1', null, null);
    assert.equal(ok, false, 'save failed for flavor ' + flavor);
    d.restore();
  }
});

test('dismiss: clearAll failure paths resolve false', async () => {
  for (const flavor of ['other', 'throw']) {
    const d = freshDismiss({ failRemove: flavor });
    const ok = await d.dismiss.clearAll();
    assert.equal(ok, false, 'clearAll failed for flavor ' + flavor);
    d.restore();
  }
});

test('dismiss: buildKey rejects null parts; dismiss with no key is a no-op', async () => {
  const d = freshDismiss();
  assert.equal(d.dismiss.buildKey(null, 'pii_email', 'p'), null);
  assert.equal(d.dismiss.buildKey(DH, null, 'p'), null);
  // Pattern id defaults to the _nopattern_ sentinel
  assert.equal(d.dismiss.buildKey(DH, 'pii_email'),
    DH + ':pii_email:_nopattern_');
  const ok = await d.dismiss.dismiss(null, 'pii_email', 'p', null, null);
  assert.equal(ok, false, 'no key → nothing persisted');
});

test('dismiss: no chrome at all — reads are empty, writes are false', async () => {
  const d = freshDismiss();
  delete globalThis.chrome;
  assert.equal(await d.dismiss.isDismissed(DH, 'pii_email', 'p'), null);
  assert.equal(await d.dismiss.dismiss(DH, 'pii_email', 'p', null, null), false);
  assert.equal(await d.dismiss.clearAll(), false);
  const active = await d.dismiss.listActive();
  assert.deepEqual(active, {});
});

test('dismiss: buildFPReport shapes the sanitized payload', async () => {
  const d = freshDismiss();
  assert.equal(d.dismiss.buildFPReport(null, DH, 'x'), null);
  const ev = {
    facet: 'pii', category: 'pii_credit_card', severity: 'high',
    ml_score: 0.42, ml_threshold: 0.5,
    matches: [{ cardType: 'visa' }]
  };
  const rep = d.dismiss.buildFPReport(ev, DH, 'test_data');
  assert.equal(rep.domain_hash, DH);
  assert.equal(rep.category, 'pii_credit_card');
  assert.equal(rep.pattern_id, 'pii_credit_card_visa_v1');
  assert.equal(rep.reason, 'test_data');
  assert.equal(rep.ml_score, 0.42);
  assert.equal(rep.ml_threshold, 0.5);
  assert.equal(typeof rep.timestamp, 'number');
  // No matches → bare category pattern id
  const rep2 = d.dismiss.buildFPReport({ facet: 'secrets', category: 'secrets_aws' }, DH, null);
  assert.equal(rep2.pattern_id, 'secrets_aws_v1');
  assert.equal(rep2.reason, null);
});

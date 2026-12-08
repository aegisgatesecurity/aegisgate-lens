// AegisGate Lens — test/unit/banner-lifecycle-dom.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): banner-ui-lifecycle.js against
// the shared mock-dom stub. The banner element is built by the REAL
// banner-ui-html builders and parsed by the stub's HTML parser, so
// these tests assert the actual DOM behavior: element injected under
// document.body, hidden class toggled, click delegation routing to
// handleAction/handleDismissAction, Esc/Tab keyboard handling, dismiss
// form insertion/removal, primer lifecycle, and the focus trap.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource, resetGlobals } from '../helpers/load-module.js';
import { resetMockChrome } from '../helpers/mock-chrome.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const CHAIN = [
  'src/util/constants.js',
  'src/util/logger.js',
  'src/util/banner-icons.js',
  'src/util/banner-ui-formatters.js',
  'src/util/banner-ui-html.js',
  'src/util/banner-ui-lifecycle.js',
  'src/util/banner-ui.js'          // aggregator loads LAST (aggregates lifecycle)
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const EVT = {
  facet: 'pii', category: 'pii_email', severity: 'high',
  sample: 'a@b.com', value: 'a@b.com', index: 0, matches: []
};

/**
 * Load the full banner stack into a fresh DOM.
 * opts.loadDismiss: also load the REAL dismiss module.
 */
function freshBanner(opts) {
  opts = opts || {};
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({
    hostname: 'chatgpt.com',
    bodyHTML: '<div id="composer"><div id="prompt-textarea" contenteditable="true"></div></div>'
  });
  for (const f of CHAIN) {
    // The real dismiss module must be on globalThis BEFORE the
    // lifecycle sub-file loads (it captures __lensDismiss at IIFE
    // evaluation time).
    if (f === 'src/util/banner-ui-lifecycle.js' && opts.loadDismiss) {
      runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/dismiss.js'), 'utf8'),
        join(LENS_ROOT, 'src/util/dismiss.js'));
    }
    runModuleSource(readFileSync(join(LENS_ROOT, f), 'utf8'), join(LENS_ROOT, f));
  }
  const lifecycle = globalThis.__lensBannerUI_lifecycle;
  const actions = [];
  return {
    dom, lifecycle, actions,
    show: (events, o) => lifecycle.show(events, o),
    opts: () => ({ onAction: (a, p) => actions.push({ a, p }) }),
    bannerEl: () => lifecycle.getElement()
  };
}

// ----------------------------------------------------------------------

test('banner lifecycle: show injects a real element under document.body', async () => {
  const b = freshBanner();
  b.show([EVT], b.opts());
  const el = b.bannerEl();
  assert.ok(el, 'element created');
  assert.equal(el.parentNode, b.dom.document.body, 'attached to body');
  assert.ok(!el.classList.contains('hidden'), 'hidden class removed');
  assert.equal(b.lifecycle.isVisible(), true);
  // The REAL banner HTML was parsed: header + action buttons
  assert.ok(el.querySelector('.lens-header'));
  assert.ok(el.querySelector('.lens-actions'));
  assert.equal(el.querySelectorAll('[data-action="cancel"]').length, 1);
  assert.equal(el.querySelectorAll('.lens-item').length, 1);
  const st = b.lifecycle.getState();
  assert.equal(st.isVisible, true);
  assert.equal(st.hasElement, true);
  assert.equal(st.eventCount, 1);
});

test('banner lifecycle: show with no/empty events is refused', async () => {
  const b = freshBanner();
  b.show([], b.opts());
  b.show(null, b.opts());
  assert.equal(b.bannerEl(), null);
  assert.equal(b.lifecycle.isVisible(), false);
});

test('banner lifecycle: second show REPLACES content (no accumulation)', async () => {
  const b = freshBanner();
  b.show([EVT], b.opts());
  b.show([EVT, Object.assign({}, EVT, { category: 'pii_phone' })], b.opts());
  const el = b.bannerEl();
  assert.equal(el.querySelectorAll('.lens-item').length, 2);
  // No stale copies of the action row from the first render
  assert.equal(el.querySelectorAll('.lens-actions').length, 1);
});

test('banner lifecycle: hide removes the element after the animation delay', async () => {
  const b = freshBanner();
  b.show([EVT], b.opts());
  const el = b.bannerEl();
  b.lifecycle.hide();
  assert.equal(b.lifecycle.isVisible(), false);
  assert.ok(el.classList.contains('lens-hiding'), 'hiding class applied');
  await sleep(260);
  assert.ok(el.classList.contains('hidden'), 'hidden class applied');
  assert.equal(el.parentNode, null, 'removed from the DOM');
  // hide() when already hidden is a no-op
  b.lifecycle.hide();
});

test('banner lifecycle: cancel button click hides the banner', async () => {
  const b = freshBanner();
  const opts = b.opts();
  b.show([EVT], opts);
  const cancelBtn = b.bannerEl().querySelector('[data-action="cancel"]');
  cancelBtn.click();
  assert.deepEqual(b.actions.map((x) => x.a), ['cancel']);
  await sleep(260);
  assert.equal(b.bannerEl().parentNode, null, 'banner gone from the DOM');
});

test('banner lifecycle: Esc keydown cancels; auto-focus fires on show', async () => {
  const b = freshBanner();
  const opts = b.opts();
  b.show([EVT], opts);
  await sleep(10); // auto-focus setTimeout(0)
  const el = b.bannerEl();
  assert.ok(b.dom.document.activeElement, 'auto-focus picked a focusable');
  const ev = new b.dom.Event('keydown', { key: 'Escape', keyCode: 27 });
  el.dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, 'Esc default prevented');
  assert.deepEqual(b.actions.map((x) => x.a), ['cancel']);
});

test('banner lifecycle: Tab is trapped between first and last focusable', async () => {
  const b = freshBanner();
  b.show([EVT], b.opts());
  await sleep(10);
  const el = b.bannerEl();
  const focusables = el.querySelectorAll(
    'button, [href], input, [tabindex]:not([tabindex="-1"])');
  assert.ok(focusables.length >= 2, 'has focusables: ' + focusables.length);
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  // Tab on the last focusable wraps to the first
  last.focus();
  const ev = new b.dom.Event('keydown', { key: 'Tab', keyCode: 9, shiftKey: false });
  el.dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, 'Tab default prevented');
  assert.equal(b.dom.document.activeElement, first, 'focus wrapped to first');
  // Shift-Tab on the first focusable wraps to the last
  first.focus();
  const ev2 = new b.dom.Event('keydown', { key: 'Tab', keyCode: 9, shiftKey: true });
  el.dispatchEvent(ev2);
  assert.equal(b.dom.document.activeElement, last, 'focus wrapped to last');
  // Tab in the middle of the banner is NOT trapped
  const mid = focusables[Math.floor(focusables.length / 2)];
  mid.focus();
  const ev3 = new b.dom.Event('keydown', { key: 'Tab', keyCode: 9, shiftKey: false });
  el.dispatchEvent(ev3);
  assert.ok(!ev3.defaultPrevented);
});

test('banner lifecycle: dismiss action records dismissal then hides', async () => {
  const b = freshBanner({ loadDismiss: true });
  const chrome = globalThis.chrome;
  const opts = Object.assign(b.opts(), { domainHash: 'dhash1' });
  b.show([EVT], opts);
  b.bannerEl().querySelector('[data-action="dismiss"]').click();
  await sleep(260);
  // The dismissal was persisted under the canonical storage key
  const stored = chrome.storage.local._data['aegisgate_lens_dismissals'];
  assert.ok(stored, 'dismissal stored');
  const key = Object.keys(stored)[0];
  assert.ok(key.startsWith('dhash1:pii_email:'), 'key = ' + key);
  assert.equal(stored[key].reason, null, 'private dismissal has no reason');
  assert.deepEqual(b.actions.map((x) => x.a), ['dismiss']);
});

test('banner lifecycle: dismiss without domainHash warns and still hides', async () => {
  const b = freshBanner({ loadDismiss: true });
  b.show([EVT], b.opts()); // no domainHash
  b.bannerEl().querySelector('[data-action="dismiss"]').click();
  await sleep(10);
  assert.equal(b.lifecycle.isVisible(), false);
});

test('banner lifecycle: false-positive flow — form shown, checkbox read, submitted', async () => {
  const b = freshBanner({ loadDismiss: true });
  const chrome = globalThis.chrome;
  const opts = Object.assign(b.opts(), { domainHash: 'dhash2' });
  b.show([EVT], opts);
  const el = b.bannerEl();

  // 1. Click "This is a false positive" → the form appears inline
  el.querySelector('[data-action="false-positive"]').click();
  const form = el.querySelector('.lens-dismiss');
  assert.ok(form, 'dismiss form inserted');
  assert.equal(form.getAttribute('data-aegisgate-lens'), null); // static HTML
  assert.ok(form._scrolledIntoView, 'form scrolled into view');
  // Inserted AFTER the actions row
  assert.ok(form.previousSibling && form.previousSibling.classList.contains('lens-actions'));

  // 2. Check the "own data" reason and submit (opt-in path)
  const boxes = form.querySelectorAll('input[type="checkbox"]');
  assert.equal(boxes.length, 3);
  boxes[1].checked = true;
  form.querySelector('[data-dismiss-action="submit"]').click();
  await sleep(30);

  // 3. Dismissal recorded with the reason + FP report payload
  const stored = chrome.storage.local._data['aegisgate_lens_dismissals'];
  const key = Object.keys(stored)[0];
  assert.equal(stored[key].reason, 'own_data');
  assert.equal(stored[key].opt_in, true);
  assert.ok(stored[key].fp_report, 'FP report stored');
  assert.equal(stored[key].fp_report.domain_hash, 'dhash2');
  assert.equal(stored[key].fp_report.reason, 'own_data');

  // 4. onAction got fp_reports (fired when the dismissals resolve)
  // AND dismiss_optin (fired after) — real production order.
  assert.deepEqual(b.actions.map((x) => x.a), ['fp_reports', 'dismiss_optin']);
  const fp = b.actions.find((x) => x.a === 'fp_reports');
  assert.equal(fp.p.reports.length, 1);
  assert.equal(fp.p.reports[0].pattern_id, 'pii_email_v1');
});

test('banner lifecycle: false-positive cancel just hides the form', async () => {
  const b = freshBanner();
  b.show([EVT], b.opts());
  const el = b.bannerEl();
  el.querySelector('[data-action="false-positive"]').click();
  assert.ok(el.querySelector('.lens-dismiss'));
  el.querySelector('[data-dismiss-action="cancel"]').click();
  assert.equal(el.querySelector('.lens-dismiss'), null, 'form removed');
  assert.equal(b.lifecycle.isVisible(), true, 'banner still visible');
  // Explicit hideDismissForm / showDismissForm without an element: no-op
  b.lifecycle.hideDismissForm();
});

test('banner lifecycle: private dismiss routes onAction(dismiss)', async () => {
  const b = freshBanner({ loadDismiss: true });
  const opts = Object.assign(b.opts(), { domainHash: 'dh3' });
  b.show([EVT], opts);
  const el = b.bannerEl();
  el.querySelector('[data-action="false-positive"]').click();
  el.querySelector('[data-dismiss-action="private"]').click();
  await sleep(30);
  assert.deepEqual(b.actions.map((x) => x.a), ['dismiss']);
  assert.equal(b.lifecycle.isVisible(), false);
});

test('banner lifecycle: submit without a checked reason defaults to own_data', async () => {
  const b = freshBanner({ loadDismiss: true });
  const chrome = globalThis.chrome;
  const opts = Object.assign(b.opts(), { domainHash: 'dh4' });
  b.show([EVT], opts);
  const el = b.bannerEl();
  el.querySelector('[data-action="false-positive"]').click();
  el.querySelector('[data-dismiss-action="submit"]').click();
  await sleep(30);
  const stored = chrome.storage.local._data['aegisgate_lens_dismissals'];
  const key = Object.keys(stored)[0];
  assert.equal(stored[key].reason, 'own_data');
});

test('banner lifecycle: primer renders fail-open; primer-dismiss removes the line', async () => {
  const b = freshBanner();
  // No chrome.storage at all → onboardStatus 'failed' → fail-open primer
  delete globalThis.chrome;
  b.show([EVT], b.opts());
  let el = b.bannerEl();
  assert.ok(el.querySelector('.lens-primer'), 'primer rendered (fail-open)');
  // Click the primer × — banner stays, primer line is removed
  el.querySelector('[data-action="primer-dismiss"]').click();
  assert.ok(!el.querySelector('.lens-primer'), 'primer removed');
  assert.equal(b.lifecycle.isVisible(), true, 'banner still visible');
  // Without storage the ONBOARDED flag can never persist, so the
  // documented fail-open behavior renders the primer again on the
  // next show (a real browser always has chrome.storage, where the
  // cached flag suppresses it — covered by the next test).
  b.show([EVT], b.opts());
  el = b.bannerEl();
  assert.ok(el.querySelector('.lens-primer'), 'fail-open: primer re-rendered');
});

test('banner lifecycle: primer skipped when already onboarded (storage)', async () => {
  const b = freshBanner();
  const chrome = globalThis.chrome;
  // Pre-seed the ONBOARDED flag so readOnboardedFlag's async read
  // caches 'done' before the first show
  b.show([EVT], b.opts());          // kick 1: starts async read ('pending')
  await sleep(20);                  // async read completes → 'done'
  b.show([EVT], b.opts());          // kick 2: cached 'done' → no primer
  const el = b.bannerEl();
  assert.ok(!el.querySelector('.lens-primer'), 'no primer on 2nd show');
  // writeOnboardedFlag ran on the first show → flag persisted
  assert.equal(chrome.storage.local._data['aegisgate_lens_onboarded'], true);
});

test('banner lifecycle: handleAction passes the action straight through', async () => {
  const b = freshBanner();
  const opts = b.opts();
  b.show([EVT], opts);
  b.lifecycle.handleAction('send', opts);
  assert.deepEqual(b.actions.map((x) => x.a), ['send']);
  assert.equal(b.lifecycle.isVisible(), false);
  // onAction that throws must not break hide()
  const opts2 = { onAction: () => { throw new Error('consumer bug'); } };
  b.show([EVT], opts2);
  b.lifecycle.handleAction('cancel', opts2);
  assert.equal(b.lifecycle.isVisible(), false);
});

test('banner lifecycle: showDismissForm with a missing actions row is a no-op', async () => {
  const b = freshBanner();
  b.lifecycle.showDismissForm(b.opts());
  // No banner element at all → still a no-op
  assert.equal(b.bannerEl(), null);
});

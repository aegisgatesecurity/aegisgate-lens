// AegisGate Lens — test/unit/content-cs.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): content.js against the shared
// mock-dom stub. content.js is a side-effect IIFE; the onDetect /
// onSendIntercept callbacks are captured via a stub prompt-detect
// module, and banner actions are driven through the real onAction
// callback the module hands to bannerUI.show().
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource, resetGlobals } from '../helpers/load-module.js';
import { resetMockChrome } from '../helpers/mock-chrome.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const CONTENT_SRC = readFileSync(join(LENS_ROOT, 'src/content.js'), 'utf8');
const SELECTORS_SRC = readFileSync(join(LENS_ROOT, 'src/util/selectors.js'), 'utf8');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const CHATGPT_BODY = `
  <div id="composer">
    <div id="prompt-textarea" contenteditable="true">initial</div>
    <button data-testid="send-button" aria-label="Send">go</button>
  </div>
`;

/**
 * Fresh content-script environment.
 *
 * @param {object} opts
 *   - modules: which stub globals to install (schema, domainHash,
 *     promptDetect (capturing stub), selectors (real), bannerUI,
 *     dismiss, policy, dispatcher, logger)
 *   - hostname, readyState, bodyHTML
 */
function freshContent(opts) {
  opts = opts || {};
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({
    hostname: opts.hostname || 'chatgpt.com',
    readyState: opts.readyState || 'complete',
    bodyHTML: opts.bodyHTML || CHATGPT_BODY
  });

  const captured = { initOpts: null, initCalls: 0, shows: [], hides: 0,
    dismissed: [], fpReports: [] };

  if (opts.logger !== false) {
    globalThis.__lensLogger = opts.logger || {
      info: (m) => (captured.logs_info = (captured.logs_info || []).concat([m])),
      warn: (m) => (captured.logs_warn = (captured.logs_warn || []).concat([m])),
      error: (m, e) => (captured.logs_error = (captured.logs_error || []).concat([m]))
    };
  } else {
    delete globalThis.__lensLogger;
  }
  if (opts.schema !== false) {
    globalThis.__lensSchema = opts.schema || { SCHEMA_VERSION: '1.0.0' };
  } else { delete globalThis.__lensSchema; }
  if (opts.domainHash !== false) {
    globalThis.__lensDomainHash = opts.domainHash ||
      { computeDomainHash: () => Promise.resolve('dhash123') };
  } else { delete globalThis.__lensDomainHash; }
  if (opts.selectors !== false) {
    runModuleSource(SELECTORS_SRC, join(LENS_ROOT, 'src/util/selectors.js'));
  } else { delete globalThis.__lensSelectors; }
  if (opts.promptDetect !== false) {
    globalThis.__lensPromptDetect = opts.promptDetect || {
      init: (o) => { captured.initOpts = o; captured.initCalls++; return true; }
    };
  } else { delete globalThis.__lensPromptDetect; }
  if (opts.bannerUI !== false) {
    globalThis.__lensBannerUI = opts.bannerUI || {
      show: (events, o) => captured.shows.push({ events, opts: o }),
      hide: () => { captured.hides++; }
    };
  } else { delete globalThis.__lensBannerUI; }
  if (opts.dismiss !== false) {
    globalThis.__lensDismiss = opts.dismiss ||
      { isDismissed: async () => null };
  } else { delete globalThis.__lensDismiss; }
  if (opts.policy !== undefined) globalThis.__lensPolicy = opts.policy;
  else delete globalThis.__lensPolicy;
  if (opts.dispatcher !== undefined) globalThis.__lensDispatcher = opts.dispatcher;
  else delete globalThis.__lensDispatcher;

  // Optional kill switch BEFORE load (M-2: checked before init)
  if (opts.disabled) globalThis.__lensDisabled = true;
  else delete globalThis.__lensDisabled;

  runModuleSource(CONTENT_SRC, join(LENS_ROOT, 'src/content.js'));
  return { dom, captured, window: dom.window, document: dom.document };
}

function detection(category, value, index) {
  return {
    facet: 'pii', category: category || 'pii_email',
    severity: 'high', sample: value || 'a@b.com', value: value || 'a@b.com',
    index: (index === undefined ? 0 : index), matches: []
  };
}

// ----------------------------------------------------------------------

test('content: init happy path wires callbacks + exposes __lens_cs', async () => {
  const c = freshContent({
    dispatcher: { detect: () => ({ events: [] }) }
  });
  await sleep(20);
  const cs = c.window.__lens_cs;
  assert.ok(cs, 'window.__lens_cs exposed');
  assert.equal(cs.hostname, 'chatgpt.com');
  assert.equal(cs.domainHash, 'dhash123');
  assert.equal(cs.schemaVersion, '1.0.0');
  assert.equal(typeof cs.detect, 'function');
  assert.equal(typeof cs.showBanner, 'function');
  assert.equal(c.captured.initCalls, 1);
  assert.equal(typeof c.captured.initOpts.onDetect, 'function');
  assert.equal(typeof c.captured.initOpts.onSendIntercept, 'function');
});

test('content: onSendIntercept cancels the send', async () => {
  const c = freshContent();
  await sleep(20);
  const dec = c.captured.initOpts.onSendIntercept([detection()], 'text');
  assert.equal(dec.action, 'cancel');
  assert.equal(dec.reason, 'detections');
});

test('content: onDetect shows the banner with real DOM wiring', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'my prompt a@b.com');
  assert.equal(c.captured.shows.length, 1);
  const s = c.captured.shows[0];
  assert.equal(s.events.length, 1);
  assert.equal(s.opts.domainHash, 'dhash123');
  assert.ok(String(s.opts.learnMoreUrl).includes('aegisgate-lens'));
  assert.equal(typeof s.opts.onAction, 'function');
});

test('content: onDetect with no events hides the banner', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([], '');
  assert.equal(c.captured.hides, 1);
  assert.equal(c.captured.shows.length, 0);
});

test('content: onDetect without bannerUI warns and does not throw', async () => {
  const c = freshContent({ bannerUI: false });
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  assert.ok(c.captured.logs_warn.some((m) => m.includes('bannerUI not available')));
});

test('content: onDetect records masked diagnostics on __lens_cs (no raw text)', async () => {
  const c = freshContent();
  await sleep(20);
  c.window.__lens_cs = {}; // simulate an existing diagnostic handle
  await c.captured.initOpts.onDetect([detection()], 'secret prompt text');
  assert.equal(c.window.__lens_cs.lastDetections.length, 1);
  assert.equal(c.window.__lens_cs.lastTextLength, 'secret prompt text'.length);
  assert.ok(c.window.__lens_cs.lastDetectedAt > 0);
  // L-1: the raw text is NOT exposed
  assert.equal(c.window.__lens_cs.lastValue, undefined);
});

test('content: onDetect hides the banner when every event is dismissed', async () => {
  const c = freshContent({
    dismiss: { isDismissed: async () => ({ expires_at: Date.now() + 1000 }) }
  });
  await sleep(20);
  await c.captured.initOpts.onDetect([detection(), detection('pii_phone', '555', 3)], 'x');
  assert.equal(c.captured.hides, 1);
  assert.equal(c.captured.shows.length, 0);
});

test('content: onDetect shows when at least one event is NOT dismissed', async () => {
  const c = freshContent({
    dismiss: {
      isDismissed: async (dh, cat, pid) =>
        cat === 'pii_email' ? { expires_at: 1 } : null
    }
  });
  await sleep(20);
  await c.captured.initOpts.onDetect([detection(), detection('pii_phone', '555', 3)], 'x');
  assert.equal(c.captured.shows.length, 1);
});

test('content: onDetect with active policy — preScan adds a synthetic event', async () => {
  const synth = detection('policy_block', 'admin', 0);
  const c = freshContent({
    policy: {
      isActive: () => true,
      preScan: () => synth,
      filterEvents: (evs) => evs
    }
  });
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  assert.equal(c.captured.shows.length, 1);
  assert.equal(c.captured.shows[0].events.length, 2);
  assert.ok(c.captured.shows[0].events.includes(synth));
});

test('content: onDetect with active policy — filter removes everything → hide', async () => {
  const c = freshContent({
    policy: {
      isActive: () => true,
      preScan: () => null,
      filterEvents: () => []
    }
  });
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  assert.equal(c.captured.hides, 1);
  assert.equal(c.captured.shows.length, 0);
});

test('content: onDetect survives a bannerUI.show throw', async () => {
  const c = freshContent({
    bannerUI: { show: () => { throw new Error('DOM blew up'); }, hide: () => {} }
  });
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  assert.ok(c.captured.logs_error.some((m) => m.includes('onDetect threw')));
});

// ----------------------------------------------------------------------
// handleBannerAction / redactInput — driven through the real onAction
// ----------------------------------------------------------------------

test('content: banner action redact rewrites the live input value', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection('pii_email', 'a@b.com', 0)], 'x a@b.com');
  const onAction = c.captured.shows[0].opts.onAction;

  const input = c.document.getElementById('prompt-textarea');
  input.innerText = 'contact a@b.com now';
  onAction('redact', { events: [detection('pii_email', 'a@b.com', 8)] });
  // The contenteditable input now has the redaction marker
  assert.ok(input.innerText.includes('[REDACTED:pii_email]'));
  assert.ok(!input.innerText.includes('a@b.com'));
});

test('content: redact falls back to string replace when indexes shifted', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  const input = c.document.getElementById('prompt-textarea');
  input.innerText = 'moved a@b.com around';
  // index far past the end → invalid index branch → indexOf fallback
  onAction('redact', {
    events: [detection('pii_email', 'a@b.com', 999)]
  });
  assert.ok(input.innerText.includes('[REDACTED:pii_email]'));
});

test('content: redact with mismatched slice still replaces by value', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  const input = c.document.getElementById('prompt-textarea');
  input.innerText = 'value here a@b.com';
  // index 0 with len 7 does not match the slice 'value h' → mismatch
  // fallback: replace by value anywhere in the string.
  onAction('redact', { events: [detection('pii_email', 'a@b.com', 0)] });
  assert.ok(input.innerText.includes('[REDACTED:pii_email]'));
});

test('content: redact with nothing matching leaves the input untouched', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  const input = c.document.getElementById('prompt-textarea');
  input.innerText = 'nothing to see';
  onAction('redact', { events: [detection('pii_email', 'not-present', 0)] });
  assert.equal(input.innerText, 'nothing to see');
});

test('content: redact with empty events and empty input is a no-op', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  const input = c.document.getElementById('prompt-textarea');
  onAction('redact', { events: [] });
  assert.ok(c.captured.logs_info.some((m) => m.includes('nothing to do')));
  input.innerText = '';
  onAction('redact', { events: [detection()] });
  assert.equal(input.innerText, '');
});

test('content: redactInput without a provider input logs a warning', async () => {
  const c = freshContent({ selectors: false, promptDetect: false, bannerUI: false });
  await sleep(20);
  // onDetect requires bannerUI; drive the internals via a fresh load
  // where selectors is null: banner show path passes input:null.
  // Instead: verify the no-input branch through handleBannerAction by
  // removing the composer element from the DOM first.
  const c2 = freshContent();
  await sleep(20);
  await c2.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c2.captured.shows[0].opts.onAction;
  const composer = c2.document.getElementById('composer');
  composer.remove(); // input gone; selectors.findInput returns null
  onAction('redact', { events: [detection()] });
  assert.ok(c2.captured.logs_warn.some((m) => m.includes('no input element available')));
});

test('content: banner actions cancel / send / dismiss all log', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  onAction('cancel', {});
  onAction('send', {});
  onAction('dismiss', {});
  onAction('dismiss_optin', {});
  assert.ok(c.captured.logs_info.some((m) => m.includes('send anyway')));
  assert.ok(c.captured.logs_info.some((m) => m.includes('user dismissed')));
});

test('content: fp_reports action sends reports to the SW (ACK path)', async () => {
  const c = freshContent();
  const chrome = globalThis.chrome;
  const sent = [];
  chrome.runtime.sendMessage = (msg, cb) => {
    sent.push(msg);
    cb({ type: 'ACK', payload: { queued: 1 } });
  };
  await sleep(20);
  const reports = [{ category: 'pii_email', reason: 'own_data' }];
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  onAction('fp_reports', { reports });
  await sleep(10);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].type, 'FP_REPORTS');
  assert.equal(sent[0].version, '0.3.0');
  assert.deepEqual(sent[0].payload.reports, reports);
  assert.ok(c.captured.logs_info.some((m) => m.includes('SW ack')));
});

test('content: fp_reports SW error and lastError paths', async () => {
  const c = freshContent();
  const chrome = globalThis.chrome;
  chrome.runtime.sendMessage = (msg, cb) => {
    chrome.runtime.lastError = { message: 'no receiver' };
    cb(undefined);
  };
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  onAction('fp_reports', { reports: [{}] });
  await sleep(10);
  assert.ok(c.captured.logs_warn.some((m) => m.includes('sendMessage error')));

  // ERROR response branch (clear lastError first: the mock, unlike
  // real Chrome, keeps lastError set across sendMessage calls)
  chrome.runtime.lastError = null;
  chrome.runtime.sendMessage = (msg, cb) => cb({ type: 'ERROR', payload: { error: 'bad' } });
  onAction('fp_reports', { reports: [{}] });
  await sleep(10);
  assert.ok(c.captured.logs_error.some((m) => m.includes('SW error: bad')));

  // Debug-gated first-report logging
  globalThis.__lensDebug = true;
  onAction('fp_reports', { reports: [{ x: 1 }] });
  globalThis.__lensDebug = false;
});

test('content: fp_reports without chrome.runtime queues locally only', async () => {
  const c = freshContent();
  delete globalThis.chrome.runtime;
  await sleep(20);
  await c.captured.initOpts.onDetect([detection()], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  onAction('fp_reports', { reports: [] });
  assert.ok(c.captured.logs_info.some((m) => m.includes('queued locally only')));
});

// ----------------------------------------------------------------------
// init error paths
// ----------------------------------------------------------------------

test('content: init refuses to run when each required module is missing', async () => {
  for (const missing of ['schema', 'domainHash', 'selectors', 'promptDetect']) {
    const opts = {};
    opts[missing] = false;
    const c = freshContent(opts);
    await sleep(20);
    assert.equal(c.captured.initCalls, 0, 'init not called when ' + missing + ' missing');
    const needle = missing === 'domainHash' ? 'DomainHash'
      : missing === 'promptDetect' ? 'PromptDetect' : missing;
    assert.ok(c.captured.logs_error.some((m) => m.includes(needle)),
      'missing-module error logged for ' + missing);
  }
});

test('content: domain hash failure still exposes diagnostics with initError', async () => {
  const c = freshContent({
    domainHash: { computeDomainHash: () => Promise.reject(new Error('sha boom')) }
  });
  await sleep(20);
  const cs = c.window.__lens_cs;
  assert.ok(cs, 'diagnostic handle still set');
  assert.equal(cs.domainHash, null);
  assert.equal(cs.initError, 'sha boom');
  assert.equal(c.captured.initCalls, 0);
  assert.ok(c.captured.logs_error.some((m) => m.includes('domain_hash')));
});

test('content: kill switch (__lensDisabled) blocks everything', async () => {
  const c = freshContent({ disabled: true });
  await sleep(20);
  assert.equal(c.window.__lens_cs, undefined);
  assert.equal(c.captured.initCalls, 0);
  assert.ok(c.captured.logs_warn.some((m) => m.includes('__lensDisabled')));
});

test('content: DOMContentLoaded deferred init + __lensContentInit hook', async () => {
  const c = freshContent({ readyState: 'loading' });
  await sleep(20);
  assert.equal(c.captured.initCalls, 0, 'init deferred while loading');
  c.document._fireDOMContentLoaded();
  await sleep(20);
  assert.equal(c.captured.initCalls, 1);
  // Test-only re-init hook exposed for the smoke runner (B1 flake fix)
  assert.equal(typeof c.window.__lensContentInit, 'function');
});

test('content: full stack — real selectors + real prompt-detect attach', async () => {
  // Load the REAL prompt-detect stack (dom + lifecycle + aggregator)
  // and verify content.js init drives a real MutationObserver attach
  // on a chatgpt-shaped DOM.
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com', bodyHTML: CHATGPT_BODY });
  for (const f of ['src/util/constants.js', 'src/util/logger.js',
    'src/privacy/schema.js', 'src/privacy/domain_hash.js',
    'src/util/selectors.js', 'src/util/prompt-detect-dom.js',
    'src/util/prompt-detect-lifecycle.js']) {
    runModuleSource(readFileSync(join(LENS_ROOT, f), 'utf8'), join(LENS_ROOT, f));
  }
  globalThis.__lensDispatcher = { detect: () => ({ events: [] }), detectAsync: async () => ({ events: [] }) };
  runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/prompt-detect.js'), 'utf8'),
    join(LENS_ROOT, 'src/util/prompt-detect.js'));
  globalThis.__lensBannerUI = { show: () => {}, hide: () => {} };
  globalThis.__lensDismiss = { isDismissed: async () => null };
  runModuleSource(CONTENT_SRC, join(LENS_ROOT, 'src/content.js'));
  await sleep(30);
  const cs = dom.window.__lens_cs;
  assert.ok(cs, '__lens_cs set');
  assert.ok(typeof cs.domainHash === 'string');
  const pd = globalThis.__lensPromptDetect;
  const st = pd.getState();
  assert.equal(st.provider, 'chatgpt');
  assert.equal(st.hasInput, true, 'attached to the contenteditable input');
  // The MutationObserver is live on document.body
  const obs = dom.MutationObserver.instances[dom.MutationObserver.instances.length - 1];
  assert.ok(obs && obs._observing, 'MutationObserver attached');
  assert.equal(obs._observations[0].target, dom.document.body);
  pd.shutdown();
  assert.equal(obs._disconnected, true, 'shutdown disconnects the observer');
});

// AegisGate Lens — test/unit/cluster-b-gaps.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): second-round gap fillers — the
// defensive/error branches that the first-round DOM tests did not
// reach: console-fallback loggers, storage-error rejects in popup.js,
// catch-all blocks in the prompt-detect files, banner onboarded-flag
// error paths, and the module-load guards.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource, resetGlobals } from '../helpers/load-module.js';
import { resetMockChrome } from '../helpers/mock-chrome.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (f) => readFileSync(join(LENS_ROOT, f), 'utf8');
const run = (f) => runModuleSource(read(f), join(LENS_ROOT, f));

// ----------------------------------------------------------------------
// popup.js error branches
// ----------------------------------------------------------------------

const POPUP_BODY = `
  <div id="status"><span id="status-value">?</span></div>
  <div id="telemetry"><span id="telemetry-value">?</span></div>
  <div id="version"><span id="version-value">?</span></div>
  <div id="upgrade-banner" class="hidden"></div>
  <div id="pause"><span id="pause-value">?</span></div>
  <input type="checkbox" id="show-indicator-toggle" />
  <button id="pause-1h">1h</button>
  <button id="pause-1d">1d</button>
`;

test('popup: storage read with lastError surfaces the Error state', async () => {
  resetMockChrome();
  const chrome = globalThis.chrome;
  const dom = installMockDom({ hostname: 'x', readyState: 'complete', bodyHTML: POPUP_BODY });
  chrome.runtime.sendMessage = (m, cb) => {
    chrome.runtime.lastError = { message: 'SW asleep' };
    cb(undefined);
  };
  // The fallback storage read ALSO fails with lastError
  const origGet = chrome.storage.local.get.bind(chrome.storage.local);
  chrome.storage.local.get = (keys, cb) => {
    chrome.runtime.lastError = { message: 'storage locked' };
    setTimeout(() => cb({}), 0);
  };
  run('src/popup/popup.js');
  await sleep(40);
  assert.equal(dom.document.getElementById('status-value').textContent, 'Error');
  chrome.storage.local.get = origGet;
});

test('popup: no chrome.storage — toggle + pause writes fail soft, defaults hold', async () => {
  resetMockChrome();
  const chrome = globalThis.chrome;
  const dom = installMockDom({ hostname: 'x', readyState: 'complete', bodyHTML: POPUP_BODY });
  chrome.runtime.sendMessage = (m, cb) =>
    cb({ type: 'OPT_IN_STATE', payload: { enabled: true } });
  delete chrome.storage; // readShowIndicator/readPausedUntil defaults
  run('src/popup/popup.js');
  await sleep(30);
  // Defaults: indicator checkbox ON, pause line 'Not paused'
  assert.equal(dom.document.getElementById('show-indicator-toggle').checked, true);
  assert.equal(dom.document.getElementById('pause-value').textContent, 'Not paused');
  // Clicking pause with no storage: setPausedUntil resolves {ok:false};
  // the status line is NOT updated away from the default.
  dom.document.getElementById('pause-1h').click();
  await sleep(20);
  assert.equal(dom.document.getElementById('pause-value').textContent, 'Not paused');
});

// ----------------------------------------------------------------------
// content.js catch blocks
// ----------------------------------------------------------------------

const CHATGPT_BODY = `
  <div id="composer">
    <div id="prompt-textarea" contenteditable="true"></div>
    <button data-testid="send-button">go</button>
  </div>
`;

function freshContent(overrides) {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com', bodyHTML: CHATGPT_BODY });
  const logs = { info: [], warn: [], error: [] };
  const logger = {
    info: (m) => logs.info.push(m),
    warn: (m) => logs.warn.push(m),
    error: (m, e) => logs.error.push(String(m))
  };
  globalThis.__lensLogger = logger;
  globalThis.__lensSchema = { SCHEMA_VERSION: '1' };
  globalThis.__lensDomainHash = { computeDomainHash: () => Promise.resolve('h') };
  run('src/util/selectors.js');
  const captured = { initOpts: null, shows: [] };
  globalThis.__lensPromptDetect = { init: (o) => { captured.initOpts = o; return true; } };
  globalThis.__lensBannerUI = {
    show: (e, o) => captured.shows.push({ events: e, opts: o }),
    hide: () => {}
  };
  globalThis.__lensDismiss = { isDismissed: async () => null };
  if (overrides) overrides(globalThis);
  run('src/content.js');
  return { dom, logs, logger, captured };
}

test('content: onSendIntercept survives a throwing logger', async () => {
  const c = freshContent();
  await sleep(20);
  // Break log.info AFTER init (content.js captured the logger object
  // at load time; mutating the same object reaches the closure).
  c.logger.info = () => { throw new Error('logger broke'); };
  const dec = c.captured.initOpts.onSendIntercept([{}], 'text');
  assert.equal(dec.action, 'cancel');
  assert.equal(dec.reason, 'error', 'error reason after the log.info throw');
});

test('content: redactInput catches a selectors explosion', async () => {
  let calls = 0;
  const c = freshContent((g) => {
    g.__lensSelectors = {
      identifyProvider: () => ({ id: 'chatgpt', submitMethod: 'enter' }),
      // First call (during onDetect's show) succeeds; the redact
      // action's re-query throws → redactInput's own catch.
      findInput: () => { if (++calls > 1) throw new Error('DOM detached'); return null; },
      getInputValue: () => 'x',
      setInputValue: () => {}
    };
  });
  await sleep(20);
  await c.captured.initOpts.onDetect(
    [{ category: 'pii_email', value: 'a@b.com', sample: 'a@b.com', severity: 'high', matches: [], facet: 'pii', index: 0 }], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  // Must not throw; the catch logs it
  onAction('redact', { events: [{ category: 'pii_email', value: 'a@b.com', index: 0 }] });
  assert.ok(c.logs.error.some((m) => m.includes('redactInput threw')));
});

test('content: handleBannerAction catch contains a throwing payload path', async () => {
  const c = freshContent();
  await sleep(20);
  await c.captured.initOpts.onDetect(
    [{ category: 'pii_email', value: 'a@b.com', sample: 'a@b.com', severity: 'high', matches: [], facet: 'pii', index: 0 }], 'x');
  const onAction = c.captured.shows[0].opts.onAction;
  // redactInput with null events: log.info path (no events → nothing to do)
  onAction('redact', null);
  assert.ok(c.logs.info.some((m) => m.includes('nothing to do')));
  // fp_reports with a payload lacking reports: the FP log block is
  // skipped safely, and a throwing sendMessage is contained
  const chrome = globalThis.chrome;
  chrome.runtime.sendMessage = () => { throw new Error('port closed'); };
  onAction('fp_reports', { reports: [{}] });
  assert.ok(c.logs.error.some((m) => m.includes('sendMessage threw')));
});

test('content: init outer catch contains a throwing log.info', async () => {
  const c = freshContent();
  await sleep(20);
  // Break log.info AFTER init: the NEXT init() call (via the
  // __lensContentInit test hook) throws inside init()'s try → the
  // outer catch logs via log.error instead of crashing.
  c.logger.info = () => { throw new Error('logger broke'); };
  assert.doesNotThrow(() => c.dom.window.__lensContentInit());
  assert.ok(c.logs.error.some((m) => m.includes('uncaught error in init')),
    'the outer init catch fired: ' + JSON.stringify(c.logs.error));
});

// ----------------------------------------------------------------------
// prompt-detect stack catch blocks + console-fallback loggers
// ----------------------------------------------------------------------

test('pd-dom: module loads with the console-fallback logger (no __lensLogger)', async () => {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com', bodyHTML: CHATGPT_BODY });
  delete globalThis.__lensLogger;
  delete globalThis.__lensSelectors;
  run('src/util/prompt-detect-dom.js');
  const d = globalThis.__lensPromptDetect_dom;
  assert.ok(d, 'loaded with the fallback logger');
  // onInput outer catch: a selectors getInputValue throw is contained
  const st = { provider: null, input: dom.document.getElementById('prompt-textarea'), lastValue: '' };
  d.onInput(st, () => { throw new Error('detect blew up'); });
  // findElements with no provider and no selectors: covered no-op
  d.findElements(st);
});

test('pd-dom: onSendClick/onKeyDown outer catches contain explosions', async () => {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com', bodyHTML: CHATGPT_BODY });
  delete globalThis.__lensLogger;
  delete globalThis.__lensSelectors;
  run('src/util/prompt-detect-dom.js');
  const d = globalThis.__lensPromptDetect_dom;
  const input = dom.document.getElementById('prompt-textarea');
  const st = { provider: { submitMethod: 'enter' }, input, lastValue: '',
    onSendIntercept: () => ({ action: 'send' }) };
  input.innerText = 'x';
  // detectPrompt throws inside onSendClick → caught + logged
  d.onSendClick(new dom.Event('click'), st, () => { throw new Error('boom'); });
  // onKeyDown: send decision logs the "press Enter again" line; the
  // re-detect is not dispatched from keydown.
  st.onSendIntercept = () => ({ action: 'send' });
  d.onKeyDown(new dom.Event('keydown', { key: 'Enter' }), st, () => []);
  // onKeyDown outer catch: provider present but detectPrompt throws
  d.onKeyDown(new dom.Event('keydown', { key: 'Enter' }), st, () => { throw new Error('kbd boom'); });
  // selectors missing on the onInput path is a clean early return
  d.onInput(st, () => []);
});

test('pd-lifecycle: fallback logger + detach catch + no-constants debounce default', async () => {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com', bodyHTML: CHATGPT_BODY });
  delete globalThis.__lensLogger;
  delete globalThis.__lensConstants;
  delete globalThis.__lensSelectors;
  run('src/util/prompt-detect-dom.js');
  run('src/util/prompt-detect-lifecycle.js');
  const L = globalThis.__lensPromptDetect_lifecycle;
  const input = dom.document.getElementById('prompt-textarea');
  const send = dom.document.querySelector('button');
  const st = { input, sendButton: send, attached: true, _debouncedInput: () => {},
    _onKeyDown: () => {}, _onSendClick: () => {} };
  // removeEventListener throws → detach catch logs; the attached flag
  // intentionally stays true (detaching failed — the listeners may
  // still be live, so claiming detached would be a lie).
  input.removeEventListener = () => { throw new Error('gone'); };
  assert.doesNotThrow(() => L.detach(st));
});

test('prompt-detect: shutdown survives a disconnecting observer; loads with fallback logger', async () => {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'chatgpt.com', bodyHTML: CHATGPT_BODY });
  delete globalThis.__lensLogger;
  delete globalThis.__lensConstants;
  run('src/util/selectors.js');
  run('src/util/prompt-detect-dom.js');
  run('src/util/prompt-detect-lifecycle.js');
  run('src/util/prompt-detect.js');
  const pd = globalThis.__lensPromptDetect;
  globalThis.__lensDispatcher = { detect: () => ({ events: [] }), detectAsync: async () => ({ events: [] }) };
  assert.equal(pd.init({}), true);
  const obs = dom.MutationObserver.instances[dom.MutationObserver.instances.length - 1];
  obs.disconnect = () => { throw new Error('already disconnected'); };
  // shutdown's catch contains the throw. NOTE: because the throw
  // aborts the cleanup mid-way, provider is NOT cleared — that is
  // the current (safe: conservative) behavior.
  assert.doesNotThrow(() => pd.shutdown());
  const s = pd.getState();
  assert.equal(s.lastValue, '');
  assert.equal(s.lastDetectionCount, 0);
});

// ----------------------------------------------------------------------
// banner-ui-lifecycle error paths
// ----------------------------------------------------------------------

const BANNER_CHAIN = [
  'src/util/constants.js', 'src/util/logger.js', 'src/util/banner-icons.js',
  'src/util/banner-ui-formatters.js', 'src/util/banner-ui-html.js',
  'src/util/banner-ui-lifecycle.js', 'src/util/banner-ui.js'
];
const EVT = { facet: 'pii', category: 'pii_email', severity: 'high',
  sample: 'a@b.com', value: 'a@b.com', index: 0, matches: [] };

function freshBanner(withChrome, loadDismiss) {
  resetGlobals();
  const chrome = withChrome ? resetMockChrome() : null;
  if (!withChrome) delete globalThis.chrome;
  const dom = installMockDom({
    hostname: 'chatgpt.com',
    bodyHTML: '<div id="composer"></div>'
  });
  for (const f of BANNER_CHAIN) {
    if (f.endsWith('banner-ui-lifecycle.js') && loadDismiss) run('src/util/dismiss.js');
    run(f);
  }
  return { dom, lifecycle: globalThis.__lensBannerUI_lifecycle, chrome };
}

test('banner: lifecycle refuses to load without the HTML sub-file', () => {
  resetGlobals();
  resetMockChrome();
  installMockDom({ hostname: 'x', bodyHTML: '' });
  run('src/util/constants.js');
  run('src/util/logger.js');
  run('src/util/banner-icons.js');
  run('src/util/banner-ui-formatters.js');
  assert.throws(() => run('src/util/banner-ui-lifecycle.js'),
    /required sub-file not loaded/);
});

test('banner: onboarded-flag read failure → fail-open primer', async () => {
  const b = freshBanner(true);
  // storage.get with lastError → onboardedFlagCache 'failed'
  const area = b.chrome.storage.local;
  area.get = (keys, cb) => {
    b.chrome.runtime.lastError = { message: 'locked' };
    setTimeout(() => cb({}), 0);
  };
  b.lifecycle.show([EVT], {});
  await sleep(20);
  assert.ok(b.lifecycle.getElement().querySelector('.lens-primer'),
    'fail-open primer on read failure');
  // Next show consults the 'failed' cache → primer again (fail-open)
  b.lifecycle.show([EVT], {});
  assert.ok(b.lifecycle.getElement().querySelector('.lens-primer'));
});

test('banner: writeOnboardedFlag logs when storage.set fails', async () => {
  const b = freshBanner(true);
  const warns = [];
  globalThis.__lensLogger.warn = (m) => warns.push(m);
  const area = b.chrome.storage.local;
  area.set = (obj, cb) => {
    b.chrome.runtime.lastError = { message: 'read-only' };
    setTimeout(() => cb(), 0);
  };
  b.lifecycle.show([EVT], {});
  await sleep(20);
  assert.ok(warns.some((m) => String(m).includes('onboarded set failed')),
    'write failure warned: ' + JSON.stringify(warns));
});

test('banner: recordDismissal without the dismiss module warns and hides anyway', async () => {
  const b = freshBanner(true, false); // no dismiss module
  b.lifecycle.show([EVT], { domainHash: 'dh' });
  b.lifecycle.getElement().querySelector('[data-action="dismiss"]').click();
  await sleep(10);
  assert.equal(b.lifecycle.isVisible(), false);
});

test('banner: showDismissForm without an actions row is a clean no-op', async () => {
  const b = freshBanner(true, true);
  b.lifecycle.show([EVT], { domainHash: 'dh' });
  const el = b.lifecycle.getElement();
  // Remove the actions row → the insert-after guard fires, no form
  el.querySelector('.lens-actions').remove();
  b.lifecycle.handleAction('false-positive', {});
  assert.ok(!el.querySelector('.lens-dismiss'), 'no form without the actions row');
});

test('banner: show moves an orphaned banner element back to document.body', async () => {
  const b = freshBanner(true);
  b.lifecycle.show([EVT], {});
  const el = b.lifecycle.getElement();
  // Someone re-parented the banner (e.g. a provider's DOM adopted it)
  const stranger = b.dom.document.createElement('div');
  stranger.appendChild(el);
  assert.equal(el.parentNode, stranger);
  // The next show() re-homes it under document.body
  b.lifecycle.show([EVT], {});
  assert.equal(el.parentNode, b.dom.document.body);
});

test('banner: hide cleanup error is contained', async () => {
  const b = freshBanner(true);
  b.lifecycle.show([EVT], {});
  const el = b.lifecycle.getElement();
  // classList.add throws inside the hide timeout → caught + warned
  el.classList.add = () => { throw new Error('classList frozen'); };
  b.lifecycle.hide();
  await sleep(260);
  assert.equal(b.lifecycle.isVisible(), false);
});

// ----------------------------------------------------------------------
// welcome.js: persistChoice lastError reject paths
// ----------------------------------------------------------------------

test('welcome: storage.set lastError rejects, both buttons still close the tab', async () => {
  const WELCOME_BODY = `
    <span id="lens-version-tag">?</span>
    <button id="opt-in">Opt in</button>
    <button id="dismiss">Dismiss</button>
  `;
  for (const btn of ['opt-in', 'dismiss']) {
    resetGlobals();
    const chrome = resetMockChrome();
    const dom = installMockDom({ hostname: 'x', readyState: 'loading', bodyHTML: WELCOME_BODY });
    const errors = [];
    globalThis.__lensLogger = {
      info: () => {}, warn: () => {}, error: (m) => errors.push(String(m))
    };
    chrome.runtime.getManifest = () => ({ version: '0.3.0' });
    chrome.tabs.getCurrent = (cb) => cb({ id: 7 });
    chrome.tabs.remove = (id, cb) => cb && cb();
    chrome.storage.local.set = (obj, cb) => {
      chrome.runtime.lastError = { message: 'quota exceeded' };
      setTimeout(() => cb(), 0);
    };
    run('src/welcome/welcome.js');
    dom.document._fireDOMContentLoaded();
    await sleep(10);
    dom.document.getElementById(btn).click();
    await sleep(10);
    assert.ok(errors.some((m) => m.includes('failed to persist')),
      btn + ': failure logged — ' + JSON.stringify(errors));
    assert.equal(dom.window._closed, true, btn + ': tab still closed');
  }
});

// ----------------------------------------------------------------------
// banner-ui.js: aggregator load guards + injectStyles catch
// ----------------------------------------------------------------------

test('banner-ui aggregator: refuses to load without formatters', () => {
  resetGlobals();
  resetMockChrome();
  installMockDom({ hostname: 'x', bodyHTML: '' });
  run('src/util/constants.js');
  run('src/util/logger.js');
  run('src/util/banner-icons.js');
  assert.throws(() => run('src/util/banner-ui.js'),
    /required sub-file not loaded/);
});

test('banner-ui aggregator: injectStyles survives a broken document.createElement', () => {
  resetGlobals();
  resetMockChrome();
  const dom = installMockDom({ hostname: 'x', bodyHTML: '' });
  const warns = [];
  globalThis.__lensLogger = {
    info: () => {}, warn: (m) => warns.push(String(m)), error: () => {}
  };
  for (const f of BANNER_CHAIN) run(f);
  const ui = globalThis.__lensBannerUI; // aggregator exports injectStyles via global
  const origCreate = dom.document.createElement.bind(dom.document);
  dom.document.createElement = () => { throw new Error('no memory'); };
  globalThis.__lensBannerUI_injectStyles(); // must not throw
  dom.document.createElement = origCreate;
  // With a working document it injects exactly one <link>
  globalThis.__lensBannerUI_injectStyles();
  const link = dom.document.getElementById('aegisgate-lens-banner-css');
  assert.ok(link, 'style link injected');
  assert.equal(link.rel, 'stylesheet');
  assert.ok(String(link.href).includes('banner.css'));
  // Second call is idempotent
  globalThis.__lensBannerUI_injectStyles();
  assert.equal(dom.document.querySelectorAll('link').length, 1);
  assert.ok(globalThis.__lensBannerUI_getRuntimeUrl('x.css').includes('x.css'));
});

// AegisGate Lens — test/unit/prompt-detect-cluster.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): prompt-detect-dom.js,
// prompt-detect-lifecycle.js and prompt-detect.js against the shared
// mock-dom stub — real elements, real listener registration, a fake
// MutationObserver whose callback the tests fire, and the pause /
// show-indicator storage listeners driven through a controllable
// chrome.storage.onChanged mock.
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

const CHATGPT_BODY = `
  <div id="composer">
    <div id="input-wrap"><div id="prompt-textarea" contenteditable="true"></div></div>
    <button id="send" data-testid="send-button" aria-label="Send">go</button>
  </div>
`;

/** A chrome mock with a controllable storage.onChanged dispatcher. */
function installOnChangedChrome(seed) {
  resetMockChrome();
  const chrome = globalThis.chrome;
  const listeners = [];
  chrome.storage.onChanged = {
    addListener: (fn) => listeners.push(fn),
    _fire: (changes, area) => listeners.forEach((fn) => fn(changes, area))
  };
  if (seed) Object.assign(chrome.storage.local._data, seed);
  return chrome;
}

/**
 * Load the prompt-detect stack fresh.
 * opts.seed: storage seed (before load, since the module snapshot-reads)
 * opts.loadSelectors: load the real selectors module (default true)
 * opts.noChrome: remove chrome entirely
 */
function freshPD(opts) {
  opts = opts || {};
  resetGlobals();
  const chrome = opts.noChrome ? (resetMockChrome(), (delete globalThis.chrome, null))
    : installOnChangedChrome(opts.seed);
  const dom = installMockDom({
    hostname: 'chatgpt.com',
    readyState: 'complete',
    bodyHTML: CHATGPT_BODY
  });
  runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/logger.js'), 'utf8'),
    join(LENS_ROOT, 'src/util/logger.js'));
  if (opts.loadSelectors !== false) {
    runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/selectors.js'), 'utf8'),
      join(LENS_ROOT, 'src/util/selectors.js'));
  } else {
    delete globalThis.__lensSelectors;
  }
  runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/prompt-detect-dom.js'), 'utf8'),
    join(LENS_ROOT, 'src/util/prompt-detect-dom.js'));
  runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/prompt-detect-lifecycle.js'), 'utf8'),
    join(LENS_ROOT, 'src/util/prompt-detect-lifecycle.js'));
  runModuleSource(readFileSync(join(LENS_ROOT, 'src/util/prompt-detect.js'), 'utf8'),
    join(LENS_ROOT, 'src/util/prompt-detect.js'));
  return {
    chrome, dom,
    domMod: globalThis.__lensPromptDetect_dom,
    lifecycle: globalThis.__lensPromptDetect_lifecycle,
    pd: globalThis.__lensPromptDetect,
    input: dom.document.getElementById('prompt-textarea'),
    send: dom.document.getElementById('send'),
    wrap: dom.document.getElementById('input-wrap')
  };
}

function state(provider, input, send) {
  return {
    provider: provider || { id: 'chatgpt', submitMethod: 'enter', inputSelector: 'div#prompt-textarea', sendSelector: 'button[data-testid="send-button"], button[aria-label*="Send" i]' },
    input: input === undefined ? null : input,
    sendButton: send === undefined ? null : send,
    attached: false,
    lastValue: '',
    lastDetections: [],
    onDetect: null,
    onSendIntercept: null
  };
}

// ----------------------------------------------------------------------
// prompt-detect-dom.js — storage listeners + pause/indicator state
// ----------------------------------------------------------------------

test('pd-dom: pause storage seeds the module and suppresses onInput', async () => {
  const p = freshPD({ seed: { aegisgate_lens_pause_until: Date.now() + 60000 } });
  await sleep(10); // _loadPausedUntil's async read lands
  const st = state(null, p.input);
  const calls = [];
  st.onDetect = (ev) => calls.push(ev);
  p.domMod.onInput(st, () => { calls.push('SHOULD NOT RUN'); return []; });
  assert.equal(calls.length, 0, 'detection fully suppressed while paused');
});

test('pd-dom: pause auto-expires — old timestamp does not suppress', async () => {
  const p = freshPD({ seed: { aegisgate_lens_pause_until: Date.now() - 1000 } });
  await sleep(10);
  const st = state(null, p.input);
  const dets = [];
  st.onDetect = (ev) => dets.push(ev);
  p.input.innerText = 'hello';
  p.domMod.onInput(st, () => [1], null);
  assert.equal(dets.length, 1, 'detection ran after pause expired');
});

test('pd-dom: storage.onChanged updates pause state in real time', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input);
  const dets = [];
  st.onDetect = (ev) => dets.push(ev);

  // Pause via onChanged (what the popup write fires)
  p.chrome.storage.onChanged._fire(
    { aegisgate_lens_pause_until: { newValue: Date.now() + 60000 } }, 'local');
  p.input.innerText = 'x';
  p.domMod.onInput(st, () => [1], null);
  assert.equal(dets.length, 0, 'suppressed after pause onChanged');

  // Non-local area changes are ignored
  p.chrome.storage.onChanged._fire(
    { aegisgate_lens_pause_until: { newValue: 0 } }, 'sync');
  p.domMod.onInput(st, () => [1], null);
  assert.equal(dets.length, 0, 'sync-area change ignored');

  // Unpause via onChanged with a non-positive value
  p.chrome.storage.onChanged._fire(
    { aegisgate_lens_pause_until: { newValue: 0 } }, 'local');
  p.input.innerText = 'y';
  p.domMod.onInput(st, () => [1], null);
  assert.equal(dets.length, 1, 'resumed after unpause');

  // A changes batch without the pause key is ignored
  p.chrome.storage.onChanged._fire({ other_key: { newValue: 1 } }, 'local');
  p.input.innerText = 'z';
  p.domMod.onInput(st, () => [1], null);
  assert.equal(dets.length, 2);
});

test('pd-dom: show_indicator onChanged toggles indicator rendering', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input);

  // Default ON: indicator is injected into the input's container
  p.domMod.injectIndicator(st);
  assert.ok(p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'),
    'indicator chip injected');

  // Turn OFF via onChanged → removed and not re-injected
  p.chrome.storage.onChanged._fire(
    { aegisgate_lens_show_indicator: { newValue: false } }, 'local');
  p.domMod.removeIndicator();
  p.domMod.injectIndicator(st);
  assert.ok(!p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'),
    'indicator suppressed when toggle off');

  // Turn back ON via onChanged
  p.chrome.storage.onChanged._fire(
    { aegisgate_lens_show_indicator: { newValue: true } }, 'local');
  p.domMod.injectIndicator(st);
  assert.ok(p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
});

test('pd-dom: no chrome at load — listeners skipped, defaults safe', async () => {
  const p = freshPD({ noChrome: true });
  await sleep(10);
  const st = state(null, p.input);
  p.domMod.injectIndicator(st); // _showIndicator defaults true
  assert.ok(p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
});

// ----------------------------------------------------------------------
// prompt-detect-dom.js — indicator DOM behavior
// ----------------------------------------------------------------------

test('pd-dom: indicator chip attributes, click handler, static-container fix', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input);
  p.wrap._computedStyle = { position: 'static' };
  p.domMod.injectIndicator(st);

  const chip = p.dom.document.querySelector('[data-aegisgate-lens="indicator"]');
  assert.ok(chip, 'injected');
  assert.equal(chip.getAttribute('role'), 'status');
  assert.ok(chip.getAttribute('aria-label').indexOf('active') !== -1);
  assert.ok(chip.textContent.indexOf('Lens active') !== -1);
  // The container was flipped from static to relative so the chip
  // can position against it (banner.css uses position:absolute)
  assert.equal(p.wrap.style.position, 'relative');
  // Already-present indicator → no duplicate
  p.domMod.injectIndicator(st);
  assert.equal(p.dom.document.querySelectorAll('[data-aegisgate-lens="indicator"]').length, 1);

  // Clicking the chip messages the SW to open the popup (v0.1.4 Bug #4)
  const sent = [];
  p.chrome.runtime.sendMessage = (m) => sent.push(m);
  const clickEv = chip.click();
  assert.ok(clickEv.defaultPrevented, 'click default prevented');
  assert.deepEqual(sent, [{ type: 'OPEN_LENS_POPUP' }]);

  // removeIndicator detaches it from the DOM
  p.domMod.removeIndicator();
  assert.ok(!p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
  // Removing when absent is a no-op
  p.domMod.removeIndicator();
});

test('pd-dom: indicator guards — no input, no container, non-element container', async () => {
  const p = freshPD();
  await sleep(10);
  // No input in state → nothing injected
  p.domMod.injectIndicator(state(null, null));
  assert.ok(!p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
  // Input with no parentNode → nothing injected
  const orphan = p.dom.document.createElement('div');
  p.domMod.injectIndicator(state(null, orphan));
  assert.ok(!p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
  // Input whose parent is the document (nodeType 9, not 1) → guarded
  const docChild = p.dom.document;
  p.domMod.injectIndicator(state(null, { parentNode: docChild }));
  assert.ok(!p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
});

// ----------------------------------------------------------------------
// prompt-detect-dom.js — findElements / onInput
// ----------------------------------------------------------------------

test('pd-dom: findElements locates the input + send button via real selectors', async () => {
  const p = freshPD();
  const st = state(null);
  p.domMod.findElements(st);
  assert.equal(st.input, p.input);
  assert.equal(st.sendButton, p.send);
  // No provider → no-op
  const st2 = state(null);
  st2.provider = null;
  p.domMod.findElements(st2);
  assert.equal(st2.input, null);
  // selectors module missing → no-op
  const q = freshPD({ loadSelectors: false });
  const st3 = state(null);
  q.domMod.findElements(st3);
  assert.equal(st3.input, null);
});

test('pd-dom: onInput — value change, empty input, and same-value skip', async () => {
  const p = freshPD();
  const st = state(null, p.input);
  const seen = [];
  st.onDetect = (ev, text) => seen.push([ev, text]);

  p.input.innerText = 'hello';
  p.domMod.onInput(st, () => ['det1'], null);
  assert.equal(seen.length, 1);
  assert.equal(seen[0][1], 'hello');

  // Same value → no re-detection
  p.domMod.onInput(st, () => ['det1'], null);
  assert.equal(seen.length, 1);

  // Empty value → onDetect([], '')
  p.input.innerText = '';
  p.domMod.onInput(st, () => ['det2'], null);
  assert.equal(seen.length, 2);
  assert.deepEqual(seen[1], [[], '']);

  // No input in state → no-op
  p.domMod.onInput(state(null, null), () => ['x'], null);

  // selectors missing → no-op
  const q = freshPD({ loadSelectors: false });
  q.domMod.onInput(state(null, q.input), () => ['x'], null);
});

test('pd-dom: onInput — onDetect throwing is caught and logged', async () => {
  const p = freshPD();
  const st = state(null, p.input);
  st.onDetect = () => { throw new Error('consumer blew up'); };
  p.input.innerText = 'text';
  // Must not throw
  p.domMod.onInput(st, () => ['d'], null);
});

test('pd-dom: onInput — async ML path updates when result arrives', async () => {
  const p = freshPD();
  const st = state(null, p.input);
  const seen = [];
  st.onDetect = (ev) => seen.push(ev);
  p.input.innerText = 'prompt';
  p.domMod.onInput(st, () => ['regex'], () => Promise.resolve(['ml']));
  await sleep(10);
  assert.deepEqual(seen, [['regex'], ['ml']]);
  assert.deepEqual(st.lastDetections, ['ml']);
});

test('pd-dom: onInput — ML result discarded if the input changed meanwhile', async () => {
  const p = freshPD();
  const st = state(null, p.input);
  const seen = [];
  st.onDetect = (ev) => seen.push(ev);
  p.input.innerText = 'one';
  p.domMod.onInput(st, () => ['r1'], () => sleep(5).then(() => ['ml']));
  p.input.innerText = 'two';
  p.domMod.onInput(st, () => ['r2'], null);
  await sleep(20);
  // 'ml' arrived when lastValue was 'two' — discarded
  assert.deepEqual(seen, [['r1'], ['r2']]);
});

test('pd-dom: onInput — async ML rejection falls back gracefully', async () => {
  const p = freshPD();
  const st = state(null, p.input);
  const seen = [];
  st.onDetect = (ev) => seen.push(ev);
  p.input.innerText = 'x';
  p.domMod.onInput(st, () => ['r'], () => Promise.reject(new Error('model down')));
  await sleep(10);
  assert.deepEqual(seen, [['r']]);
  // Empty ML result does not re-fire onDetect
  p.input.innerText = 'y';
  p.domMod.onInput(st, () => ['r2'], () => Promise.resolve([]));
  await sleep(10);
  assert.equal(seen.length, 2);
});

// ----------------------------------------------------------------------
// prompt-detect-dom.js — onSendClick / onKeyDown
// ----------------------------------------------------------------------

test('pd-dom: onSendClick — cancel decision, empty input no-op', async () => {
  const p = freshPD();
  const st = state(null, p.input);
  const intercepted = [];
  st.onSendIntercept = (ev, text) => { intercepted.push([ev, text]); return { action: 'cancel' }; };
  p.input.innerText = '';
  const ev1 = new p.dom.Event('click');
  p.domMod.onSendClick(ev1, st, () => ['d'], null);
  assert.equal(intercepted.length, 0, 'empty input not intercepted');

  p.input.innerText = 'has detections';
  const ev2 = new p.dom.Event('click');
  p.domMod.onSendClick(ev2, st, () => ['d'], null);
  assert.ok(ev2.defaultPrevented, 'send click prevented');
  assert.ok(ev2._propagationStopped);
  assert.equal(intercepted.length, 1);
});

test('pd-dom: onSendClick — send decision re-clicks the button on the next tick', async () => {
  const p = freshPD();
  const st = state(null, p.input, p.send);
  st.onSendIntercept = () => ({ action: 'send' });
  p.input.innerText = 'x';
  const clicks = [];
  p.send.addEventListener('click', () => clicks.push('native'));
  const ev = new p.dom.Event('click');
  p.domMod.onSendClick(ev, st, () => ['d'], null);
  assert.ok(ev.defaultPrevented);
  assert.equal(clicks.length, 0, 'not re-clicked synchronously');
  await sleep(10);
  assert.equal(clicks.length, 1, 're-dispatched on the next tick');
});

test('pd-dom: onSendClick — redact decision rewrites the input value', async () => {
  const p = freshPD();
  const st = state(null, p.input, p.send);
  st.onSendIntercept = () => ({ action: 'redact' });
  p.input.innerText = 'card 4111111111111111 here';
  const ev = new p.dom.Event('click');
  p.domMod.onSendClick(ev, st,
    () => [{ value: '4111111111111111', category: 'pii_credit_card' }], null);
  assert.ok(p.input.innerText.indexOf('[REDACTED]') !== -1);
  assert.ok(p.input.innerText.indexOf('4111111111111111') === -1);
});

test('pd-dom: onSendClick — onSendIntercept throwing is contained', async () => {
  const p = freshPD();
  const st = state(null, p.input, p.send);
  st.onSendIntercept = () => { throw new Error('boom'); };
  p.input.innerText = 'x';
  const ev = new p.dom.Event('click');
  p.domMod.onSendClick(ev, st, () => ['d'], null); // must not throw
});

test('pd-dom: onKeyDown — Enter guards and redact/send decisions', async () => {
  const p = freshPD();
  const chatgpt = { id: 'chatgpt', submitMethod: 'enter' };
  const st = state(chatgpt, p.input, p.send);

  // Non-Enter key, Shift+Enter, Ctrl+Enter: all pass through
  for (const init of [{ key: 'a' }, { key: 'Enter', shiftKey: true },
    { key: 'Enter', ctrlKey: true }, { key: 'Enter', altKey: true },
    { key: 'Enter', metaKey: true }]) {
    const ev = new p.dom.Event('keydown', init);
    p.domMod.onKeyDown(ev, st, () => ['d'], null);
    assert.ok(!ev.defaultPrevented, 'not intercepted for ' + JSON.stringify(init));
  }
  // click-submission providers are not Enter-intercepted at all
  const clickProv = state({ id: 'copilot', submitMethod: 'click' }, p.input);
  const evC = new p.dom.Event('keydown', { key: 'Enter' });
  p.domMod.onKeyDown(evC, clickProv, () => ['d'], null);
  assert.ok(!evC.defaultPrevented);

  // Empty input: Enter not intercepted
  const evE = new p.dom.Event('keydown', { key: 'Enter' });
  p.domMod.onKeyDown(evE, st, () => ['d'], null);
  assert.ok(!evE.defaultPrevented);

  // Detections + cancel
  p.input.innerText = 'secret';
  st.onSendIntercept = () => ({ action: 'cancel' });
  const ev1 = new p.dom.Event('keydown', { key: 'Enter' });
  p.domMod.onKeyDown(ev1, st, () => ['d'], null);
  assert.ok(ev1.defaultPrevented);

  // Redact decision
  st.onSendIntercept = () => ({ action: 'redact' });
  p.input.innerText = 'secret value';
  const ev2 = new p.dom.Event('keydown', { key: 'Enter' });
  p.domMod.onKeyDown(ev2, st, () => [{ value: 'secret', category: 'pii' }], null);
  assert.ok(p.input.innerText.indexOf('[REDACTED]') !== -1);

  // onSendIntercept throwing is contained
  st.onSendIntercept = () => { throw new Error('x'); };
  const ev3 = new p.dom.Event('keydown', { key: 'Enter' });
  p.domMod.onKeyDown(ev3, st, () => ['d'], null);

  // No provider → early return
  p.domMod.onKeyDown(new p.dom.Event('keydown', { key: 'Enter' }),
    state(null, p.input), () => ['d'], null);
  // No input → early return
  p.domMod.onKeyDown(new p.dom.Event('keydown', { key: 'Enter' }),
    state(chatgpt, null), () => ['d'], null);
});

// ----------------------------------------------------------------------
// prompt-detect-lifecycle.js
// ----------------------------------------------------------------------

test('pd-lifecycle: attach binds capture listeners + indicator; detach removes them', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input, p.send);

  p.lifecycle.attach(st, (fn) => fn, () => [], null, () => {});
  assert.equal(st.attached, true);
  // Capture listeners on the input: input + keyup + keydown
  assert.equal(st.input._listenerCount('input', true), 1);
  assert.equal(st.input._listenerCount('keyup', true), 1);
  assert.equal(st.input._listenerCount('keydown', true), 1);
  assert.equal(st.sendButton._listenerCount('click', true), 1);
  // The indicator chip was injected by attach()
  assert.ok(p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));

  // Attach twice is a no-op
  p.lifecycle.attach(st, (fn) => fn, () => [], null, () => {});
  assert.equal(st.input._listenerCount('input', true), 1);

  // Detach removes exactly the bound listeners and the indicator
  p.lifecycle.detach(st);
  assert.equal(st.attached, false);
  assert.equal(st.input._listenerCount('input', true), 0);
  assert.equal(st.input._listenerCount('keyup', true), 0);
  assert.equal(st.input._listenerCount('keydown', true), 0);
  assert.equal(st.sendButton._listenerCount('click', true), 0);
  assert.ok(!p.dom.document.querySelector('[data-aegisgate-lens="indicator"]'));
  // Detach when not attached is a no-op
  p.lifecycle.detach(st);
  // Attach with no input is a no-op
  p.lifecycle.attach(state(null, null), (fn) => fn, () => [], null, () => {});
});

test('pd-lifecycle: attach without a send button binds only the input listeners', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input, null);
  p.lifecycle.attach(st, (fn) => fn, () => [], null, () => {});
  assert.equal(st.attached, true);
  assert.equal(st.input._listenerCount('input', true), 1);
  // No send button → no click listener, but attach still succeeds
  p.lifecycle.detach(st);
});

test('pd-lifecycle: attach with a broken element logs and does not mark attached', async () => {
  const p = freshPD();
  await sleep(10);
  const broken = p.dom.document.createElement('div');
  broken.addEventListener = () => { throw new Error('detached node'); };
  const st = state(null, broken);
  p.lifecycle.attach(st, (fn) => fn, () => [], null, () => {});
  assert.notEqual(st.attached, true);
});

test('pd-lifecycle: onMutation re-attaches when the input is replaced', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input, p.send);
  p.lifecycle.attach(st, (fn) => fn, () => [], null, () => {});
  assert.equal(st.attached, true);

  // Simulate the SPA replacing the composer's input element
  const newInput = p.dom.document.createElement('div');
  newInput.setAttribute('contenteditable', 'true');
  newInput.id = 'prompt-textarea';
  p.wrap.replaceWith ? null : null;
  p.input.remove();
  p.wrap.appendChild(newInput);

  p.lifecycle.onMutation([], st,
    (s) => p.lifecycle.attach(s, (fn) => fn, () => [], null, () => {}),
    p.lifecycle.detach);
  assert.equal(st.input, newInput, 're-attached to the new element');
  assert.equal(st.attached, true);
  assert.equal(st.sendButton, p.send);
});

test('pd-lifecycle: onMutation detaches when the input disappears', async () => {
  const p = freshPD();
  await sleep(10);
  const st = state(null, p.input, p.send);
  p.lifecycle.attach(st, (fn) => fn, () => [], null, () => {});
  p.input.remove();
  p.lifecycle.onMutation([], st,
    (s) => p.lifecycle.attach(s, (fn) => fn, () => [], null, () => {}),
    p.lifecycle.detach);
  assert.equal(st.input, null);
  assert.equal(st.sendButton, null);
  assert.equal(st.attached, false);
  // No provider → no-op
  p.lifecycle.onMutation([], state(null, null), () => {}, () => {});
  // Same input still present → no re-attach churn
  const st2 = state(null, p.input);
  p.wrap.appendChild(p.input);
  p.lifecycle.onMutation([], st2,
    (s) => { throw new Error('must not re-attach'); }, () => {});
  // selectors.findInput throwing is contained
  const boom = state(null, p.input);
  globalThis.__lensSelectors = {
    findInput: () => { throw new Error('DOM exploded'); },
    findSendButton: () => null
  };
  p.lifecycle.onMutation([], boom, () => {}, () => {});
});

// ----------------------------------------------------------------------
// prompt-detect.js (the aggregator)
// ----------------------------------------------------------------------

test('prompt-detect: init happy path — provider found, input attached, observer live', async () => {
  const p = freshPD();
  globalThis.__lensDispatcher = { detect: () => ({ events: [] }), detectAsync: async () => ({ events: [] }) };
  const st = p.pd.getState();
  const ok = p.pd.init({ onDetect: () => {}, onSendIntercept: () => ({ action: 'cancel' }) });
  assert.equal(ok, true);
  const s = p.pd.getState();
  assert.equal(s.provider, 'chatgpt');
  assert.equal(s.hasInput, true);
  assert.equal(s.inputAttached, true);
  const obs = p.dom.MutationObserver.instances[p.dom.MutationObserver.instances.length - 1];
  assert.ok(obs._observing);
  assert.equal(obs._observations[0].target, p.dom.document.body);
  assert.deepEqual(obs._observations[0].opts, { childList: true, subtree: true });

  // The observer callback re-attaches when the input is replaced
  p.input.remove();
  const newInput = p.dom.document.createElement('div');
  newInput.setAttribute('contenteditable', 'true');
  newInput.id = 'prompt-textarea';
  p.wrap.appendChild(newInput);
  obs._fire([]);
  const s2 = p.pd.getState();
  assert.equal(s2.hasInput, true);
  assert.equal(s2.inputAttached, true);

  // shutdown disconnects the observer and detaches
  p.pd.shutdown();
  assert.equal(obs._disconnected, true);
  const s3 = p.pd.getState();
  assert.equal(s3.inputAttached, false);
  assert.equal(s3.hasInput, false);
  assert.equal(s3.provider, null);
});

test('prompt-detect: init without a provider returns false, no observer', async () => {
  const p = freshPD();
  p.dom.window.location.hostname = 'unknown.example.com';
  const nBefore = p.dom.MutationObserver.instances.length;
  const ok = p.pd.init({});
  assert.equal(ok, false);
  assert.equal(p.pd.getState().provider, null);
  assert.equal(p.dom.MutationObserver.instances.length, nBefore);
});

test('prompt-detect: init with provider but missing input still observes (SPA retry)', async () => {
  const p = freshPD();
  // Remove the input: findInput misses; the observer must still spin up
  p.input.remove();
  const ok = p.pd.init({});
  assert.equal(ok, true);
  assert.equal(p.pd.getState().hasInput, false);
  const obs = p.dom.MutationObserver.instances[p.dom.MutationObserver.instances.length - 1];
  assert.ok(obs._observing);
  p.pd.shutdown();
});

test('prompt-detect: init fails cleanly when MutationObserver cannot be created', async () => {
  const p = freshPD();
  class ExplodingObserver {
    constructor() { throw new Error('no MutationObserver in this context'); }
  }
  globalThis.MutationObserver = ExplodingObserver;
  const ok = p.pd.init({});
  assert.equal(ok, false);
});

test('prompt-detect: detectPrompt delegates to the dispatcher; missing dispatcher = []', async () => {
  const p = freshPD();
  delete globalThis.__lensDispatcher;
  assert.deepEqual(p.pd.detectPrompt('anything'), []);

  const calls = [];
  globalThis.__lensDispatcher = {
    detect: (t) => { calls.push(t); return { events: ['e1'] }; }
  };
  assert.deepEqual(p.pd.detectPrompt('hi'), ['e1']);
  assert.deepEqual(calls, ['hi']);
});

test('prompt-detect: detectPromptAsync falls back to sync on async failure', async () => {
  const p = freshPD();
  globalThis.__lensDispatcher = {
    detect: () => ({ events: ['sync'] }),
    detectAsync: () => Promise.reject(new Error('ml offline'))
  };
  const out = await p.pd.detectPromptAsync('x');
  assert.deepEqual(out, ['sync']);
  // No dispatcher at all → []
  delete globalThis.__lensDispatcher;
  assert.deepEqual(await p.pd.detectPromptAsync('x'), []);
});

test('prompt-detect: debounce coalesces bursts into one call', async () => {
  const p = freshPD();
  // Use the module's internal debounce through init's attached
  // listener: fire three input events quickly; only one detection.
  globalThis.__lensDispatcher = { detect: () => ({ events: [] }), detectAsync: async () => ({ events: [] }) };
  const seen = [];
  p.pd.init({ onDetect: (ev) => seen.push(ev) });
  p.input.innerText = 'a';
  p.input.dispatchEvent(new p.dom.Event('input'));
  p.input.dispatchEvent(new p.dom.Event('input'));
  p.input.dispatchEvent(new p.dom.Event('input'));
  await sleep(320); // DEBOUNCE_MS
  assert.equal(seen.length, 1, 'debounced to a single detection pass');
});

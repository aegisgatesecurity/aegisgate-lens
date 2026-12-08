// AegisGate Lens — test/unit/selectors-dom.test.mjs
//
// Cluster B (v0.8.0 coverage Phase 2): selectors.js DOM paths against
// the shared mock-dom stub — findInput's visible-fallback loop,
// getInputValue/setInputValue for textarea/input/contenteditable,
// findContainer, findSendButton, and identifyProvider host matching.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { LENS_ROOT, runModuleSource, resetGlobals } from '../helpers/load-module.js';
import { installMockDom, resetMockDom } from '../helpers/mock-dom.js';

const SELECTORS_SRC = readFileSync(join(LENS_ROOT, 'src/util/selectors.js'), 'utf8');

function freshSelectors(hostname, bodyHTML) {
  resetGlobals();
  const dom = installMockDom({
    hostname: hostname || 'chatgpt.com',
    readyState: 'complete',
    bodyHTML: bodyHTML || '<div id="composer"></div>'
  });
  runModuleSource(SELECTORS_SRC, join(LENS_ROOT, 'src/util/selectors.js'));
  return { dom, sel: globalThis.__lensSelectors };
}

test('selectors: findInput uses the provider selector first', () => {
  const p = freshSelectors('chatgpt.com', `
    <div id="prompt-textarea" contenteditable="true">x</div>
  `);
  const prov = p.sel.PROVIDERS.find((x) => x.id === 'chatgpt');
  const input = p.sel.findInput(prov);
  assert.equal(input && input.id, 'prompt-textarea');
});

test('selectors: findInput falls back to a VISIBLE generic textarea', () => {
  // Provider selector misses (no matching selector in the DOM);
  // the fallback loop picks a big-enough textarea.
  const p = freshSelectors('mistral', `
    <textarea id="t1" placeholder="Ask anything" style=""></textarea>
  `);
  const prov = p.sel.PROVIDERS.find((x) => x.id === 'mistral');
  const input = p.sel.findInput(prov);
  assert.ok(input, 'fallback found the textarea');
  assert.equal(input.id, 't1');
  assert.equal(input._rect.width, 0); // rect defaults (no visibility data)
});

test('selectors: findInput skips invisible fallbacks and returns null on total miss', () => {
  const p = freshSelectors('chatgpt.com', `
    <textarea placeholder="Ask nothing"></textarea>
    <div contenteditable="true"></div>
  `);
  // chatgpt's provider selector misses (its selector needs ids/classes);
  // every fallback has a zero-size rect → not visible → null
  const prov = p.sel.PROVIDERS.find((x) => x.id === 'chatgpt');
  const el = p.dom.document.querySelector('textarea');
  el._rect = { width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 };
  assert.equal(p.sel.findInput(prov), null);
  assert.equal(p.sel.findInput(null), null, 'no provider → null');
});

test('selectors: getInputValue — textarea, input, contenteditable, unknown', () => {
  const p = freshSelectors('chatgpt.com', `
    <textarea id="ta">text value</textarea>
    <input id="in" value="input value" />
    <div id="ce" contenteditable="true">ce text</div>
    <div id="plain">plain text</div>
  `);
  const d = p.dom.document;
  assert.equal(p.sel.getInputValue(d.getElementById('ta')), 'text value');
  assert.equal(p.sel.getInputValue(d.getElementById('in')), 'input value');
  assert.equal(p.sel.getInputValue(d.getElementById('ce')), 'ce text');
  assert.equal(p.sel.getInputValue(d.getElementById('plain')), 'plain text');
  assert.equal(p.sel.getInputValue(null), '');
});

test('selectors: setInputValue — textarea + input dispatch input/change; contenteditable sets text', () => {
  const p = freshSelectors('chatgpt.com', `
    <textarea id="ta"></textarea>
    <input id="in" />
    <div id="ce" contenteditable="true"></div>
    <div id="plain"></div>
  `);
  const d = p.dom.document;
  const ta = d.getElementById('ta');
  const events = [];
  for (const el of [ta, d.getElementById('in'), d.getElementById('ce')]) {
    el.addEventListener('input', () => events.push(el.id + ':input'));
    el.addEventListener('change', () => events.push(el.id + ':change'));
  }
  p.sel.setInputValue(ta, 'new ta text');
  assert.equal(ta.value, 'new ta text');
  const inEl = d.getElementById('in');
  p.sel.setInputValue(inEl, 'new input text');
  assert.equal(inEl.value, 'new input text');
  const ce = d.getElementById('ce');
  p.sel.setInputValue(ce, 'new ce text');
  assert.equal(ce.innerText, 'new ce text');
  p.sel.setInputValue(null, 'x'); // no-op guard
  assert.deepEqual(events, ['ta:input', 'ta:change', 'in:input', 'in:change', 'ce:input']);
});

test('selectors: findSendButton + findContainer', () => {
  const p = freshSelectors('copilot.microsoft.com', `
    <form id="f"><textarea name="userInput"></textarea>
      <button id="sb" type="submit">send</button></form>
    <div id="main" role="main"></div>
  `);
  const prov = p.sel.PROVIDERS.find((x) => x.id === 'copilot');
  const btn = p.sel.findSendButton(prov);
  assert.equal(btn && btn.id, 'sb');
  assert.equal(p.sel.findSendButton({}), null, 'no sendSelector → null');
  const cont = p.sel.findContainer(prov);
  assert.equal(cont && cont.id, 'f', 'container selector matched the form');
  assert.equal(p.sel.findContainer(null), p.dom.document.body,
    'no provider → body');
  // Container miss → body
  const q = freshSelectors('meta.ai', `<div id="x">no match</div>`);
  const metaProv = q.sel.PROVIDERS.find((x) => x.id === 'meta_ai');
  assert.equal(q.sel.findContainer(metaProv), q.dom.document.body);
});

test('selectors: identifyProvider host + subdomain matching, mock host, localhost', () => {
  // Exact host
  const a = freshSelectors('grok.com');
  assert.equal(a.sel.identifyProvider().id, 'grok');
  // Subdomain of a known host
  const b = freshSelectors('chat.www.grok.com');
  assert.equal(b.sel.identifyProvider().id, 'grok');
  // Case-insensitive
  const c = freshSelectors('CHATGPt.COM');
  assert.equal(c.sel.identifyProvider().id, 'chatgpt');
  // Unknown host → null
  const d = freshSelectors('example.org');
  assert.equal(d.sel.identifyProvider(), null);
  // Empty hostname → null
  const e = freshSelectors('example.org');
  e.dom.window.location.hostname = '';
  assert.equal(e.sel.identifyProvider(), null);
  // Test-only mock-host shim (headless smoke per-host pages)
  const f = freshSelectors('localhost');
  f.dom.window.__lensMockHost = 'claude.ai';
  assert.equal(f.sel.identifyProvider().id, 'claude',
    '__lensMockHost overrides the real hostname');
  // Localhost fallback → chatgpt for the smoke runner
  const g = freshSelectors('localhost');
  delete g.dom.window.__lensMockHost;
  assert.equal(g.sel.identifyProvider().id, 'chatgpt');
  const h = freshSelectors('127.0.0.1');
  assert.equal(h.sel.identifyProvider().id, 'chatgpt');
});

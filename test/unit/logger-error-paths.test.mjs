// AegisGate Lens — test/unit/logger-error-paths.test.mjs
//
// Cluster A coverage (v0.8.0 coverage Phase 2): the error paths of
// src/util/logger.js. The doctrine: the logger NEVER silently
// swallows failures — if console itself is broken, logging THROWS
// so the caller knows. These tests pin that contract:
//
//   - info/warn with and without `extra`
//   - console.* throwing -> logger.info/warn/error re-throw
//   - error() with no err object / Error instance / string / object
//   - guard(): non-promise input, rejection logging + re-throw
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadModule, resetGlobals } from '../helpers/load-module.js';

function freshLogger() {
  resetGlobals();
  globalThis.self = globalThis;
  return loadModule('src/util/logger.js', '__lensLogger');
}

// Swap in a recording (or throwing) console; returns restore().
function withConsole(impl) {
  const saved = globalThis.console;
  globalThis.console = impl;
  return () => { globalThis.console = saved; };
}

test('logger: info(msg) and info(msg, extra) hit console.info with the tag', () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ info: (...a) => seen.push(a) });
  log.info('hello');
  log.info('hello', { code: 1 });
  restore();
  assert.equal(seen[0][0], '[AegisGate Lens] hello');
  assert.equal(seen[1][0], '[AegisGate Lens] hello');
  assert.deepEqual(seen[1][1], { code: 1 });
});

test('logger: warn(msg) and warn(msg, extra) hit console.warn', () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ warn: (...a) => seen.push(a) });
  log.warn('careful');
  log.warn('careful', 'detail');
  restore();
  assert.equal(seen[0][0], '[AegisGate Lens] careful');
  assert.equal(seen[1][1], 'detail');
});

test('logger: broken console makes info() throw (never swallow silently)', () => {
  const log = freshLogger();
  const restore = withConsole({
    info: () => { throw new Error('console unavailable'); },
  });
  assert.throws(() => log.info('x'), /logger\.info failed: console unavailable/);
  restore();
});

test('logger: broken console makes warn() throw', () => {
  const log = freshLogger();
  const restore = withConsole({
    warn: () => { throw new Error('sandboxed'); },
  });
  assert.throws(() => log.warn('x'), /logger\.warn failed: sandboxed/);
  restore();
});

test('logger: broken console makes error() throw too', () => {
  const log = freshLogger();
  const restore = withConsole({
    error: () => { throw new Error('gone'); },
  });
  assert.throws(() => log.error('x', new Error('inner')), /logger\.error failed: gone/);
  restore();
});

test('logger: error() with no err object says so explicitly', () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ error: (...a) => seen.push(a) });
  log.error('init failed');
  log.error('init failed', null);
  restore();
  assert.equal(seen[0][0], '[AegisGate Lens] init failed (no err object provided)');
  assert.equal(seen[1][0], '[AegisGate Lens] init failed (no err object provided)');
});

test('logger: error() with an Error instance logs message + stack', () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ error: (...a) => seen.push(a) });
  const err = new Error('boom');
  log.error('flush failed', err);
  restore();
  assert.equal(seen[0][0], '[AegisGate Lens] flush failed:');
  assert.equal(seen[0][1], 'boom');
  assert.ok(String(seen[0][2]).includes('Error: boom'), 'stack logged');
});

test('logger: error() with a non-Error value logs the raw value', () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ error: (...a) => seen.push(a) });
  log.error('timeout', 'ETIMEDOUT after 10s');
  restore();
  assert.equal(seen[0][1], 'ETIMEDOUT after 10s');
});

test('logger: guard() rejects non-promise input and logs it', async () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ error: (...a) => seen.push(a) });
  await assert.rejects(
    () => log.guard('analytics.flush', 'not-a-promise'),
    /logger\.guard: not a promise/,
  );
  restore();
  assert.ok(seen.length >= 1, 'the misuse was logged, not swallowed');
});

test('logger: guard() logs a rejection with context and re-throws it', async () => {
  const log = freshLogger();
  const seen = [];
  const restore = withConsole({ error: (...a) => seen.push(a) });
  const boom = new Error('network down');
  await assert.rejects(
    () => log.guard('ioc.pull', Promise.reject(boom)),
    (e) => e === boom, 'the SAME error object re-throws',
  );
  restore();
  assert.equal(seen[0][0], '[AegisGate Lens] ioc.pull:');
  assert.equal(seen[0][1], 'network down');
});

test('logger: guard() passes a resolved promise through untouched', async () => {
  const log = freshLogger();
  const restore = withConsole({ info: () => {}, error: () => { throw new Error('should not log'); } });
  const v = await log.guard('ok.path', Promise.resolve(42));
  restore();
  assert.equal(v, 42);
});

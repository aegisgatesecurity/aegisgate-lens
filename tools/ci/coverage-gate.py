#!/usr/bin/env python3
# AegisGate Lens — tools/ci/coverage-gate.py
#
# COVERAGE GATE (v0.8.0 coverage Phase 1).
#
# Doctrine: 90% universal hard floor. NO functional-code exemptions.
# The only exclusions are genuinely-untestable browser-only shims
# (mirroring the Go repos' "[no statements]" pattern). This gate is a
# RATCHET: the floor below only goes UP, never down. Each time real
# coverage rises, raise COVERAGE_FLOOR to the new measured value
# rounded DOWN to a whole point. The end state is COVERAGE_FLOOR = 90.
#
# Why this gate exists:
#   The prior "94.7% partial" figure was not a real measurement —
#   node --test coverage only reports files the tests actually load,
#   and the old (0, eval) loader hid even loaded files from V8
#   coverage. This gate computes coverage over the ENTIRE src/ tree
#   (every .js file, minus the documented shim exclusions, counted
#   from the merged lcov of ALL test suites). A src file no test
#   loads is a hard ERROR, not silently skipped.
#
# Inputs: one or more lcov files produced by
#   node --test --experimental-test-coverage \
#        --test-reporter=lcov --test-reporter-destination=<file> ...
#
# Usage:
#   coverage-gate.py <lcov-file> [<lcov-file> ...]
# Exit: 0 if measured coverage >= FLOOR (and no integrity errors),
#       1 otherwise.
#
# Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import re
import sys
import os

# ======================================================================
# THE FLOOR (ratchet — only goes up; target: 90)
# ======================================================================
# Founder doctrine: 90% universal hard floor, NO functional-code
# exemptions. Initial floor = the honest measured value rounded
# DOWN to the nearest whole point (Phase 1 measurement, 2026-12-08).
# Phase 2 climbs the floor toward 90; never lower it.
# Cluster C batch (2026-12-08): pure-logic core/detectors covered
# (domain_hash, char-normalizer, schema, detectors/index,
# attack_patterns, policy, entitlement all >= 90%) → honest aggregate
# rose 73.64% → 79.73%; floor ratcheted 73 → 79.
# Cluster A batch (2026-12-08): service-worker/backend files covered
# (background.js, ioc-pull.js, rampart-bridge.js, util/logger.js all
# >= 90% via sw-lifecycle / sensor-modules-edge / logger-error-paths
# tests + coverage-visible integration loaders) → honest aggregate rose
# 79.73% → 87.07%; floor ratcheted 79 → 87.
# Cluster B batch (2026-12-08, FINAL): the DOM/banner lifecycle files
# (popup.js, content.js, prompt-detect-dom/lifecycle.js, welcome.js,
# banner-ui-lifecycle.js, bootstrap.js, dismiss.js, prompt-detect.js,
# selectors.js) all >= 97% via the shared mock-dom stub in
# test/helpers/mock-dom.js (real HTML parsing, capture/bubble event
# dispatch, MutationObserver fake, storage.onChanged) — every file in
# the tree is now >= 90%; honest aggregate 87.07% → 98.93%; floor
# ratcheted 87 → 98. The 90% universal floor target is MET for every
# file; the end-state floor of 90 is now enforced with margin.
COVERAGE_FLOOR = 98  # percent — ratchet; the 90 target is met

# ======================================================================
# BROWSER-ONLY SHIM EXCLUSIONS (documented; NO functional code here)
# ======================================================================
# MUST mirror BROWSER_ONLY_SHIM_EXCLUSIONS in
# test/unit/coverage-load-all.test.mjs (the gate fails with
# EXCLUSION_DRIFT if the two lists differ).
BROWSER_ONLY_SHIM_EXCLUSIONS = [
    # Firefox MV3 namespace shim: its entire behavior is aliasing
    # the host browser's `browser.*` global to `chrome.*`. Node has
    # neither global; testing the alias would fake the host browser
    # itself. Browser-only shim in the "[no statements]" spirit —
    # NOT a functional-code exemption.
    'src/browser-compat.js',
]

SRC_ROOT = 'src'


def parse_lcov(path):
    """Parse one lcov file -> {relpath: {line: hit_count}}."""
    per_file = {}
    sf = None
    with open(path, 'r', encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if line.startswith('SF:'):
                sf = line[3:]
            elif line.startswith('DA:') and sf:
                lineno, hits = line[3:].split(',')[:2]
                d = per_file.setdefault(sf, {})
                n = int(lineno)
                d[n] = max(d.get(n, 0), int(hits))
            elif line == 'end_of_record':
                sf = None
    return per_file


def walk_src(root):
    """All .js files under src/, as repo-relative paths."""
    out = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.endswith('.js'):
                full = os.path.join(dirpath, name)
                out.append(os.path.relpath(full, '.').replace(os.sep, '/'))
    return sorted(out)


def main():
    if len(sys.argv) < 2:
        print('usage: coverage-gate.py <lcov-file> [...]')
        return 2

    # --- integrity: exclusion list must reference real files ---
    all_src = walk_src(SRC_ROOT)
    for excl in BROWSER_ONLY_SHIM_EXCLUSIONS:
        if excl not in all_src:
            print('COVERAGE GATE ERROR: exclusion references missing file: ' + excl)
            return 1

    # --- integrity: EXCLUSION_DRIFT check against the canary test ---
    canary = os.path.join('test', 'unit', 'coverage-load-all.test.mjs')
    if os.path.exists(canary):
        with open(canary, 'r', encoding='utf-8') as fh:
            text = fh.read()
        m = re.search(r'BROWSER_ONLY_SHIM_EXCLUSIONS\s*=\s*\[(.*?)\]',
                      re.sub(r'//[^\n]*', '', text, flags=re.S), re.S)
        if not m:
            print('COVERAGE GATE ERROR: cannot read the canary exclusion list '
                  'from ' + canary)
            return 1
        canary_list = re.findall(r"'([^']+)'", m.group(1))
        if sorted(canary_list) != sorted(BROWSER_ONLY_SHIM_EXCLUSIONS):
            print('COVERAGE GATE ERROR: EXCLUSION_DRIFT — '
                  'tools/ci/coverage-gate.py and '
                  'test/unit/coverage-load-all.test.mjs disagree:')
            print('  gate:   ' + repr(sorted(BROWSER_ONLY_SHIM_EXCLUSIONS)))
            print('  canary: ' + repr(sorted(canary_list)))
            return 1

    # --- merge lcov files (max hit per line per file) ---
    merged = {}
    for path in sys.argv[1:]:
        for rel, lines in parse_lcov(path).items():
            norm = rel.replace(os.sep, '/')
            if not norm.startswith(SRC_ROOT + '/'):
                # outside src/ (test files etc.) — not in the denominator
                if not norm.startswith('test'):
                    pass  # bundle/dist artifacts: ignore silently
                continue
            tgt = merged.setdefault(norm, {})
            for n, hits in lines.items():
                tgt[n] = max(tgt.get(n, 0), hits)

    excluded = set(BROWSER_ONLY_SHIM_EXCLUSIONS)
    in_scope = [f for f in all_src if f not in excluded]

    # --- integrity: every in-scope file must appear in the lcov ---
    never_loaded = [f for f in in_scope if f not in merged]
    if never_loaded:
        print('COVERAGE GATE ERROR: src files never loaded by any test '
              '(counted as 0%, but they MUST be loaded by the coverage '
              'canary so they are measurable):')
        for f in never_loaded:
            print('  NEVER LOADED: ' + f)
        return 1

    # --- compute honest line coverage over the whole src/ tree ---
    total_lines = 0
    covered_lines = 0
    per_file = []
    for f in in_scope:
        lines = merged[f]
        lf = len(lines)
        lh = sum(1 for h in lines.values() if h > 0)
        total_lines += lf
        covered_lines += lh
        pct = (100.0 * lh / lf) if lf else 100.0
        per_file.append((f, pct, lh, lf))

    if total_lines == 0:
        print('COVERAGE GATE ERROR: no coverage data found')
        return 1

    overall = 100.0 * covered_lines / total_lines

    print('=' * 74)
    print('AegisGate Lens — honest line coverage (whole src/ tree, '
          'all suites merged)')
    print('=' * 74)
    print('%-42s %7s %9s' % ('file', '%', 'hit/total'))
    print('-' * 74)
    for f, pct, lh, lf in sorted(per_file, key=lambda x: x[1]):
        print('%-42s %6.2f %6d/%d' % (f, pct, lh, lf))
    print('-' * 74)
    print('OVERALL: %.2f%% (%d/%d executable lines over %d files; '
          '%d shim file(s) excluded)' % (
              overall, covered_lines, total_lines, len(in_scope),
              len(excluded)))
    print('FLOOR: %d%% (ratchet — only goes up; target: 90%% '
          'universal hard floor, no functional-code exemptions)' % COVERAGE_FLOOR)

    if overall < COVERAGE_FLOOR:
        print('COVERAGE GATE: FAIL (%.2f%% < %d%% floor)' % (overall, COVERAGE_FLOOR))
        return 1
    print('COVERAGE GATE: PASS (%.2f%% >= %d%% floor)' % (overall, COVERAGE_FLOOR))
    return 0


if __name__ == '__main__':
    sys.exit(main())

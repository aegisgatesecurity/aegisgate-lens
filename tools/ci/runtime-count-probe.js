// Empirical runtime-truth probe: load detector modules the way the
// content_scripts do (plain script evaluation in a shared realm, each
// IIFE registering self.__lensX), then count the registered pattern keys.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..', '..');
const FILES = [
  ['pii', ['pii-us-core.js', 'pii-us-extended.js', 'pii-international-id.js', 'pii-financial.js', 'pii.js'], '__lensPII'],
  ['secrets', ['secrets.js'], '__lensSecrets'],
  ['xss', ['source_xss.js'], '__lensXSS'],
  ['compliance', ['compliance.js'], '__lensCompliance'],
  ['ot', ['ot-protocols.js'], '__lensOT_protocols'],
  ['attack', ['attack_patterns.js'], '__lensAttackPatterns'],
];

// Mirrors manifest.json content_scripts order: schema + regex facets evaluated
// into one shared globalThis, exactly like the browser script loader.
const ctx = vm.createContext({ console });
vm.runInContext('var self = globalThis;', ctx);

let grand = 0;
const per = {};
for (const [facet, files, g] of FILES) {
  for (const f of files) {
    const src = fs.readFileSync(path.join(ROOT, 'src/detectors/regex', f), 'utf8');
    vm.runInContext(src, ctx, { filename: f });
  }
  const mod = ctx[g];
  if (!mod || !mod.patterns) { console.log(`${facet}: GLOBAL ${g} NOT REGISTERED`); continue; }
  const keys = Object.keys(mod.patterns);
  per[facet] = keys.length;
  grand += keys.length;
  console.log(`${facet}: ${keys.length} runtime-registered pattern keys (via ${g})`);
}
console.log('TOTAL:', grand);
console.log(JSON.stringify(per));

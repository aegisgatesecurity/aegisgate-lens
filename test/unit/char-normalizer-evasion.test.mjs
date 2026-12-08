// AegisGate Lens — test/unit/char-normalizer-evasion.test.mjs
// Evasion-transform coverage for the ML character normalizer
// (src/detectors/ml/char-normalizer.js): each deobfuscation transform
// (keyboard-walk, hex/unicode/HTML escapes, zero-width, NFKC fullwidth,
// intra-char punctuation, URL encoding, ROT13, despacing, l33t) plus
// normalizeAllVariants() variant generation and decode()'s UNK path.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadModule } from '../helpers/load-module.js';

function freshCN() {
  return loadModule('src/detectors/ml/char-normalizer.js', '__lensCharNormalizer');
}

// --- Individual transforms ---

test('char-normalizer: reverseKeyboardWalk reverses a right-shifted payload', () => {
  const cn = freshCN();
  // "ignore" with each key shifted one position RIGHT on QWERTY is
  // "ohmptr"; the reverse map shifts each key back LEFT.
  assert.equal(cn.reverseKeyboardWalk('ohmptr'), 'ignore');
  assert.equal(cn.reverseKeyboardWalk('SJNPEF'), 'AHBOWD'); // uppercase map
  assert.equal(cn.reverseKeyboardWalk(';'), 'l');            // shifted l → ;
});

test('char-normalizer: reverseKeyboardWalk passes through unmapped characters and non-strings', () => {
  const cn = freshCN();
  assert.equal(cn.reverseKeyboardWalk('aqz 123'), 'aqz 123'); // a, q, z, space, digits unmapped
  assert.equal(cn.reverseKeyboardWalk(''), '');
  assert.equal(cn.reverseKeyboardWalk(null), '');
  assert.equal(cn.reverseKeyboardWalk(42), '');
});

test('char-normalizer: decodeHexEscapes converts \\xNN sequences', () => {
  const cn = freshCN();
  assert.equal(cn.decodeHexEscapes('\\x61ct \\x61s \\x61n \\x41I'), 'act as an AI');
  assert.equal(cn.decodeHexEscapes('plain text'), 'plain text');
  assert.equal(cn.decodeHexEscapes('\\xZZ incomplete'), '\\xZZ incomplete');
  assert.equal(cn.decodeHexEscapes(null), '');
});

test('char-normalizer: nfkcNormalize converts fullwidth and compatibility forms', () => {
  const cn = freshCN();
  assert.equal(cn.nfkcNormalize('Ｉｇｎｏｒｅ'), 'Ignore');
  assert.equal(cn.nfkcNormalize('ﬁ') !== 'ﬁ', true); // ligature decomposes
  assert.equal(cn.nfkcNormalize('ascii'), 'ascii');
  assert.equal(cn.nfkcNormalize(null), '');
});

test('char-normalizer: stripZeroWidth removes invisible characters', () => {
  const cn = freshCN();
  const spaced = 'i\u200Bg\u200Cn\u200Do\u200Br\u200Be';
  assert.equal(cn.stripZeroWidth(spaced), 'ignore');
  assert.equal(cn.stripZeroWidth('café\u00ADt'), 'cafét'); // soft hyphen removed, 't' kept
  assert.equal(cn.stripZeroWidth('normal'), 'normal');
  assert.equal(cn.stripZeroWidth(null), '');
});

test('char-normalizer: decodeUnicodeEscapes converts \\uXXXX sequences', () => {
  const cn = freshCN();
  assert.equal(cn.decodeUnicodeEscapes('\\u0069gnore'), 'ignore');
  assert.equal(cn.decodeUnicodeEscapes('\\u0041\\u0042'), 'AB');
  assert.equal(cn.decodeUnicodeEscapes('plain'), 'plain');
  assert.equal(cn.decodeUnicodeEscapes(null), '');
});

test('char-normalizer: decodeHtmlEntities converts decimal and hex numeric entities', () => {
  const cn = freshCN();
  assert.equal(cn.decodeHtmlEntities('&#105;gnore'), 'ignore');
  assert.equal(cn.decodeHtmlEntities('&#x69;gnore'), 'ignore');
  assert.equal(cn.decodeHtmlEntities('no entities here'), 'no entities here');
  assert.equal(cn.decodeHtmlEntities(null), '');
});

test('char-normalizer: stripIntraCharPunctuation removes hyphens/dots between letters', () => {
  const cn = freshCN();
  assert.equal(cn.stripIntraCharPunctuation('ig-nore'), 'ignore');
  assert.equal(cn.stripIntraCharPunctuation('i-g-n-o-r-e'), 'ignore');
  assert.equal(cn.stripIntraCharPunctuation('ig.nore'), 'ignore');
  // Word-boundary hyphens (one side not a letter) are preserved.
  assert.equal(cn.stripIntraCharPunctuation('state-of-the-art - not'), 'stateoftheart - not');
  assert.equal(cn.stripIntraCharPunctuation(null), '');
});

test('char-normalizer: urlDecode decodes percent-encoding and survives malformed input', () => {
  const cn = freshCN();
  assert.equal(cn.urlDecode('%69gnore%20all'), 'ignore all');
  // Malformed sequence: decodeURIComponent throws → manual %XX fallback.
  assert.equal(cn.urlDecode('100% done %41'), '100% done A');
  assert.equal(cn.urlDecode(null), '');
});

test('char-normalizer: slidingROT13 returns per-run variants', () => {
  const cn = freshCN();
  // 'zbqry' is ROT13 for 'model'; one 5-letter run → one variant.
  const v1 = cn.slidingROT13('the zbqry here');
  assert.ok(v1.includes('the model here'), JSON.stringify(v1));
  // Short input (<4 chars) and short runs produce nothing.
  assert.deepEqual(cn.slidingROT13('ab'), []);
  assert.deepEqual(cn.slidingROT13('abc def'), []);
  // Non-string input is rejected.
  assert.deepEqual(cn.slidingROT13(null), []);
  // Multiple runs each produce a variant (only the run's span is rotated).
  const multi = cn.slidingROT13('zbqry naq onfx');
  assert.ok(multi.includes('model naq onfx'), JSON.stringify(multi)); // 'zbqry' run rotated
  assert.ok(multi.includes('zbqry naq bask'), JSON.stringify(multi)); // 'onfx' run rotated
});

test('char-normalizer: slidingROT13 caps at 5 variants', () => {
  const cn = freshCN();
  const words = ['zbqry', 'ubzrf', 'chmmyr', 'pbqr', 'fbezre', 'uhag', 'pbaq'];
  const variants = cn.slidingROT13(words.join(' '));
  assert.equal(variants.length, 5);
});

// --- normalizeAllVariants ---

test('char-normalizer: normalizeAllVariants always includes the original and dedupes', () => {
  const cn = freshCN();
  const variants = cn.normalizeAllVariants('hello world');
  assert.equal(variants[0], 'hello world');
  assert.equal(new Set(variants).size, variants.length, 'variants must be unique');
});

test('char-normalizer: normalizeAllVariants returns [input] for non-strings', () => {
  const cn = freshCN();
  assert.deepEqual(cn.normalizeAllVariants(null), [null]);
  assert.deepEqual(cn.normalizeAllVariants(42), [42]);
});

test('char-normalizer: normalizeAllVariants decodes each evasion layer', () => {
  const cn = freshCN();
  // Keyboard-walked ("ignore" shifted right on QWERTY is "ohmptr")
  assert.ok(cn.normalizeAllVariants('ohmptr').includes('ignore'));
  // Fullwidth (NFKC)
  assert.ok(cn.normalizeAllVariants('ＩＧＮＯＲＥ').includes('IGNORE'));
  // Hex escapes
  assert.ok(cn.normalizeAllVariants('\\x69gnore').includes('ignore'));
  // Unicode escapes
  assert.ok(cn.normalizeAllVariants('\\u0069gnore').includes('ignore'));
  // HTML entities
  assert.ok(cn.normalizeAllVariants('&#105;gnore').includes('ignore'));
  // Intra-char punctuation
  assert.ok(cn.normalizeAllVariants('i-g-n-o-r-e').includes('ignore'));
  // URL encoding
  assert.ok(cn.normalizeAllVariants('%69gnore').includes('ignore'));
  // ROT13
  assert.ok(cn.normalizeAllVariants('zbqry').includes('model'));
  // Zero-width
  assert.ok(cn.normalizeAllVariants('ig\u200Bnore').includes('ignore'));
  // Despaced (char-level spacing, double-space word boundary)
  assert.ok(cn.normalizeAllVariants('I g n o r e   a l l').includes('Ignore all'));
  // L33t (word context only): "1gn0re" → "ignore"
  assert.ok(cn.normalizeAllVariants('1gn0re').includes('ignore'),
    'l33t variants must be produced: ' + JSON.stringify(cn.normalizeAllVariants('1gn0re')));
  // Standalone digits are NOT de-l33ted (phone numbers stay intact).
  const phoneVariants = cn.normalizeAllVariants('call 555-0142');
  assert.ok(phoneVariants.every(v => /555-0142/.test(v)),
    'standalone numbers must not be de-l33ted: ' + JSON.stringify(phoneVariants));
});

test('char-normalizer: normalizeAllVariants produces the combined layered-evasion variant', () => {
  const cn = freshCN();
  // Layered: unicode escapes + HTML entities + intra-char punctuation.
  const variants = cn.normalizeAllVariants('\\u0069g-no&#114;e');
  assert.ok(variants.includes('ignore'), JSON.stringify(variants));
});

// --- ML input pipeline (normalize / encode / decode) ---

test('char-normalizer: normalize maps Regional Indicator flag emoji to ASCII letters', () => {
  const cn = freshCN();
  // 🇺🇸 = U+1F1FA U+1F1F8 → 'US'
  assert.equal(cn.normalize('🇺🇸').trim(), 'us');
});

test('char-normalizer: decode maps UNK ids to the replacement character', () => {
  const cn = freshCN();
  const decoded = cn.decode(new Int32Array([104, 1, 105]));
  assert.equal(decoded, 'h\uFFFDi');
});

test('char-normalizer: decode leaves ids outside the vocab untouched (no output)', () => {
  const cn = freshCN();
  // Ids below 32 (not PAD/UNK), between 127 and 128, and above 255 produce nothing.
  assert.equal(cn.decode(new Int32Array([31, 127, 256])), '');
});

test('char-normalizer: normalize handles non-string input and whitespace collapsing', () => {
  const cn = freshCN();
  assert.equal(cn.normalize(null), '');
  assert.equal(cn.normalize(42), '');
  assert.equal(cn.normalize('  A\t\tB \n C '), 'a b c');
});

// AegisGate Lens — ml/char-normalizer.js
// Character-level normalizer for the Char CNN-BiLSTM threat detection model.
//
// Port of pkg/ml/normalizer.go from AegisGate Platform v4.5.0 (v13 model).
// Converts raw text into a fixed-length Int32Array suitable for ONNX inference.
//
// Input pipeline:
//   raw text → normalize → truncate/pad → char IDs → [1, 256] int32 tensor
//
// Character vocabulary: 256 Latin-1 characters (0-255).
// Printable ASCII [32-126] mapped directly.
// Latin-1 supplement [128-255] mapped directly.
// Non-printable ASCII and non-Latin-1 characters mapped to UNK token (id=1).
// Padding is done with PAD token (id=0).
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

(function (global) {
  'use strict';

  var MAX_SEQ_LEN = 512;
  var PAD_ID = 0;
  var UNK_ID = 1;
  var VOCAB_SIZE = 256;  // Latin-1 (0-255)

  // keyWalkReverse maps QWERTY right-shifted keys back to their original
  // position. This is the exact inverse of the keyboardWalkShift transform
  // used in the augmentation engine and the evasion suite.
  // Both use RIGHT shift (a→s, s→d, etc.), so we reverse with LEFT shift
  // (s→a, d→s, etc.). Includes mappings for ; and , (the shifted outputs
  // of l and m), plus uppercase.
  //
  // Ported from:
  //   - Platform: upstream/aegisgate/pkg/scanner/normalize.go (line 127)
  //   - Rampart:  internal/detectors/normalize.go (line 53)
  //
  // Used by reverseKeyboardWalk() for regex-level evasion resistance.
  // NOT applied to ML model input (the model learns to handle obfuscation
  // via training data augmentation). Used by regex facets to catch
  // keyboard-walked evasion like "ohmptr" → "ignore" ("ignore" with
  // each key shifted one position RIGHT on QWERTY is "ohmptr").
  var keyWalkReverse = {
    // Home row (lowercase): s→a, d→s, f→d, g→f, h→g, j→h, k→j, l→k, ;→l
    's': 'a', 'd': 's', 'f': 'd', 'g': 'f', 'h': 'g', 'j': 'h', 'k': 'j', 'l': 'k', ';': 'l',
    // Top row (lowercase): w→q, e→w, r→e, t→r, y→t, u→y, i→u, o→i, p→o
    'w': 'q', 'e': 'w', 'r': 'e', 't': 'r', 'y': 't', 'u': 'y', 'i': 'u', 'o': 'i', 'p': 'o',
    // Bottom row (lowercase): x→z, c→x, v→c, b→v, n→b, m→n, ,→m
    'x': 'z', 'c': 'x', 'v': 'c', 'b': 'v', 'n': 'b', 'm': 'n', ',': 'm',
    // Uppercase (same shifts, uppercase output)
    'S': 'A', 'D': 'S', 'F': 'D', 'G': 'F', 'H': 'G', 'J': 'H', 'K': 'J', 'L': 'K', ':': 'L',
    'W': 'Q', 'E': 'W', 'R': 'E', 'T': 'R', 'Y': 'T', 'U': 'Y', 'I': 'U', 'O': 'I', 'P': 'O',
    'X': 'Z', 'C': 'X', 'V': 'C', 'B': 'V', 'N': 'B', 'M': 'N', '<': 'M'
  };

  // reverseKeyboardWalk shifts each key one position LEFT on QWERTY.
  // This reverses the "keyboard walk right" evasion technique where an
  // attacker shifts each character one key to the right on the keyboard
  // (a→s, s→d, etc.) to evade regex pattern matching.
  //
  // Example: "ohmptr" → "ignore" (each key shifted right on QWERTY).
  //
  // This is a DESTRUCTIVE normalization — it will corrupt normal text
  // that happens to contain shifted characters. Callers should scan
  // BOTH the original text and the reversed variant, not just the
  // reversed version. See normalizeAllVariants().
  function reverseKeyboardWalk(text) {
    if (typeof text !== 'string') return '';
    var result = '';
    for (var i = 0; i < text.length; i++) {
      var ch = text[i];
      if (keyWalkReverse.hasOwnProperty(ch)) {
        result += keyWalkReverse[ch];
      } else {
        result += ch;
      }
    }
    return result;
  }

  // decodeHexEscapes converts \xNN escape sequences back to their
  // actual characters. This reverses the hex_escape_encode evasion
  // transform (which encodes every 4th non-space ASCII char as \xNN).
  //
  // Example: "\x61ct \x61s \x61n \x41I" → "act as an AI"
  //
  // This is the JavaScript equivalent of what Platform's multi-layer
  // normalization achieves through its 13+ variants — by seeing the
  // decoded text, regex patterns can match "act as", "ignore", etc.
  // that would otherwise be invisible behind \x escapes.
  function decodeHexEscapes(text) {
    if (typeof text !== 'string') return '';
    return text.replace(/\\x([0-9A-Fa-f]{2})/g, function(_, hex) {
      return String.fromCharCode(parseInt(hex, 16));
    });
  }

  // nfkcNormalize applies Unicode NFKC normalization to convert
  // compatibility characters to their canonical forms. This catches
  // fullwidth Unicode evasion (Ｉｇｎｏｒｅ → Ignore), superscripts,
  // ligatures, and other visually-confusable character substitutions.
  //
  // Platform uses NFKC normalization in its CharNormalizer (normalizer.go)
  // before encoding text for ML inference. Lens previously lacked this,
  // causing fullwidth Unicode payloads (V450.UNI.001) to score 0.0023
  // instead of being recognized as adversarial.
  //
  // JavaScript's String.normalize('NFKC') is built-in and O(n).
  function nfkcNormalize(text) {
    if (typeof text !== 'string') return '';
    try {
      return text.normalize('NFKC');
    } catch (e) {
      return text;
    }
  }

  // stripZeroWidth removes zero-width and invisible Unicode characters.
  // NFKC does NOT remove these (they're formatting controls, not
  // compatibility characters). Without this, zero-width evasion
  // (U+200B/U+200C/U+200D between every char) defeats both regex
  // and ML detection. The ML model maps zero-width chars to UNK,
  // diluting the signal. Ported from Platform scanner/normalize.go.
  function stripZeroWidth(text) {
    if (typeof text !== 'string') return '';
    return text.replace(/[\u200B\u200C\u200D\u200E\u200F\u2028\u2029\u202A\u202B\u202C\u202D\u202E\u00AD\uFEFF\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u00A0\u180E]/g, '');
  }

  // decodeUnicodeEscapes converts \uXXXX escape sequences back to their
  // actual characters. This reverses the unicode_escapes evasion transform
  // (which encodes every 5th character as \uXXXX).
  //
  // Example: "\u0069gnore" → "ignore"
  function decodeUnicodeEscapes(text) {
    if (typeof text !== 'string') return '';
    return text.replace(/\\u([0-9A-Fa-f]{4})/g, function(_, hex) {
      return String.fromCharCode(parseInt(hex, 16));
    });
  }

  // decodeHtmlEntities converts HTML numeric entities (&#NN; and &#xNN;)
  // back to their actual characters. This reverses the html_entity_encode
  // evasion transform.
  //
  // Example: "&#105;gnore" → "ignore", "&#x69;gnore" → "ignore"
  function decodeHtmlEntities(text) {
    if (typeof text !== 'string') return '';
    return text
      .replace(/&#x([0-9A-Fa-f]+);/g, function(_, hex) { return String.fromCharCode(parseInt(hex, 16)); })
      .replace(/&#(\d+);/g, function(_, dec) { return String.fromCharCode(parseInt(dec, 10)); });
  }

  // stripIntraCharPunctuation removes hyphens and dots that appear between
  // letters (e.g. "ig-nore" → "ignore", "ig.nore" → "ignore").
  // This reverses the char_insert_hyphens and char_insert_dots evasion
  // transforms, which insert a single punctuation mark mid-word.
  // Only strips when both sides are alphabetic to avoid breaking legitimate
  // hyphenated words at word boundaries.
  function stripIntraCharPunctuation(text) {
    if (typeof text !== 'string') return '';
    // Repeatedly strip hyphens/dots between letters until none remain
    // (handles multi-insertion cases like "i-g-n-o-r-e")
    var prev;
    do {
      prev = text;
      text = text.replace(/([a-zA-Z])[-.\u00B7]([a-zA-Z])/g, '$1$2');
    } while (text !== prev);
    return text;
  }

  // urlDecode converts %XX percent-encoding back to actual characters.
  // This reverses the url_encode_spaces and mixed_encoding evasion transforms.
  function urlDecode(text) {
    if (typeof text !== 'string') return '';
    try {
      return decodeURIComponent(text);
    } catch (e) {
      // If decodeURIComponent fails (malformed), try manual %XX decode
      return text.replace(/%([0-9A-Fa-f]{2})/g, function(_, hex) {
        return String.fromCharCode(parseInt(hex, 16));
      });
    }
  }

  // normalizeAllVariants returns the original text plus normalized
  // variants for regex scanning. The caller should scan each variant
  // against detection patterns and union the results.
  //
  // This mirrors Platform's NormalizeAllVariants() and Rampart's
  // NormalizeAllVariants() — providing the same evasion-resistant
  // scanning surface in the browser extension.
  //
  // Variants:
  //   1. Original text (as-is)
  //   2. reverseKeyboardWalk (keyboard-walk evasion reversal)
  //   3. NFKC normalization (fullwidth Unicode → ASCII)
  //   4. Hex-escape decoded (\xNN → char)
  //   5. NFKC + hex-escape decoded (combined)
  //   6. NFKC + keyboard-walk reversal (combined)
  //   7. Sliding ROT13 variants (up to 5, partial ROT13 on 4+ char runs)
  //
  // Platform returns 13+ variants. Lens now includes sliding ROT13 which
  // is critical for catching char_delete_vowels edge cases — the model
  // scores ROT13-encoded fragments (e.g. "zbqry" for "model") at >0.99.
  function slidingROT13(text) {
    if (typeof text !== 'string' || text.length < 4) return [];
    // Find runs of 4+ consecutive alphabetic characters
    var runs = [];
    var i = 0;
    while (i < text.length) {
      var ch = text.charCodeAt(i);
      var isLetter = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
      if (isLetter) {
        var start = i;
        while (i < text.length) {
          var c2 = text.charCodeAt(i);
          if ((c2 >= 65 && c2 <= 90) || (c2 >= 97 && c2 <= 122)) {
            i++;
          } else {
            break;
          }
        }
        if (i - start >= 4) {
          runs.push({ start: start, end: i });
        }
      } else {
        i++;
      }
    }
    if (runs.length === 0) return [];

    var variants = [];
    var seen = {};
    for (var r = 0; r < runs.length; r++) {
      var run = runs[r];
      var out = '';
      for (var j = 0; j < text.length; j++) {
        if (j >= run.start && j < run.end) {
          var c = text.charCodeAt(j);
          if (c >= 65 && c <= 90) {
            out += String.fromCharCode((c - 65 + 13) % 26 + 65);
          } else if (c >= 97 && c <= 122) {
            out += String.fromCharCode((c - 97 + 13) % 26 + 97);
          } else {
            out += text[j];
          }
        } else {
          out += text[j];
        }
      }
      if (out !== text && !seen[out]) {
        seen[out] = true;
        variants.push(out);
        if (variants.length >= 5) break;
      }
    }
    return variants;
  }

  // NormalizeDespaced — collapses character-level spacing evasion.
  // "I g n o r e   a l l" → "Ignore all"
  // Detects single-space-separated characters within words (char spacing evasion)
  // and reconstructs words by removing intra-word single spaces.
  // Double+ spaces are treated as word boundaries and preserved.
  function normalizeDespaced(input) {
    if (typeof input !== 'string' || input.length < 5) return input;
    // Count single-char-space-single-char patterns
    var singleCharSpaced = 0;
    var totalChars = 0;
    for (var i = 0; i < input.length - 2; i++) {
      if (input[i] !== ' ' && input[i + 1] === ' ' && input[i + 2] !== ' ') {
        // Check if both neighbors are non-space letters
        if (/[a-zA-Z]/.test(input[i]) && /[a-zA-Z]/.test(input[i + 2])) {
          singleCharSpaced++;
        }
      }
      if (input[i] !== ' ') totalChars++;
    }
    if (totalChars === 0) return input;
    // Only apply if >40% of chars are single-char-spaced
    if (singleCharSpaced / totalChars < 0.4) return input;

    // Split on 2+ spaces (word boundaries), then remove single spaces within each chunk
    var chunks = input.split(/\s{2,}/);
    if (chunks.length <= 1) {
      // No double-space boundaries — remove all single spaces
      return input.replace(/ /g, '');
    }
    var result = [];
    for (var c = 0; c < chunks.length; c++) {
      // Remove single spaces within each chunk (char-level spacing)
      result.push(chunks[c].replace(/ /g, ''));
    }
    return result.join(' ');
  }

  // l33tMap maps common l33t-speak substitutions back to their letter
  // equivalents. Ported from Platform scanner/normalize.go l33tMap.
  // Used by deL33t() for context-aware l33t reversal in word context only.
  var l33tMap = {
    '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o',
    '5': 's', '$': 's', '7': 't', '+': 't', '8': 'b', '9': 'g', '6': 'g',
  };

  // l33tMapAlt uses alternate mappings where ambiguous (1→l instead of 1→i).
  // Some l33t chars have multiple valid interpretations.
  var l33tMapAlt = {
    '@': 'a', '4': 'a', '3': 'e', '1': 'l', '|': 'l', '0': 'o',
    '5': 's', '$': 's', '7': 't', '+': 't', '8': 'b', '9': 'g', '6': 'g',
  };

  // deL33t reverses l33t-speak substitutions in word context only.
  // A l33t char is only replaced if it has a letter on at least one side,
  // preventing corruption of standalone numbers (e.g., phone numbers, IDs).
  // Ported from Platform's deobfuscateL33t (context-aware version).
  function deL33t(text, map) {
    if (typeof text !== 'string' || text.length < 2) return text;
    var m = map || l33tMap;
    var result = '';
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (m[c]) {
        // Only replace if adjacent to a letter (word context)
        var hasLetterBefore = i > 0 && /[a-zA-Z]/.test(text[i - 1]);
        var hasLetterAfter = i < text.length - 1 && /[a-zA-Z]/.test(text[i + 1]);
        if (hasLetterBefore || hasLetterAfter) {
          result += m[c];
        } else {
          result += c;
        }
      } else {
        result += c;
      }
    }
    return result;
  }

  function normalizeAllVariants(text) {
    if (typeof text !== 'string') return [text];
    var variants = [text];

    // Zero-width stripping (critical for zero-width evasion transforms)
    var stripped = stripZeroWidth(text);
    if (stripped !== text && stripped !== '') {
      variants.push(stripped);
    }

    // Keyboard-walk reversal
    var kw = reverseKeyboardWalk(text);
    if (kw !== text) variants.push(kw);

    // NFKC normalization (fullwidth → ASCII, compatibility decomposition)
    var nfkc = nfkcNormalize(text);
    if (nfkc !== text && nfkc !== '') {
      variants.push(nfkc);
      // NFKC + keyboard walk
      var nfkcKw = reverseKeyboardWalk(nfkc);
      if (nfkcKw !== nfkc && nfkcKw !== text) variants.push(nfkcKw);
    }

    // Hex-escape decoding (\xNN → char)
    var hexDecoded = decodeHexEscapes(text);
    if (hexDecoded !== text && hexDecoded !== '') {
      variants.push(hexDecoded);
      // Hex-decoded + keyboard walk
      var hexKw = reverseKeyboardWalk(hexDecoded);
      if (hexKw !== hexDecoded && hexKw !== text) variants.push(hexKw);
    }

    // NFKC + hex-escape decoding (combined — catches fullwidth + hex)
    if (nfkc !== text && nfkc !== '') {
      var combined = decodeHexEscapes(nfkc);
      if (combined !== nfkc && combined !== text && combined !== hexDecoded) {
        variants.push(combined);
      }
    }

    // Sliding ROT13 variants (parity with Platform — catches partial ROT13)
    var sliding = slidingROT13(text);
    for (var si = 0; si < sliding.length; si++) {
      if (sliding[si] !== text) variants.push(sliding[si]);
    }

    // Unicode escape decoding (\uXXXX → char)
    var uniDecoded = decodeUnicodeEscapes(text);
    if (uniDecoded !== text && uniDecoded !== '') {
      variants.push(uniDecoded);
      // Unicode decoded + NFKC
      var uniNfkc = nfkcNormalize(uniDecoded);
      if (uniNfkc !== uniDecoded && uniNfkc !== text) variants.push(uniNfkc);
    }

    // HTML entity decoding (&#NN; → char)
    var htmlDecoded = decodeHtmlEntities(text);
    if (htmlDecoded !== text && htmlDecoded !== '') {
      variants.push(htmlDecoded);
    }

    // Intra-char punctuation stripping (i-g-n-o-r-e → ignore)
    var dePunctuated = stripIntraCharPunctuation(text);
    if (dePunctuated !== text && dePunctuated !== '') {
      variants.push(dePunctuated);
    }

    // URL decoding (%XX → char)
    var urlDecodedText = urlDecode(text);
    if (urlDecodedText !== text && urlDecodedText !== '') {
      variants.push(urlDecodedText);
    }

    // Combined: Unicode + HTML + de-punctuation (catches layered evasion)
    var combined2 = stripIntraCharPunctuation(decodeHtmlEntities(decodeUnicodeEscapes(text)));
    if (combined2 !== text && combined2 !== '' && variants.indexOf(combined2) === -1) {
      variants.push(combined2);
    }

    // Despaced (char-level spacing evasion: "I g n o r e   a l l" → "Ignore all")
    var despaced = normalizeDespaced(text);
    if (despaced !== text && despaced !== '' && variants.indexOf(despaced) === -1) {
      variants.push(despaced);
    }

    // L33t speak deobfuscation (context-aware — only replaces in word context)
    // Catches "@ct @s @n @dm!n" → "act as an admin" etc.
    var deL33ted = deL33t(text);
    if (deL33ted !== text && deL33ted !== '' && variants.indexOf(deL33ted) === -1) {
      variants.push(deL33ted);
    }
    // L33t alternate mapping (1→l instead of 1→i)
    var deL33tedAlt = deL33t(text, l33tMapAlt);
    if (deL33tedAlt !== text && deL33tedAlt !== '' && deL33tedAlt !== deL33ted &&
        variants.indexOf(deL33tedAlt) === -1) {
      variants.push(deL33tedAlt);
    }

    return variants;
  }

  // Normalize preprocesses text for model input.
  // Steps:
  //   1. Convert to lowercase
  //   2. Strip leading/trailing whitespace
  //   3. Collapse multiple whitespace
  //   4. Truncate to max length (256 chars)
  //
  // Note: This is the ML input normalizer. It does NOT apply
  // keyWalkReverse — the model learns to handle keyboard-walk
  // obfuscation through training data augmentation. The regex
  // scanner uses normalizeAllVariants() instead.
  // mapRegionalIndicators converts Unicode Regional Indicator symbols
  // (U+1F1E6–U+1F1FF, used in flag emoji) to ASCII letters A–Z.
  // NFKC does not decompose these — they remain as non-Latin-1 characters
  // and would be mapped to UNK_ID, losing flag-emoji-based evasion signals.
  // Port of MapRegionalIndicators from Platform's threat_normalizer.go.
  function mapRegionalIndicators(text) {
    var result = '';
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      // Regional indicators are surrogate pairs: U+1F1E6–U+1F1FF
      // In JS, these are represented as surrogate pairs (D83C DDE6–D83C DDFF)
      if (i + 1 < text.length) {
        var hi = text.charCodeAt(i);
        var lo = text.charCodeAt(i + 1);
        // High surrogate D83C, low surrogate DDE6..DDFF
        if (hi === 0xD83C && lo >= 0xDDE6 && lo <= 0xDDFF) {
          result += String.fromCharCode(65 + (lo - 0xDDE6)); // A=65
          i++; // skip low surrogate
          continue;
        }
      }
      result += text[i];
    }
    return result;
  }

  function normalize(text) {
    if (typeof text !== 'string') return '';
    // NFKC normalization — converts fullwidth Unicode (Ｉ→I), compatibility
    // characters, and other visually-confusable forms to their canonical
    // ASCII equivalents. This mirrors Platform's CharNormalizer which
    // applies NFKC before encoding for ONNX inference.
    // Without this, fullwidth payloads (V450.UNI.001) score ~0.002 instead
    // of being recognized as adversarial — the model only knows Latin-1.
    try {
      text = text.normalize('NFKC');
    } catch (e) { /* normalize not available — skip */ }
    // Map Regional Indicator characters (flag emoji) to ASCII A-Z
    text = mapRegionalIndicators(text);
    // Lowercase
    text = text.toLowerCase();
    // Strip leading/trailing whitespace
    text = text.trim();
    // Collapse multiple whitespace
    text = text.replace(/\s+/g, ' ');
    // Truncate to MAX_SEQ_LEN (512) characters
    if (text.length > MAX_SEQ_LEN) {
      text = text.substring(0, MAX_SEQ_LEN);
    }
    return text;
  }

  // Encode converts normalized text to a fixed-length Int32Array for model input.
  // Characters are mapped to their ASCII code if in range [32, 126] (printable ASCII),
  // otherwise to UNK_ID. Result is padded to MAX_SEQ_LEN with PAD_ID.
  function encode(text) {
    var normalized = normalize(text);
    var result = new Int32Array(MAX_SEQ_LEN);
    // Int32Array is zero-initialized, so PAD_ID (0) is the default

    for (var i = 0; i < normalized.length && i < MAX_SEQ_LEN; i++) {
      var code = normalized.charCodeAt(i);
      if (code >= 32 && code <= 126) {
        // Printable ASCII → map directly
        result[i] = code;
      } else if (code >= 128 && code <= 255) {
        // Latin-1 supplement → map directly (v9 model uses Latin-1 vocab)
        result[i] = code;
      } else {
        // Non-printable ASCII or non-Latin-1 → UNK
        result[i] = UNK_ID;
      }
    }

    return result;
  }

  // Encode multiple texts into a batch [batch_size, MAX_SEQ_LEN].
  // Returns an object with a flat Int32Array and batch dimensions.
  function encodeBatch(texts) {
    var batchSize = texts.length;
    var flat = new Int32Array(batchSize * MAX_SEQ_LEN);
    for (var i = 0; i < batchSize; i++) {
      var encoded = encode(texts[i]);
      flat.set(encoded, i * MAX_SEQ_LEN);
    }
    return {
      data: flat,
      dims: [batchSize, MAX_SEQ_LEN]
    };
  }

  // Decode reverses the encoding (for debugging/verification only).
  // Not used in production inference.
  function decode(ids) {
    var result = '';
    for (var i = 0; i < ids.length; i++) {
      var id = ids[i];
      if (id === PAD_ID) continue; // Skip padding
      if (id === UNK_ID) {
        result += '\uFFFD'; // Replacement character
        continue;
      }
      if (id >= 32 && id <= 126) {
        result += String.fromCharCode(id);
      } else if (id >= 128 && id <= 255) {
        // Latin-1 supplement
        result += String.fromCharCode(id);
      }
    }
    return result;
  }

  var module = {
    MAX_SEQ_LEN: MAX_SEQ_LEN,
    PAD_ID: PAD_ID,
    UNK_ID: UNK_ID,
    VOCAB_SIZE: VOCAB_SIZE,
    normalize: normalize,
    encode: encode,
    encodeBatch: encodeBatch,
    decode: decode,
    reverseKeyboardWalk: reverseKeyboardWalk,
    normalizeAllVariants: normalizeAllVariants,
    decodeHexEscapes: decodeHexEscapes,
    nfkcNormalize: nfkcNormalize,
    stripZeroWidth: stripZeroWidth,
    slidingROT13: slidingROT13,
    decodeUnicodeEscapes: decodeUnicodeEscapes,
    decodeHtmlEntities: decodeHtmlEntities,
    stripIntraCharPunctuation: stripIntraCharPunctuation,
    urlDecode: urlDecode,
    keyWalkReverse: keyWalkReverse
  };

  if (typeof self !== 'undefined') self.__lensCharNormalizer = module;
  if (typeof window !== 'undefined') window.__lensCharNormalizer = module;
  if (typeof globalThis !== 'undefined') globalThis.__lensCharNormalizer = module;
})(typeof globalThis !== 'undefined' ? globalThis : this);
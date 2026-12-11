// AegisGate Lens — test/helpers/mock-dom.js
//
// SHARED DOM STUB (v0.8.0 coverage Phase 2, Cluster B).
//
// A minimal jsdom-style fake document/element/window built to the
// REAL call surface of the DOM/lifecycle files under src/
// (banner-ui-lifecycle.js, banner-ui-html.js, prompt-detect-dom.js,
// prompt-detect-lifecycle.js, prompt-detect.js, selectors.js,
// content.js, popup.js, welcome.js, bootstrap.js):
//
//   - FakeElement: tagName, id, classList (Set-backed), dataset
//     (camelCase proxy over data-*), style, textContent/innerText,
//     innerHTML (REAL minimal HTML parser -> fake element tree),
//     appendChild/insertBefore/removeChild/remove/contains,
//     addEventListener/removeEventListener with capture semantics,
//     dispatchEvent (capture-then-bubble so event delegation works),
//     click(), focus(), getBoundingClientRect, scrollIntoView,
//     closest/matches/querySelector(All), firstChild/firstElementChild,
//     nextSibling, ownerDocument, nodeType.
//   - Minimal CSS-subset selector engine: tag, #id, .class,
//     [attr], [attr="v"], [attr*="v" i], :not([attr="v"]), comma
//     lists, and descendant combinators — exactly the forms the
//     src/ files and the banner HTML builders use.
//   - Minimal tolerant HTML parser: start/end tags, quoted
//     attributes, self-closing + void elements, text nodes,
//     entity decoding (&amp; &lt; &gt; &quot; &#39;), comments.
//   - FakeDocument: body/head/documentElement, createElement,
//     createTextNode, getElementById, querySelector(All), readyState
//     ('loading' defers DOMContentLoaded like a real page),
//     activeElement.
//   - FakeWindow: location, getComputedStyle (configurable
//     position so injectIndicator's static->relative flip is
//     assertable), close/alert recorders, HTMLTextAreaElement /
//     HTMLInputElement prototypes WITH a real 'value' accessor
//     descriptor (selectors.js setInputValue calls
//     Object.getOwnPropertyDescriptor(proto,'value').set).
//   - FakeMutationObserver: records observe() targets + options,
//     disconnect(); tests fire synthetic mutation batches at the
//     captured callback (asserts observer attach/detach for real).
//   - Event/CustomEvent: preventDefault/stopPropagation flags, so
//     onSendClick / keydown guards are assertable.
//
// Tests assert REAL DOM behavior: banners injected/removed under
// document.body, classes toggled, observers attached/disconnected,
// listeners bound and actually fired.
//
// Apache 2.0. Copyright 2026 AegisGate Security, LLC.

// ======================================================================
// Event
// ======================================================================

export class FakeEvent {
  constructor(type, init) {
    init = init || {};
    this.type = type;
    this.bubbles = init.bubbles !== false;
    this.cancelable = init.cancelable !== false;
    this.key = init.key || undefined;
    this.keyCode = init.keyCode || undefined;
    this.shiftKey = init.shiftKey || false;
    this.ctrlKey = init.ctrlKey || false;
    this.metaKey = init.metaKey || false;
    this.altKey = init.altKey || false;
    this.defaultPrevented = false;
    this._propagationStopped = false;
    this.target = null;
    this.currentTarget = null;
    this.relatedTarget = null;
  }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() { this._propagationStopped = true; }
  stopImmediatePropagation() { this._propagationStopped = true; }
}

// ======================================================================
// Selector engine (CSS subset)
// ======================================================================

/**
 * Parse one simple selector (no combinators) into parts:
 *   { tag, id, classes: [], attrs: [{name, op, value, ci}], not: [...] }
 */
function parseSimple(sel) {
  sel = sel.trim();
  const m = sel.match(/^([a-zA-Z][\w-]*|\*)?([\s\S]*)$/);
  const parts = { tag: null, id: null, classes: [], attrs: [], not: [] };
  if (m && m[1]) parts.tag = m[1].toUpperCase() === '*' ? '*' : m[1].toUpperCase();
  let rest = m ? m[2] : sel;
  let i = 0;
  while (i < rest.length) {
    const c = rest[i];
    if (c === '#') {
      const m2 = /^#([\w-]+)/.exec(rest.slice(i));
      if (!m2) throw new Error('mock-dom: bad # selector: ' + sel);
      parts.id = m2[1];
      i += m2[0].length;
    } else if (c === '.') {
      const m2 = /^\.([\w-]+)/.exec(rest.slice(i));
      if (!m2) throw new Error('mock-dom: bad . selector: ' + sel);
      parts.classes.push(m2[1]);
      i += m2[0].length;
    } else if (c === '[') {
      const end = rest.indexOf(']', i);
      if (end < 0) throw new Error('mock-dom: unterminated [ in selector: ' + sel);
      const inner = rest.slice(i + 1, end);
      i = end + 1;
      const am = /^\s*([\w-]+)\s*(?:([*^$~|]?=)\s*("[^"]*"|'[^']*'|[^\s\]]*))?((?:\s+i)?\s*)$/.exec(inner);
      if (!am) throw new Error('mock-dom: bad attr selector: [' + inner + ']');
      const rawVal = am[3] !== undefined && am[3] !== null ?
        am[3].replace(/^['"]|['"]$/g, '') : null;
      parts.attrs.push({
        name: am[1],
        op: am[2] || null,
        value: rawVal,
        ci: /i\s*$/.test(am[4] || '')
      });
    } else if (c === ':') {
      const nm = /^:not\(([^)]*)\)/.exec(rest.slice(i));
      if (!nm) throw new Error('mock-dom: unsupported pseudo in selector: ' + sel);
      parts.not.push(parseSimple(nm[1]));
      i += nm[0].length;
    } else {
      throw new Error('mock-dom: unsupported selector char "' + c + '" in ' + sel);
    }
  }
  return parts;
}

function matchAttr(el, a) {
  const raw = el.getAttribute(a.name);
  if (raw === null || raw === undefined) return false;
  if (a.op === null) return true;
  let have = String(raw);
  let want = String(a.value);
  if (a.ci) { have = have.toLowerCase(); want = want.toLowerCase(); }
  switch (a.op) {
    case '=': return have === want;
    case '*=': return have.indexOf(want) !== -1;
    case '^=': return have.indexOf(want) === 0;
    case '$=': return have.length >= want.length && have.endsWith(want);
    case '~=': return have.split(/\s+/).indexOf(want) !== -1;
    case '|=': return have === want || have.indexOf(want + '-') === 0;
    default: return false;
  }
}

export function matchesSimple(el, parts) {
  if (!el || el.nodeType !== 1) return false;
  if (parts.tag && parts.tag !== '*' && el.tagName !== parts.tag) return false;
  if (parts.id && el.id !== parts.id) return false;
  for (const cls of parts.classes) if (!el.classList.contains(cls)) return false;
  for (const a of parts.attrs) if (!matchAttr(el, a)) return false;
  for (const n of parts.not) if (matchesSimple(el, n)) return false;
  return true;
}

/** Split a selector group into simple-selector tokens on whitespace
 *  that is NOT inside [...] or a quoted string. */
function splitCompound(group) {
  const parts = [];
  let cur = '';
  let depth = 0;
  let quote = null;
  for (const ch of group) {
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === '[') { depth++; cur += ch; continue; }
    if (ch === ']') { depth--; cur += ch; continue; }
    if (/\s/.test(ch) && depth === 0) {
      if (cur) parts.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur) parts.push(cur);
  return parts;
}

/** Parse a full selector (comma list + descendant combinators). */
function parseSelector(sel) {
  const groups = sel.split(',').map((s) => s.trim()).filter(Boolean);
  return groups.map((g) => splitCompound(g).map(parseSimple));
}

function matchesChain(el, chain) {
  // chain is in CSS order: [leftmost ancestor ... self]. The LAST
  // simple selector must match el itself; each earlier one must
  // match some (strict) ancestor (descendant combinators).
  if (!matchesSimple(el, chain[chain.length - 1])) return false;
  let node = el._getParent && el._getParent();
  for (let i = chain.length - 2; i >= 0; i--) {
    let found = null;
    let cur = node;
    while (cur) {
      if (matchesSimple(cur, chain[i])) { found = cur; break; }
      cur = cur._getParent && cur._getParent();
    }
    if (!found) return false;
    node = found._getParent && found._getParent();
  }
  return true;
}

function walkElements(root, acc) {
  for (const c of root._getChildren()) {
    if (c.nodeType === 1) {
      acc.push(c);
      walkElements(c, acc);
    }
  }
  return acc;
}

// ======================================================================
// Minimal tolerant HTML parser
// ======================================================================

const VOID_TAGS = new Set(['BR', 'IMG', 'INPUT', 'SOURCE', 'HR', 'LINK', 'META', 'AREA', 'COL', 'EMBED', 'TRACK', 'WBR']);

function decodeEntities(s) {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&');
}

function parseAttributes(str) {
  const attrs = {};
  const re = /([\w-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)/g;
  let m;
  while ((m = re.exec(str)) !== null) {
    let v = m[2];
    if (v[0] === '"' || v[0] === "'") v = v.slice(1, -1);
    attrs[m[1]] = decodeEntities(v);
  }
  return attrs;
}

/**
 * Parse `html` and attach the resulting nodes to `parent`
 * (a FakeDocument or FakeElement).
 */
function parseHTML(html, parent) {
  const stack = [parent];
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt < 0) {
      const text = html.slice(i);
      if (text) parent._getOwnerDocumentRef().createTextNode(decodeEntities(text), stack[stack.length - 1]);
      break;
    }
    if (lt > i) {
      const text = html.slice(i, lt);
      stack[stack.length - 1]._getOwnerDocumentRef().createTextNode(decodeEntities(text), stack[stack.length - 1]);
    }
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt);
      i = end < 0 ? html.length : end + 3;
      continue;
    }
    if (html[lt + 1] === '/') {
      const gt = html.indexOf('>', lt);
      const name = html.slice(lt + 2, gt).trim().toUpperCase();
      // pop to the matching open tag
      for (let s = stack.length - 1; s > 0; s--) {
        if (stack[s].tagName === name) { stack.length = s; break; }
      }
      i = gt + 1;
      continue;
    }
    // start tag: find the '>' that is outside quotes
    let gt = -1;
    let quote = null;
    for (let j = lt + 1; j < html.length; j++) {
      const ch = html[j];
      if (quote) { if (ch === quote) quote = null; }
      else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === '>') { gt = j; break; }
    }
    if (gt < 0) break;
    const tagStr = html.slice(lt + 1, gt);
    const selfClosing = /\/\s*$/.test(tagStr);
    const nameM = /^([\w-]+)/.exec(tagStr);
    const name = nameM ? nameM[1].toUpperCase() : 'DIV';
    const attrs = parseAttributes(tagStr.slice(nameM ? nameM[0].length : 0));
    const doc = parent._getOwnerDocumentRef();
    const el = doc.createElement(name.toLowerCase());
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    stack[stack.length - 1].appendChild(el);
    if (!selfClosing && !VOID_TAGS.has(name)) stack.push(el);
    i = gt + 1;
  }
  // DOM fidelity: a <textarea>initial text</textarea> element's
  // .value reflects its child text content (like a real browser).
  syncTextareaValues(parent);
}

function syncTextareaValues(root) {
  const stack = [root];
  while (stack.length) {
    const node = stack.pop();
    for (const c of node._getChildren()) {
      if (c.nodeType === 1) {
        if (c.tagName === 'TEXTAREA') c._value = c.textContent;
        else if (c.tagName === 'INPUT' && c.hasAttribute('value')) {
          c._value = c.getAttribute('value');
        }
        stack.push(c);
      }
    }
  }
}

// ======================================================================
// FakeElement
// ======================================================================

export class FakeElement {
  constructor(tagName, ownerDocument) {
    this.nodeType = 1;
    this.tagName = (tagName || 'div').toUpperCase();
    this._attrs = {};
    this._children = [];
    this._parentNode = null;
    this._listeners = {};       // type -> [{fn, capture, once}]
    this._ownerDocument = ownerDocument || null;
    this._value = '';
    this._checked = false;
    this.title = '';
    this.isContentEditable = false;
    this._rect = { width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 };
    this._computedStyle = null;  // set by tests: { position: 'static', ... }
    this._focused = false;
    this._scrolledIntoView = false;
    this._dispatched = [];       // record of events dispatched on this element
    this.style = new FakeStyle();
    const self = this;
    this.classList = new FakeClassList(this);
    this.dataset = new Proxy({}, {
      get(_, prop) {
        const attr = 'data-' + String(prop).replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
        const v = self.getAttribute(attr);
        return v === null ? undefined : v;
      },
      set(_, prop, value) {
        const attr = 'data-' + String(prop).replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
        self.setAttribute(attr, String(value));
        return true;
      },
      has(_, prop) {
        const attr = 'data-' + String(prop).replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
        return self.hasAttribute(attr);
      },
      deleteProperty(_, prop) {
        const attr = 'data-' + String(prop).replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
        self.removeAttribute(attr);
        return true;
      }
    });
  }

  // ---- internal plumbing (also used by the parser) ----
  _getParent() { return this._parentNode; }
  _getChildren() { return this._children; }
  _getOwnerDocumentRef() {
    if (this._ownerDocument) return this._ownerDocument;
    // The document itself implements the same append interface.
    return globalThis.document;
  }

  // ---- attributes ----
  get id() { return this.getAttribute('id') || ''; }
  set id(v) { this.setAttribute('id', v); }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) { this.setAttribute('class', v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === 'class') this.classList._syncFromAttr(String(v));
    if (k === 'contenteditable' && String(v) === 'true') this.isContentEditable = true;
  }
  getAttribute(k) {
    return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null;
  }
  hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k); }
  removeAttribute(k) { delete this._attrs[k]; }
  getAttributeNames() { return Object.keys(this._attrs); }

  // ---- value / checked (prototype accessor also used by
  //      selectors.js setInputValue via HTMLTextAreaElement.prototype) ----
  get value() { return this._value; }
  set value(v) { this._value = v === null || v === undefined ? '' : String(v); }
  get checked() { return this._checked; }
  set checked(v) { this._checked = !!v; }

  // ---- tree ----
  get parentNode() { return this._parentNode; }
  get parentElement() { return this._parentNode && this._parentNode.nodeType === 1 ? this._parentNode : null; }
  get childNodes() { return this._children.slice(); }
  get children() { return this._children.filter((c) => c.nodeType === 1); }
  get firstChild() { return this._children[0] || null; }
  get firstElementChild() { return this._children.find((c) => c.nodeType === 1) || null; }
  get lastChild() { return this._children[this._children.length - 1] || null; }
  get nextSibling() {
    if (!this._parentNode) return null;
    const sib = this._parentNode._children;
    const idx = sib.indexOf(this);
    return idx >= 0 && idx + 1 < sib.length ? sib[idx + 1] : null;
  }
  get previousSibling() {
    if (!this._parentNode) return null;
    const sib = this._parentNode._children;
    const idx = sib.indexOf(this);
    return idx > 0 ? sib[idx - 1] : null;
  }
  get ownerDocument() { return this._ownerDocument; }

  appendChild(child) {
    if (child._parentNode) child._parentNode.removeChild(child);
    child._parentNode = this;
    this._children.push(child);
    return child;
  }
  insertBefore(child, ref) {
    if (child._parentNode) child._parentNode.removeChild(child);
    child._parentNode = this;
    if (!ref) { this._children.push(child); return child; }
    const idx = this._children.indexOf(ref);
    if (idx < 0) this._children.push(child);
    else this._children.splice(idx, 0, child);
    return child;
  }
  removeChild(child) {
    const idx = this._children.indexOf(child);
    if (idx < 0) throw new Error('mock-dom: removeChild: node is not a child');
    this._children.splice(idx, 1);
    child._parentNode = null;
    return child;
  }
  remove() {
    if (this._parentNode) this._parentNode.removeChild(this);
  }
  contains(node) {
    let cur = node;
    while (cur) { if (cur === this) return true; cur = cur._parentNode; }
    return false;
  }

  // ---- text ----
  get textContent() {
    let out = '';
    for (const c of this._children) out += c.textContent;
    return out;
  }
  set textContent(v) {
    this._children = [];
    if (v !== null && v !== undefined && v !== '') {
      this._getOwnerDocumentRef().createTextNode(String(v), this);
    }
  }
  get innerText() { return this.textContent; }
  set innerText(v) { this.textContent = v; }

  get innerHTML() {
    const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    // Attribute values sit inside double quotes — escape quote characters too,
    // or a value containing '"' breaks out of the attribute in serialized HTML.
    const escAttr = (s) => esc(s).replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/=/g, '&#61;');
    let out = '';
    for (const c of this._children) {
      if (c.nodeType === 3) out += esc(c.nodeValue);
      else {
        out += '<' + c.tagName.toLowerCase();
        for (const [k, v] of Object.entries(c._attrs)) out += ' ' + k + '="' + escAttr(v) + '"';
        if (VOID_TAGS.has(c.tagName)) { out += '/>'; continue; }
        out += '>' + c.innerHTML + '</' + c.tagName.toLowerCase() + '>';
      }
    }
    return out;
  }
  set innerHTML(html) {
    this._children = [];
    if (html) parseHTML(String(html), this);
  }

  // In the real DOM the `hidden` property reflects the attribute.
  get hidden() { return this.hasAttribute('hidden'); }
  set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }

  // ---- events ----
  addEventListener(type, fn, opts) {
    const capture = opts === true || (opts && typeof opts === 'object' && opts.capture);
    (this._listeners[type] = this._listeners[type] || []).push({ fn, capture: !!capture });
  }
  removeEventListener(type, fn, opts) {
    const capture = opts === true || (opts && typeof opts === 'object' && opts.capture);
    const list = this._listeners[type];
    if (!list) return;
    for (let i = 0; i < list.length; i++) {
      if (list[i].fn === fn && list[i].capture === !!capture) { list.splice(i, 1); return; }
    }
  }
  /** Dispatch with real capture-then-bubble propagation. */
  dispatchEvent(event) {
    event.target = this;
    this._dispatched.push(event);
    // Path: document -> ... -> this (ancestors)
    const path = [];
    let cur = this._parentNode;
    while (cur) { path.unshift(cur); cur = cur._getParent && cur._getParent(); }
    // Capture phase
    for (const node of path) {
      if (event._propagationStopped) break;
      for (const l of (node._listeners[event.type] || []).slice()) {
        if (l.capture) { event.currentTarget = node; l.fn(event); }
      }
    }
    // Target + bubble
    const chain = [this, ...path.slice().reverse()];
    // chain = [target, parent, grandparent, ..., document]
    const bubblePath = [this];
    cur = this._parentNode;
    while (cur) { bubblePath.push(cur); cur = cur._getParent && cur._getParent(); }
    for (const node of bubblePath) {
      if (event._propagationStopped) break;
      for (const l of (node._listeners[event.type] || []).slice()) {
        if (!l.capture || node === this) { event.currentTarget = node; l.fn(event); }
      }
    }
    return !event.defaultPrevented;
  }
  click() {
    const ev = new FakeEvent('click', { bubbles: true });
    ev.type = 'click';
    this.dispatchEvent(ev);
    return ev;
  }
  focus() {
    this._focused = true;
    if (this._ownerDocument) this._ownerDocument.activeElement = this;
  }
  blur() { this._focused = false; }
  scrollIntoView() { this._scrolledIntoView = true; }
  getBoundingClientRect() { return this._rect; }

  // ---- selectors ----
  matches(selector) {
    return parseSelector(selector).some((chain) => matchesChain(this, chain));
  }
  closest(selector) {
    const chains = parseSelector(selector);
    let cur = this;
    while (cur) {
      if (cur.nodeType === 1 && chains.some((chain) => matchesChain(cur, chain))) return cur;
      cur = cur._getParent && cur._getParent();
    }
    return null;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  querySelectorAll(selector) {
    const chains = parseSelector(selector);
    const all = walkElements(this, []);
    const out = [];
    for (const el of all) {
      if (chains.some((chain) => matchesChain(el, chain))) out.push(el);
    }
    return out;
  }

  /** Test helper: count listeners of a type (capture flag optional). */
  _listenerCount(type, capture) {
    const list = this._listeners[type] || [];
    return list.filter((l) => capture === undefined || l.capture === capture).length;
  }

  toString() { return '<' + this.tagName.toLowerCase() + (this.id ? '#' + this.id : '') + '>'; }
}

// Prototype-level 'value' accessor descriptor — selectors.js
// setInputValue resolves Object.getOwnPropertyDescriptor(
//   window.HTMLTextAreaElement.prototype, 'value').set
Object.defineProperty(FakeElement.prototype, 'value', {
  configurable: true,
  enumerable: true,
  get() { return this._value; },
  set(v) { this._value = v === null || v === undefined ? '' : String(v); }
});

export class FakeTextNode {
  constructor(text) {
    this.nodeType = 3;
    this._nodeValue = text;
    this._parentNode = null;
  }
  get nodeValue() { return this._nodeValue; }
  set nodeValue(v) { this._nodeValue = String(v); }
  get textContent() { return this._nodeValue; }
  set textContent(v) { this._nodeValue = String(v); }
  _getParent() { return this._parentNode; }
  _getChildren() { return []; }
}

class FakeClassList {
  constructor(el) { this._el = el; this._syncFromAttr(''); }
  _syncFromAttr(str) {
    this._set = new Set(String(str || '').split(/\s+/).filter(Boolean));
  }
  _write() {
    this._el._attrs['class'] = Array.from(this._set).join(' ');
  }
  add(...cls) { for (const c of cls) this._set.add(c); this._write(); }
  remove(...cls) { for (const c of cls) this._set.delete(c); this._write(); }
  toggle(c, force) {
    const has = this._set.has(c);
    const want = force === undefined ? !has : !!force;
    if (want) this._set.add(c); else this._set.delete(c);
    this._write();
    return want;
  }
  contains(c) { return this._set.has(c); }
  get length() { return this._set.size; }
  toString() { return Array.from(this._set).join(' '); }
}

class FakeStyle {
  constructor() { this._props = {}; }
  setProperty(k, v) { this._props[k] = v; this[k] = v; }
  getPropertyValue(k) { return this._props[k] !== undefined ? this._props[k] : ''; }
}


// ======================================================================
// FakeDocument
// ======================================================================

export class FakeDocument extends FakeElement {
  constructor(opts) {
    super('#document', null);
    opts = opts || {};
    this.nodeType = 9;
    this.readyState = opts.readyState || 'complete';
    this.activeElement = null;
    this._ownerDocument = this;
    this.documentElement = this.createElement('html');
    this.appendChild(this.documentElement);
    this.head = this.createElement('head');
    this.body = this.createElement('body');
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    if (opts.bodyHTML) this.body.innerHTML = opts.bodyHTML;
    if (opts.headHTML) this.head.innerHTML = opts.headHTML;
  }
  // document is its own ownerDocument reference for the parser
  _getOwnerDocumentRef() { return this; }

  createElement(tag) {
    const el = new FakeElement(tag, this);
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      // mark so tests can use getBoundingClientRect overrides
    }
    return el;
  }
  createTextNode(text, parent) {
    const t = new FakeTextNode(text);
    if (parent) parent.appendChild(t);
    return t;
  }
  getElementById(id) {
    const all = walkElements(this.documentElement, []);
    return all.find((e) => e.getAttribute('id') === id) || null;
  }
  addEventListener(type, fn, opts) {
    // document-level listeners share FakeElement's capture-aware
    // registry so dispatchEvent reaches them during the capture
    // and bubble phases (e.g. DOMContentLoaded on readyState='loading').
    const capture = opts === true || (opts && typeof opts === 'object' && opts.capture);
    (this._listeners[type] = this._listeners[type] || []).push({ fn, capture: !!capture });
  }
  removeEventListener(type, fn, opts) {
    FakeElement.prototype.removeEventListener.call(this, type, fn, opts);
  }
  /** Fire DOMContentLoaded (what a real browser does after 'loading'). */
  _fireDOMContentLoaded() {
    this.readyState = 'complete';
    for (const l of (this._listeners['DOMContentLoaded'] || []).slice()) l.fn(new FakeEvent('DOMContentLoaded'));
  }
}

// ======================================================================
// MutationObserver fake
// ======================================================================

export class FakeMutationObserver {
  constructor(callback) {
    this._callback = callback;
    this._observations = [];
    FakeMutationObserver.instances.push(this);
  }
  observe(target, opts) { this._observations.push({ target, opts: opts || {} }); }
  disconnect() { this._observations = []; this._disconnected = true; }
  takeRecords() { return []; }
  get _observing() { return this._observations.length > 0; }
  /** Test hook: fire the callback with a synthetic mutation batch. */
  _fire(mutations) { if (this._callback) this._callback(mutations || [], this); }
}
FakeMutationObserver.instances = [];

// ======================================================================
// Window + install
// ======================================================================

export function buildFakeWindow(opts) {
  opts = opts || {};
  const doc = opts.document;
  const window = {
    location: {
      hostname: opts.hostname || 'chat.openai.com',
      href: (opts.href || 'https://' + (opts.hostname || 'chat.openai.com') + '/'),
      protocol: 'https:',
      origin: 'https://' + (opts.hostname || 'chat.openai.com')
    },
    addEventListener(type, fn) { (window._listeners[type] = window._listeners[type] || []).push(fn); },
    removeEventListener(type, fn) {
      const l = window._listeners[type] || [];
      const i = l.indexOf(fn);
      if (i >= 0) l.splice(i, 1);
    },
    getComputedStyle(el) {
      return el && el._computedStyle ? el._computedStyle : { position: 'static', setProperty() {} };
    },
    close() { window._closed = true; },
    alert(msg) { window._alerts = (window._alerts || []).concat([msg]); },
    _listeners: {},
    _closed: false,
    _alerts: [],
    // selectors.js setInputValue resolves 'value' off these prototypes
    HTMLTextAreaElement: FakeElement,
    HTMLInputElement: FakeElement,
    HTMLDivElement: FakeElement,
    HTMLElement: FakeElement,
    document: doc
  };
  return window;
}

/**
 * Install the fake DOM on globalThis and return handles.
 *
 * @param {{hostname?: string, readyState?: string, bodyHTML?: string,
 *          headHTML?: string}} opts
 * @returns {{document: FakeDocument, window: object,
 *            MutationObserver: class, Event: class, CustomEvent: class,
 *            elements: function(id): FakeElement}}
 */
export function installMockDom(opts) {
  const doc = new FakeDocument(opts);
  const window = buildFakeWindow(Object.assign({}, opts, { document: doc }));
  globalThis.document = doc;
  globalThis.window = window;
  globalThis.self = globalThis.self || globalThis;
  // content.js checks typeof self; in Node self === globalThis already.
  globalThis.MutationObserver = FakeMutationObserver;
  globalThis.Event = FakeEvent;
  globalThis.CustomEvent = class CustomEvent extends FakeEvent {
    constructor(type, init) { super(type, init); this.detail = (init && init.detail) || null; }
  };
  return {
    document: doc,
    window,
    MutationObserver: FakeMutationObserver,
    Event: FakeEvent,
    elements: (id) => doc.getElementById(id)
  };
}

/** Remove the installed DOM globals (between subtests in one file). */
export function resetMockDom() {
  delete globalThis.document;
  delete globalThis.window;
  delete globalThis.MutationObserver;
  delete globalThis.Event;
  delete globalThis.CustomEvent;
  FakeMutationObserver.instances = [];
}

export { parseHTML };

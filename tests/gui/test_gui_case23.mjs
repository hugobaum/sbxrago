#!/usr/bin/env node
// Airgosbx dev2 — P6 / S6.1 Case Family 23, Boundary Scenarios 14 & 15 Verification Harness
// Zero external dependencies (Node.js built-ins only; runs in Linux CI static-and-contracts job).
// Executes the REAL <script> from airgosbx-gui.html inside a minimal DOM shim, verifies:
//   1. Contract alignment against contracts/cli-schema.json & contracts/protocols.json
//   2. File picker & scriptInterface() handling (cli-schema.json, dev2/install.sh guidance, v1 airgosbx.sh, corruption/duplicate/unknown-version rejection)
//   3. Boundary Scenario 14: Dual-generation URL isolation (dev2/install.sh vs main/airgosbx.sh, zero silent fallback)
//   4. Dual-end validation (R3-25, R3-27, Mieru TCP-only idle, XDNS domain:port) & deferred-item import preservation
//   5. Case Family 23 management operations & rep tri-state subauth round-trips
//   6. Bilingual completeness (UI_EN_TEXT + live DOM switch to EN with zero CJK residue)
//   7. Boundary Scenario 15: Live 3-way equivalence (GUI-generated command vs Direct CLI vs TUI workbench)
//      producing byte-for-byte identical NormalizedSpec & DeploymentPlan under identical HOST & PREV facts.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

const HTML_PATH = path.join(REPO_ROOT, 'airgosbx-gui.html');
const CLI_SCHEMA_PATH = path.join(REPO_ROOT, 'contracts/cli-schema.json');
const PROTOCOLS_PATH = path.join(REPO_ROOT, 'contracts/protocols.json');
const DEV2_INSTALL_PATH = path.join(REPO_ROOT, 'dev2/install.sh');
const V1_SCRIPT_PATH = path.join(REPO_ROOT, 'airgosbx.sh');

// --- Minimal Zero-Dependency HTML Parser & DOM Shim ---

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

function decodeEntities(str) {
  return String(str).replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (m, code) => {
    if (code === 'amp') return '&';
    if (code === 'lt') return '<';
    if (code === 'gt') return '>';
    if (code === 'quot') return '"';
    if (code === 'apos') return "'";
    if (code === 'nbsp') return '\u00A0';
    if (code.startsWith('#x') || code.startsWith('#X')) {
      return String.fromCodePoint(parseInt(code.slice(2), 16));
    }
    if (code.startsWith('#')) {
      return String.fromCodePoint(parseInt(code.slice(1), 10));
    }
    return m;
  });
}

function camelToDataAttr(prop) {
  return 'data-' + String(prop).replace(/[A-Z]/g, ch => '-' + ch.toLowerCase());
}

class MiniNode {
  constructor(nodeType, ownerDocument) {
    this.nodeType = nodeType;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this._listeners = new Map();
  }
  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }
  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur === this.ownerDocument) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  get firstChild() {
    return this.childNodes[0] || null;
  }
  _normalizeItem(item) {
    if (item instanceof MiniNode) {
      if (item.parentNode) {
        const idx = item.parentNode.childNodes.indexOf(item);
        if (idx >= 0) item.parentNode.childNodes.splice(idx, 1);
      }
      item.parentNode = this;
      return item;
    }
    const t = new MiniText(String(item), this.ownerDocument);
    t.parentNode = this;
    return t;
  }
  append(...items) {
    for (const item of items) this.childNodes.push(this._normalizeItem(item));
  }
  prepend(...items) {
    const norm = items.map(item => this._normalizeItem(item));
    this.childNodes.unshift(...norm);
  }
  insertBefore(newNode, refNode) {
    const norm = this._normalizeItem(newNode);
    if (!refNode) {
      this.childNodes.push(norm);
      return norm;
    }
    const idx = this.childNodes.indexOf(refNode);
    if (idx >= 0) this.childNodes.splice(idx, 0, norm);
    else this.childNodes.push(norm);
    return norm;
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  replaceChildren(...items) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    this.append(...items);
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this._listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx >= 0) arr.splice(idx, 1);
  }
  dispatchEvent(rawEvent) {
    const ev = typeof rawEvent === 'string' ? { type: rawEvent, bubbles: true } : { bubbles: true, ...rawEvent };
    ev.target = this;
    ev.defaultPrevented = false;
    ev.preventDefault = () => { ev.defaultPrevented = true; };
    let cur = this;
    while (cur) {
      ev.currentTarget = cur;
      const list = cur._listeners?.get(ev.type);
      if (list) {
        for (const fn of [...list]) fn.call(cur, ev);
      }
      if (!ev.bubbles) break;
      cur = cur.parentNode;
    }
    return !ev.defaultPrevented;
  }
}

class MiniText extends MiniNode {
  constructor(data, ownerDocument) {
    super(3, ownerDocument);
    this.data = String(data ?? '');
  }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v ?? ''); }
  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.childNodes.indexOf(this);
    if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
    this.parentNode = null;
  }
}

function parseSimpleSelector(part) {
  let rest = part.trim();
  const cond = { tag: null, id: null, classes: [], attrs: [], checked: false };
  if (rest.endsWith(':checked')) {
    cond.checked = true;
    rest = rest.slice(0, -8);
  }
  const attrRe = /\[([^\]]+)\]/g;
  rest = rest.replace(attrRe, (_, body) => {
    const eq = body.indexOf('=');
    if (eq === -1) {
      cond.attrs.push({ name: body.trim().toLowerCase(), value: null });
    } else {
      const name = body.slice(0, eq).trim().toLowerCase();
      let val = body.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      cond.attrs.push({ name, value: val });
    }
    return '';
  });
  const classParts = rest.split('.');
  if (classParts[0]) {
    const hashIdx = classParts[0].indexOf('#');
    if (hashIdx >= 0) {
      const t = classParts[0].slice(0, hashIdx);
      if (t) cond.tag = t.toLowerCase();
      cond.id = classParts[0].slice(hashIdx + 1);
    } else {
      cond.tag = classParts[0].toLowerCase();
    }
  }
  for (let i = 1; i < classParts.length; i++) {
    if (classParts[i]) cond.classes.push(classParts[i]);
  }
  return cond;
}

function matchesSimple(el, cond) {
  if (!el || el.nodeType !== 1) return false;
  if (cond.tag && cond.tag !== '*' && el.tagName.toLowerCase() !== cond.tag) return false;
  if (cond.id && el.getAttribute('id') !== cond.id) return false;
  for (const cls of cond.classes) {
    if (!el.classList.contains(cls)) return false;
  }
  for (const attr of cond.attrs) {
    if (!el.hasAttribute(attr.name)) return false;
    if (attr.value !== null && el.getAttribute(attr.name) !== attr.value) return false;
  }
  if (cond.checked && !el.checked) return false;
  return true;
}

function tokenizeComplexSelector(sel) {
  const tokens = [];
  let i = 0;
  const s = sel.trim();
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++;
    if (i >= s.length) break;
    if (s[i] === '>') {
      tokens.push('>');
      i++;
      continue;
    }
    let buf = '';
    let inBracket = false;
    let quote = '';
    while (i < s.length) {
      const ch = s[i];
      if (quote) {
        buf += ch;
        if (ch === quote) quote = '';
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        buf += ch;
        i++;
        continue;
      }
      if (ch === '[') inBracket = true;
      else if (ch === ']') inBracket = false;
      if (!inBracket && (ch === '>' || /\s/.test(ch))) break;
      buf += ch;
      i++;
    }
    if (buf) tokens.push(parseSimpleSelector(buf));
  }
  return tokens;
}

function matchesComplex(el, tokens) {
  if (!tokens.length) return false;
  let idx = tokens.length - 1;
  if (!matchesSimple(el, tokens[idx])) return false;
  idx--;
  let cur = el;
  while (idx >= 0) {
    if (tokens[idx] === '>') {
      idx--;
      cur = cur.parentElement;
      if (!cur || !matchesSimple(cur, tokens[idx])) return false;
      idx--;
    } else {
      const target = tokens[idx];
      let anc = cur.parentElement;
      let found = null;
      while (anc) {
        if (matchesSimple(anc, target)) { found = anc; break; }
        anc = anc.parentElement;
      }
      if (!found) return false;
      cur = found;
      idx--;
    }
  }
  return true;
}

function matchesSelectorList(el, selector) {
  for (const part of String(selector).split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (matchesComplex(el, tokenizeComplexSelector(trimmed))) return true;
  }
  return false;
}

class MiniElement extends MiniNode {
  constructor(tagName, ownerDocument) {
    super(1, ownerDocument);
    this.tagName = tagName.toUpperCase();
    this._attrs = new Map();
    this.style = {};
    this._value = undefined;
    this._checked = undefined;
    this.files = [];

    const self = this;
    this.classList = {
      _set() {
        const raw = self._attrs.get('class') || '';
        return new Set(raw.split(/\s+/).filter(Boolean));
      },
      _save(set) {
        if (set.size) self._attrs.set('class', [...set].join(' '));
        else self._attrs.delete('class');
      },
      contains(c) { return this._set().has(c); },
      add(...cs) { const s = this._set(); cs.forEach(c => { if (c) s.add(c); }); this._save(s); },
      remove(...cs) { const s = this._set(); cs.forEach(c => s.delete(c)); this._save(s); },
      toggle(c, force) {
        const s = this._set();
        const shouldHave = force === undefined ? !s.has(c) : Boolean(force);
        if (shouldHave) s.add(c); else s.delete(c);
        this._save(s);
        return shouldHave;
      },
    };
    this.dataset = new Proxy({}, {
      get(_, prop) {
        if (typeof prop === 'symbol') return undefined;
        const attr = camelToDataAttr(prop);
        return self._attrs.has(attr) ? self._attrs.get(attr) : undefined;
      },
      set(_, prop, val) {
        self.setAttribute(camelToDataAttr(prop), String(val));
        return true;
      },
      deleteProperty(_, prop) {
        self.removeAttribute(camelToDataAttr(prop));
        return true;
      },
      has(_, prop) {
        return self.hasAttribute(camelToDataAttr(prop));
      },
    });
  }

  get children() { return this.childNodes.filter(n => n.nodeType === 1); }
  get id() { return this.getAttribute('id') || ''; }
  set id(v) { this.setAttribute('id', String(v)); }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) { if (v) this.setAttribute('class', String(v)); else this.removeAttribute('class'); }
  get name() { return this.getAttribute('name') || ''; }
  set name(v) { this.setAttribute('name', String(v)); }
  get type() { return this.getAttribute('type') || (this.tagName === 'BUTTON' ? 'submit' : 'text'); }
  set type(v) { this.setAttribute('type', String(v)); }
  get placeholder() { return this.getAttribute('placeholder') || ''; }
  set placeholder(v) { this.setAttribute('placeholder', String(v)); }
  get href() { return this.getAttribute('href') || ''; }
  set href(v) { this.setAttribute('href', String(v)); }
  get media() { return this.getAttribute('media') || ''; }
  set media(v) { this.setAttribute('media', String(v)); }
  get lang() { return this.getAttribute('lang') || ''; }
  set lang(v) { this.setAttribute('lang', String(v)); }
  get content() { return this.getAttribute('content') || ''; }
  set content(v) { this.setAttribute('content', String(v)); }
  get rows() { return Number(this.getAttribute('rows') || 0); }
  set rows(v) { this.setAttribute('rows', String(v)); }
  get maxLength() { return Number(this.getAttribute('maxlength') || -1); }
  set maxLength(v) { this.setAttribute('maxlength', String(v)); }
  get title() { return this.getAttribute('title') || ''; }
  set title(v) { if (v) this.setAttribute('title', String(v)); else this.removeAttribute('title'); }
  get tabIndex() { return this.hasAttribute('tabindex') ? Number(this.getAttribute('tabindex')) : -1; }
  set tabIndex(v) { this.setAttribute('tabindex', String(v)); }

  get hidden() { return this.hasAttribute('hidden'); }
  set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }
  get inert() { return this.hasAttribute('inert'); }
  set inert(v) { if (v) this.setAttribute('inert', ''); else this.removeAttribute('inert'); }
  get disabled() { return this.hasAttribute('disabled'); }
  set disabled(v) { if (v) this.setAttribute('disabled', ''); else this.removeAttribute('disabled'); }
  get open() { return this.hasAttribute('open'); }
  set open(v) { if (v) this.setAttribute('open', ''); else this.removeAttribute('open'); }
  get selected() { return this.hasAttribute('selected'); }
  set selected(v) { if (v) this.setAttribute('selected', ''); else this.removeAttribute('selected'); }

  get options() {
    if (this.tagName !== 'SELECT') return [];
    return this.querySelectorAll('option');
  }
  get checked() {
    if (this._checked !== undefined) return this._checked;
    return this.hasAttribute('checked');
  }
  set checked(v) { this._checked = Boolean(v); }

  get value() {
    if (this.tagName === 'OPTION') {
      return this.hasAttribute('value') ? this.getAttribute('value') : this.textContent;
    }
    if (this.tagName === 'SELECT') {
      if (this._value !== undefined) return this._value;
      const opts = this.options;
      const sel = opts.find(o => o.hasAttribute('selected'));
      return sel ? sel.value : (opts[0] ? opts[0].value : '');
    }
    if (this.tagName === 'TEXTAREA') {
      return this._value !== undefined ? this._value : this.textContent;
    }
    return this._value !== undefined ? this._value : (this.getAttribute('value') ?? '');
  }
  set value(v) {
    const s = String(v ?? '');
    if (this.tagName === 'OPTION') {
      this.setAttribute('value', s);
      return;
    }
    this._value = s;
  }

  get textContent() {
    return this.childNodes.map(c => c.textContent).join('');
  }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    const s = String(v ?? '');
    if (s) {
      const t = new MiniText(s, this.ownerDocument);
      t.parentNode = this;
      this.childNodes.push(t);
    }
  }

  setAttribute(name, val) {
    const k = String(name).toLowerCase();
    const s = String(val);
    if (k === 'id' && this.ownerDocument?._byId) {
      const prev = this._attrs.get('id');
      if (prev !== undefined && prev !== s) {
        const oldSet = this.ownerDocument._byId.get(prev);
        if (oldSet) {
          oldSet.delete(this);
          if (!oldSet.size) this.ownerDocument._byId.delete(prev);
        }
      }
      if (s) {
        let curSet = this.ownerDocument._byId.get(s);
        if (!curSet) {
          curSet = new Set();
          this.ownerDocument._byId.set(s, curSet);
        }
        curSet.add(this);
      }
    }
    this._attrs.set(k, s);
  }
  getAttribute(name) {
    const k = String(name).toLowerCase();
    return this._attrs.has(k) ? this._attrs.get(k) : null;
  }
  hasAttribute(name) {
    return this._attrs.has(String(name).toLowerCase());
  }
  removeAttribute(name) {
    const k = String(name).toLowerCase();
    if (k === 'id' && this.ownerDocument?._byId) {
      const prev = this._attrs.get('id');
      if (prev !== undefined) {
        const oldSet = this.ownerDocument._byId.get(prev);
        if (oldSet) {
          oldSet.delete(this);
          if (!oldSet.size) this.ownerDocument._byId.delete(prev);
        }
      }
    }
    this._attrs.delete(k);
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.childNodes.indexOf(this);
    if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
    this.parentNode = null;
  }

  matches(selector) { return matchesSelectorList(this, selector); }
  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelectorList(cur, selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = node => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (matchesSelectorList(child, selector)) out.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    const walk = node => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (matchesSelectorList(child, selector)) return child;
          const found = walk(child);
          if (found) return found;
        }
      }
      return null;
    };
    return walk(this);
  }
  focus() {}
  select() {}
  setSelectionRange() {}
  scrollIntoView() {}
  animate() { return { cancel() {}, finish() {} }; }
  getAnimations() { return []; }
}

class MiniFormElement extends MiniElement {
  reset() {
    for (const el of this.querySelectorAll('input,select,textarea')) {
      el._value = undefined;
      el._checked = undefined;
    }
  }
}

class MiniDocument extends MiniNode {
  constructor() {
    super(9, null);
    this.ownerDocument = this;
    this.documentElement = null;
    this.body = null;
    this._byId = new Map();
  }
  createElement(tag) {
    return String(tag).toLowerCase() === 'form'
      ? new MiniFormElement('form', this)
      : new MiniElement(tag, this);
  }
  createTextNode(text) { return new MiniText(text, this); }
  getElementById(id) {
    const target = String(id);
    const set = this._byId.get(target);
    if (!set || !set.size) return null;
    if (set.size === 1) {
      const only = set.values().next().value;
      return only && only.isConnected ? only : null;
    }
    const walk = node => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (child.getAttribute('id') === target) return child;
          const found = walk(child);
          if (found) return found;
        }
      }
      return null;
    };
    return walk(this);
  }
  querySelectorAll(sel) {
    return this.documentElement ? this.documentElement.querySelectorAll(sel) : [];
  }
  querySelector(sel) {
    return this.documentElement ? this.documentElement.querySelector(sel) : null;
  }
  createTreeWalker(root, whatToShow) {
    const list = [];
    const walk = node => {
      for (const child of node.childNodes) {
        if (whatToShow === 4 && child.nodeType === 3) list.push(child);
        walk(child);
      }
    };
    walk(root);
    let pos = -1;
    return {
      nextNode() {
        pos++;
        return pos < list.length ? list[pos] : null;
      },
    };
  }
  execCommand() { return true; }
}

function parseHtmlToDocument(html) {
  const doc = new MiniDocument();
  const stack = [doc];
  let i = 0;
  const n = html.length;

  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      const txt = decodeEntities(html.slice(i));
      if (txt) stack[stack.length - 1].append(doc.createTextNode(txt));
      break;
    }
    if (lt > i) {
      const txt = decodeEntities(html.slice(i, lt));
      if (txt) stack[stack.length - 1].append(doc.createTextNode(txt));
    }
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (html.startsWith('<!', lt)) {
      const end = html.indexOf('>', lt + 2);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (html[lt + 1] === '/') {
      const end = html.indexOf('>', lt + 2);
      const closeTag = html.slice(lt + 2, end).trim().toLowerCase();
      for (let k = stack.length - 1; k >= 1; k--) {
        if (stack[k].tagName.toLowerCase() === closeTag) {
          stack.length = k;
          break;
        }
      }
      i = end === -1 ? n : end + 1;
      continue;
    }

    // Parse start tag and attributes
    let j = lt + 1;
    while (j < n && /[A-Za-z0-9-]/.test(html[j])) j++;
    const tag = html.slice(lt + 1, j).toLowerCase();
    const el = doc.createElement(tag);
    let selfClose = false;

    while (j < n) {
      while (j < n && /\s/.test(html[j])) j++;
      if (j >= n || html[j] === '>') { j++; break; }
      if (html[j] === '/' && html[j + 1] === '>') { selfClose = true; j += 2; break; }
      let akStart = j;
      while (j < n && !/[\s=/>]/.test(html[j])) j++;
      const attrName = html.slice(akStart, j).toLowerCase();
      while (j < n && /\s/.test(html[j])) j++;
      let attrVal = '';
      if (html[j] === '=') {
        j++;
        while (j < n && /\s/.test(html[j])) j++;
        if (html[j] === '"' || html[j] === "'") {
          const q = html[j++];
          const vStart = j;
          while (j < n && html[j] !== q) j++;
          attrVal = decodeEntities(html.slice(vStart, j));
          if (html[j] === q) j++;
        } else {
          const vStart = j;
          while (j < n && !/[\s>]/.test(html[j])) j++;
          attrVal = decodeEntities(html.slice(vStart, j));
        }
      }
      if (attrName) el.setAttribute(attrName, attrVal);
    }

    stack[stack.length - 1].append(el);
    if (tag === 'html') doc.documentElement = el;
    if (tag === 'body') doc.body = el;

    if (tag === 'script' || tag === 'style') {
      const closeRe = new RegExp(`</${tag}\\s*>`, 'i');
      const rest = html.slice(j);
      const cm = closeRe.exec(rest);
      const rawContent = cm ? rest.slice(0, cm.index) : rest;
      if (rawContent) el.append(doc.createTextNode(rawContent));
      i = cm ? j + cm.index + cm[0].length : n;
      continue;
    }

    if (!selfClose && !VOID_TAGS.has(tag)) {
      stack.push(el);
    }
    i = j;
  }
  return doc;
}

function loadLiveGui() {
  const html = fs.readFileSync(HTML_PATH, 'utf8');
  const document = parseHtmlToDocument(html);
  const scriptEl = document.querySelector('script');
  assert.ok(scriptEl && scriptEl.textContent.length > 1000, 'script tag must exist in airgosbx-gui.html');

  const hook = `
globalThis.__TEST_EXPORTS__ = {
  BUILD, OPERATIONS, DEV2_ONLY_OPS, DEFERRED_FLAGS, PROTOCOLS, XHTTP_EXTRA_FIELDS,
  PRIVATE_KEYS, CDN_HTTP_PORTS, CDN_HTTPS_PORTS, BLACKLISTED_PORTS, UI_EN_TEXT,
  getState: () => ({
    commandMode, commandDraft, importMessage, importError, commandErrorCount,
    lastCommand, sourceSchema, sourceNames, uiLanguage, secondaryGroups
  }),
  resetConfiguration, addSecondaryGroup, collect, buildCommand, commandArgs,
  parseSavedCommand, savedCommandPlan, restoreSavedCommand, scriptInterface,
  resolveScriptURL, parseChannelURL, normalizeDomain, validDomain, domainsEqual,
  validXdnsResolver, isForbiddenXdriveDir, validMieruIdle, update, validate,
  validateCurrent: () => {
    const op = value('operation');
    const deploy = ['install', 'rep'].includes(op);
    const protocols = selectedProtocols();
    return validate(deploy, protocols, collect(deploy, protocols));
  },
  translateUiText, translateUiTree, effectiveGeneration
};
`;

  const sandbox = {
    console,
    document,
    navigator: { clipboard: { async writeText() {} } },
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
    NodeFilter: { SHOW_TEXT: 4 },
    MutationObserver: class MutationObserver {
      constructor(cb) { this.cb = cb; }
      observe() {}
      disconnect() {}
      takeRecords() { return []; }
    },
    HTMLFormElement: MiniFormElement,
    URL,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    confirm: () => true,
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;

  vm.runInNewContext(scriptEl.textContent + '\n' + hook, sandbox, { filename: 'airgosbx-gui.html' });
  return { document, api: sandbox.__TEST_EXPORTS__, $: id => document.getElementById(id) };
}

// Strict POSIX shell-word parser (zero eval) for extracting env assignments + positional op
// from GUI-generated commands like: env vlpt=443 'ipv=4;6' bash <(curl -fsSL https://...) install
function parseGuiGeneratedCommand(cmd) {
  const cleaned = cmd.replace(/\\\n\s*/g, ' ').trim();
  const tokens = [];
  let i = 0;
  const n = cleaned.length;
  while (i < n) {
    while (i < n && /\s/.test(cleaned[i])) i++;
    if (i >= n) break;
    if (cleaned.startsWith('<(', i)) {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (cleaned[j] === '(') depth++;
        else if (cleaned[j] === ')') depth--;
        j++;
      }
      tokens.push(cleaned.slice(i, j));
      i = j;
      continue;
    }
    let word = '';
    while (i < n && !/\s/.test(cleaned[i])) {
      if (cleaned[i] === "'") {
        i++;
        while (i < n && cleaned[i] !== "'") word += cleaned[i++];
        assert.equal(cleaned[i], "'", 'unterminated single quote in GUI command');
        i++;
      } else if (cleaned[i] === '"') {
        i++;
        while (i < n && cleaned[i] !== '"') {
          if (cleaned[i] === '\\' && i + 1 < n) { word += cleaned[i + 1]; i += 2; }
          else word += cleaned[i++];
        }
        assert.equal(cleaned[i], '"', 'unterminated double quote in GUI command');
        i++;
      } else {
        word += cleaned[i++];
      }
    }
    tokens.push(word);
  }

  let idx = 0;
  if (tokens[idx] === 'env') idx++;
  const envMap = {};
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx])) {
    const eq = tokens[idx].indexOf('=');
    envMap[tokens[idx].slice(0, eq)] = tokens[idx].slice(eq + 1);
    idx++;
  }
  assert.ok(tokens[idx] === 'bash' || tokens[idx] === 'agsbx', `unexpected command entry token: ${tokens[idx]}`);
  if (tokens[idx] === 'bash') {
    idx += tokens[idx + 1] === '--' ? 3 : 2;
  } else {
    idx += 1;
  }
  const args = tokens.slice(idx);
  return { envMap, args };
}

function runBashNormalizeAndPlan(mode, { op, envMap = {}, tuiTokens = [], renewalPort = 'none', hostKv = {}, prevKv = {} }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agsbx-c23-'));
  try {
    const specFile = path.join(tmpDir, 'spec.kv');
    const planFile = path.join(tmpDir, 'plan.kv');
    const runner = [
      'set +e',
      `REPO_ROOT=${JSON.stringify(REPO_ROOT)}`,
      'while IFS= read -r mod || [ -n "$mod" ]; do',
      '  case "$mod" in ""|"#"*) continue ;; esac',
      '  source "${REPO_ROOT}/${mod}"',
      'done < "${REPO_ROOT}/scripts/modules.list"',
      mode === 'tui' ? 'source "${REPO_ROOT}/src/cli/tui.sh"' : ':',
      'AGSBX_CONTRACTS_DIR="${REPO_ROOT}/contracts"',
      `agsbx_paths_init ${JSON.stringify(path.join(tmpDir, 'root'))}`,
      'agsbx_kv_clear HOST; agsbx_kv_clear PREV; agsbx_kv_clear SPEC; agsbx_kv_clear PLAN',
      ...Object.entries(hostKv).map(([k, v]) => `agsbx_kv_set HOST ${JSON.stringify(k)} ${JSON.stringify(v)} || exit 91`),
      ...Object.entries(prevKv).map(([k, v]) => `agsbx_kv_set PREV ${JSON.stringify(k)} ${JSON.stringify(v)} || exit 92`),
    ];

    if (mode === 'tui') {
      runner.push('agsbx_opt_reset');
      for (const tok of tuiTokens) {
        runner.push(`_agsbx_tui_import_kv_text ${JSON.stringify(tok)} >/dev/null || exit 93`);
      }
    } else {
      runner.push('agsbx_opt_snapshot_env || exit 94');
    }

    runner.push(
      `agsbx_spec_normalize ${JSON.stringify(op)}`,
      'rc_spec=$?',
      'if [ "$rc_spec" -ne 0 ]; then printf "SPEC_ERR rc=%s\\n%s\\n" "$rc_spec" "$AGSBX_SPEC_ERRORS" >&2; exit "$rc_spec"; fi',
      `agsbx_port_plan_compute ${JSON.stringify(renewalPort)}`,
      'rc_plan=$?',
      'if [ "$rc_plan" -ne 0 ]; then printf "PLAN_ERR rc=%s\\n%s\\n" "$rc_plan" "$AGSBX_PLAN_CONFLICTS" >&2; exit "$rc_plan"; fi',
      `agsbx_kv_write ${JSON.stringify(specFile)} SPEC spec 1 0600 || exit 95`,
      `agsbx_kv_write ${JSON.stringify(planFile)} PLAN plan 1 0600 || exit 96`,
    );

    const cleanEnv = {
      PATH: process.env.PATH || '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      HOME: tmpDir,
      TMPDIR: tmpDir,
      LC_ALL: 'C',
      ...(mode === 'tui' ? {} : envMap),
    };

    execFileSync('bash', ['-c', runner.join('\n')], { env: cleanEnv, encoding: 'utf8' });
    return {
      spec: fs.readFileSync(specFile, 'utf8'),
      plan: fs.readFileSync(planFile, 'utf8'),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// --- Test Suite Execution ---

async function main() {
  const cliSchema = JSON.parse(fs.readFileSync(CLI_SCHEMA_PATH, 'utf8'));
  const protocolsJson = JSON.parse(fs.readFileSync(PROTOCOLS_PATH, 'utf8'));
  const dev2InstallText = fs.readFileSync(DEV2_INSTALL_PATH, 'utf8');
  const v1ScriptText = fs.readFileSync(V1_SCRIPT_PATH, 'utf8');

  const { document, api, $ } = loadLiveGui();

  // 1. Contract alignment & 3-segment SemVer check
  const verRegex = new RegExp(cliSchema.version_format.display_regex);
  assert.match(api.BUILD.version, verRegex, `BUILD.version ${api.BUILD.version} must match display_regex`);
  assert.equal(api.BUILD.semver, cliSchema.schema_version);
  assert.equal(api.BUILD.contractVersion, cliSchema.contract_version);
  assert.equal(api.BUILD.dev2Source, cliSchema.release_channels.dev2.raw_url);
  assert.equal(api.BUILD.dev2Source, 'https://raw.githubusercontent.com/hugobaum/sbxrago/hugobaum/dev2/dev2/install.sh');
  assert.equal(api.BUILD.v1Source, cliSchema.release_channels.v1.raw_url);
  assert.match($('source-file').getAttribute('accept') || '', /\.json/i);
  assert.match($('source-file').getAttribute('accept') || '', /\.sh/i);

  const guiOps = new Set(api.OPERATIONS.map(([id]) => id));
  for (const cmd of cliSchema.commands) {
    assert.ok(guiOps.has(cmd.name), `missing schema command in GUI OPERATIONS: ${cmd.name}`);
  }
  assert.equal(api.PROTOCOLS.length, protocolsJson.protocols.length);
  const guiProtoIds = new Set(api.PROTOCOLS.map(p => p.id));
  for (const p of protocolsJson.protocols) {
    assert.ok(guiProtoIds.has(p.id), `missing protocol in GUI PROTOCOLS: ${p.id}`);
  }
  assert.equal(api.XHTTP_EXTRA_FIELDS.length, protocolsJson.xhttp_extra_keys.length);
  const guiExtraKeys = new Set(api.XHTTP_EXTRA_FIELDS.map(f => f.key));
  for (const k of protocolsJson.xhttp_extra_keys) {
    assert.ok(guiExtraKeys.has(k), `missing XHTTP extra key in GUI: ${k}`);
  }
  for (const sk of cliSchema.variables.sensitive_keys) {
    assert.ok(api.PRIVATE_KEYS.has(sk), `missing sensitive key in GUI PRIVATE_KEYS: ${sk}`);
  }
  for (let idx = 1; idx <= 16; idx++) {
    assert.ok(api.PRIVATE_KEYS.has(`securl${idx}`), `missing securl${idx} in PRIVATE_KEYS`);
  }
  assert.deepEqual([...api.CDN_HTTP_PORTS].map(Number).sort((a, b) => a - b), [...protocolsJson.port_policies.cdn_http_ports].sort((a, b) => a - b));
  assert.deepEqual([...api.CDN_HTTPS_PORTS].map(Number).sort((a, b) => a - b), [...protocolsJson.port_policies.cdn_https_ports].sort((a, b) => a - b));
  assert.deepEqual(Object.keys(api.BLACKLISTED_PORTS).map(Number).sort((a, b) => a - b), [...protocolsJson.port_policies.blacklisted_ports].sort((a, b) => a - b));

  // 2. scriptInterface() & file-picker validation
  const schemaInfo = api.scriptInterface(JSON.stringify(cliSchema), 'cli-schema.json');
  assert.equal(schemaInfo.kind, 'schema');
  assert.equal(schemaInfo.schemaVersion, '2.0.0');
  assert.equal(schemaInfo.contractVersion, '2.0.0');
  assert.equal(schemaInfo.version, 'v2.0.0 (contract 2.0.0)');
  assert.equal(schemaInfo.commands.size, cliSchema.commands.length);

  // Trigger real #source-file change listener with cli-schema.json
  const schemaRaw = JSON.stringify(cliSchema);
  $('source-file').files = [{ name: 'cli-schema.json', size: Buffer.byteLength(schemaRaw), async text() { return schemaRaw; } }];
  $('source-file').dispatchEvent({ type: 'change', bubbles: true });
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.match($('sync-result').textContent, /三位版本格式校验通过/);
  assert.match($('sync-result').textContent, /契约中 GUI 未覆盖的命令：无/);
  assert.match($('sync-result').textContent, /契约中 GUI 未覆盖的关键变量：无/);
  assert.match($('sync-result').textContent, /契约中 GUI 未覆盖的敏感键：无/);

  // Selecting dev2/install.sh must guide user to cli-schema.json
  assert.throws(() => api.scriptInterface(dev2InstallText, 'install.sh'), /cli-schema\.json/);

  // Selecting v1 airgosbx.sh succeeds and reports v1-script
  const v1Info = api.scriptInterface(v1ScriptText, 'airgosbx.sh');
  assert.equal(v1Info.kind, 'v1-script');
  assert.match(v1Info.version, /^v1\.\d+\.\d+/);

  // Reject invalid / corrupted / duplicate contract & script files
  assert.throws(() => api.scriptInterface('{bad json', 'cli-schema.json'), /JSON 解析失败/);
  assert.throws(() => api.scriptInterface(JSON.stringify({ ...cliSchema, contract_version: '9.0.0' }), 'cli-schema.json'), /不支持的契约版本/);
  assert.throws(() => api.scriptInterface(JSON.stringify({ ...cliSchema, commands: [...cliSchema.commands, cliSchema.commands[0]] }), 'cli-schema.json'), /重复命令区块/);
  assert.throws(() => api.scriptInterface('# agsbx\nshowvars(){ vrow "vlpt"; }\n', 'airgosbx.sh'), /未识别到脚本版本号/);
  assert.throws(() => api.scriptInterface('# agsbx\nAIRGOSBX_VERSION="v9.0.0 (261225)"\nshowvars(){ vrow "vlpt"; }\n', 'airgosbx.sh'), /不支持或未知的脚本版本/);
  assert.throws(() => api.scriptInterface('# agsbx\nAIRGOSBX_VERSION="v1.3.5 (261218)"\nAIRGOSBX_VERSION="v1.3.5 (261218)"\nshowvars(){ vrow "vlpt"; }\n', 'airgosbx.sh'), /重复的 AIRGOSBX_VERSION/);
  assert.throws(() => api.scriptInterface('# agsbx\nAIRGOSBX_VERSION="v1.3.5 (261218)"\nshowvars(){ vrow "vlpt"; }\nshowvars(){ vrow "xhpt"; }\n', 'airgosbx.sh'), /重复的 showvars/);
  $('clear-compare').dispatchEvent({ type: 'click', bubbles: true });

  // 3. Boundary Scenario 14 — Dual-generation URL isolation
  assert.equal(api.resolveScriptURL('v2.0.0', 'dev2'), 'https://raw.githubusercontent.com/hugobaum/sbxrago/refs/tags/v2.0.0/dev2/install.sh');
  assert.equal(api.resolveScriptURL('v2.0.0-rc.1', 'dev2'), 'https://raw.githubusercontent.com/hugobaum/sbxrago/refs/tags/v2.0.0-rc.1/dev2/install.sh');
  assert.equal(api.resolveScriptURL('hugobaum/dev2', 'dev2'), api.BUILD.dev2Source);
  assert.equal(api.resolveScriptURL('refs/heads/hugobaum/dev2', 'dev2'), 'https://raw.githubusercontent.com/hugobaum/sbxrago/hugobaum/dev2/dev2/install.sh');
  assert.equal(api.resolveScriptURL('a1a1bf8', 'dev2'), 'https://raw.githubusercontent.com/hugobaum/sbxrago/a1a1bf8/dev2/install.sh');
  assert.equal(api.resolveScriptURL('main', 'dev2'), ''); // main is permanently frozen for v1!
  assert.equal(api.resolveScriptURL('v1.3.5', 'dev2'), ''); // Never falls back to v1!
  assert.equal(api.resolveScriptURL(api.BUILD.v1Source, 'dev2'), ''); // Cross-gen v1 URL rejected on dev2!
  assert.equal(api.resolveScriptURL('v1.3.5', 'v1'), 'https://raw.githubusercontent.com/hugobaum/sbxrago/refs/tags/v1.3.5/airgosbx.sh');
  assert.equal(api.resolveScriptURL('v2.0.0', 'v1'), ''); // Cross-gen v2 tag rejected on v1!
  assert.equal(api.resolveScriptURL(api.BUILD.dev2Source, 'v1'), ''); // Cross-gen dev2 URL rejected on v1!

  // Bare agsbx command does not assume remote generation
  const bareParsed = api.parseSavedCommand('agsbx status');
  assert.equal(bareParsed.scriptSource, 'shortcut');
  assert.equal(bareParsed.generation, 'unspecified');

  // Cross-gen agsbxurl conflict rejected on import
  assert.throws(
    () => api.parseSavedCommand(`env vlpt=443 agsbxurl=${api.BUILD.v1Source} bash <(curl -fsSL ${api.BUILD.dev2Source}) install`),
    /跨代网址冲突/
  );
  assert.throws(
    () => api.parseSavedCommand(`env vlpt=443 agsbxurl=${api.BUILD.dev2Source} bash <(curl -fsSL ${api.BUILD.v1Source})`),
    /跨代网址冲突/
  );

  // v1 channel rejects dev2-only ops
  api.resetConfiguration();
  $('scriptSource').value = 'v1';
  $('operation').value = 'export';
  api.update();
  assert.ok(api.validateCurrent().some(i => i.severity === 'error' && i.message.includes('不支持 dev2 操作 export')));

  // Round-trip both v1 and dev2 commands without cross-gen contamination
  const dev2Cmd = `env vlpt=443 showlinks=n systune=net bash <(curl -fsSL ${api.BUILD.dev2Source}) install`;
  const dev2Parsed = api.parseSavedCommand(dev2Cmd);
  const dev2Plan = api.savedCommandPlan(dev2Parsed);
  assert.equal(dev2Parsed.scriptSource, 'dev2');
  assert.equal(dev2Parsed.operation, 'install');
  assert.equal(dev2Plan.fields.showlinks, 'n');
  assert.equal(dev2Plan.fields.systune, 'net');

  const v1Cmd = `env vlpt=443 alns=y acmemode=http certym=v1.example.com bash <(curl -fsSL ${api.BUILD.v1Source})`;
  const v1Parsed = api.parseSavedCommand(v1Cmd);
  const v1Plan = api.savedCommandPlan(v1Parsed);
  assert.equal(v1Parsed.scriptSource, 'v1');
  assert.equal(v1Plan.fields.certMode, 'acme');
  assert.equal(v1Plan.fields.acmeMethod, 'http');

  // 4. Dual-end validation (R3-25, R3-27, XDNS, Mieru) & Deferred-item protection
  // R3-25: normalized domain equality & Punycode TLD
  assert.equal(api.normalizeDomain('Example.COM.'), 'example.com');
  assert.equal(api.domainsEqual('Naive.Example.COM.', 'naive.example.com'), true);
  assert.equal(api.validDomain('sub.example.xn--fiqs8s'), true);
  assert.equal(api.validDomain('sub.example.xn--fiqs8s.'), true);
  assert.equal(api.validXdnsResolver('dns.google:53'), true);
  assert.equal(api.validXdnsResolver('8.8.8.8:53'), true);
  assert.equal(api.validXdnsResolver('[2606:4700:4700::1111]:53'), true);
  assert.equal(api.validXdnsResolver('not a host:53'), false);

  api.resetConfiguration();
  $('select-naive').checked = true;
  $('naive').value = 'Example.COM.';
  $('naivesite').value = 'example.com';
  api.update();
  assert.ok(api.validateCurrent().some(i => i.severity === 'error' && i.id === 'naivesite' && i.message.includes('不能与 Naive 域名相同')));

  // R3-27: XDRIVE forbidden system dirs & CDN blank subpt warning (non-blocking) vs invalid port error
  for (const badDir of ['/', '/root', '/var', '/etc/xdrive', '/tmp/xdrive', '/var/tmp/x', '/usr/local/xdrive', '/root/agsbx/sub', '/root/websbx']) {
    assert.equal(api.isForbiddenXdriveDir(badDir), true, `${badDir} must be forbidden for XDRIVE local`);
  }
  assert.equal(api.isForbiddenXdriveDir('/mnt/shared/xdrive'), false);
  assert.equal(api.validMieruIdle('60s'), true);
  assert.equal(api.validMieruIdle('15m'), true);
  assert.equal(api.validMieruIdle('24h'), true);
  assert.equal(api.validMieruIdle('59s'), false);
  assert.equal(api.validMieruIdle('1h30m'), false);
  assert.equal(api.validMieruIdle('25h'), false);

  api.resetConfiguration();
  $('select-mieru').checked = true;
  $('mierutrans').value = 'udp';
  $('mieruidle').value = '15m';
  api.update();
  assert.ok(api.validateCurrent().some(i => i.severity === 'error' && i.id === 'mieruidle'));

  api.resetConfiguration();
  $('operation').value = 'install';
  $('sub').checked = true;
  api.update();
  assert.equal($('subauth').type, 'checkbox', 'subauth must be rendered as a toggle checkbox');
  assert.equal($('subauthInherit').closest('[data-field]').hidden, true, 'rep inherit toggle must stay hidden on install');
  assert.equal($('subpass').closest('[data-field]').hidden, true, 'subpass must be hidden when subauth is off');
  assert.equal($('subcipher').closest('[data-field]').hidden, true, 'subcipher must be hidden when subauth is off');
  $('subauth').checked = true;
  api.update();
  assert.equal($('subpass').closest('[data-field]').hidden, false, 'subpass must show when subauth is on');
  assert.equal($('subcipher').closest('[data-field]').hidden, false, 'subcipher must show when subauth is on');

  api.resetConfiguration();
  $('operation').value = 'rep';
  $('select-vxpt').checked = true;
  $('port-vxpt').value = '8080';
  $('cdnEnabled').checked = true;
  $('cdnym').value = 'cdn.example.com';
  $('sub').checked = true;
  $('subauthInherit').checked = true;
  $('subpt').value = '';
  api.update();
  assert.equal($('subauthInherit').closest('[data-field]').hidden, false, 'rep inherit toggle must appear on rep');
  assert.equal($('subauth').closest('[data-field]').hidden, true, 'subauth toggle hides while inheriting on rep');
  assert.equal($('subpass').closest('[data-field]').hidden, true, 'subpass hides while inheriting on rep');
  assert.equal($('subcipher').closest('[data-field]').hidden, true, 'subcipher hides while inheriting on rep');
  const cdnSubIssues = api.validateCurrent();
  assert.equal(cdnSubIssues.filter(i => i.severity === 'error').length, 0, 'CDN blank subpt must be non-blocking warning');
  assert.ok(cdnSubIssues.some(i => i.severity === 'warning' && i.id === 'subpt' && i.message.includes('复用历史有效 CDN HTTPS')));
  $('subpt').value = '9999';
  api.update();
  assert.ok(api.validateCurrent().some(i => i.severity === 'error' && i.id === 'subpt'));

  // Deferred items: UI controls never expose them; import preserves command verbatim without altering form
  assert.equal($('subcipher').options.some(o => o.value === 'aead-v2'), false, 'UI must not expose subcipher=aead-v2');
  assert.equal($('certAction').options.some(o => o.value.includes('switch-source') || o.value.includes('allow-sni')), false);

  api.resetConfiguration();
  $('select-vlpt').checked = true;
  $('port-vlpt').value = '14443';
  api.update();

  for (const [deferredCmd, expectedRe] of [
    [`env vlpt=443 sub=y subauth=y subcipher=aead-v2 bash <(curl -fsSL ${api.BUILD.dev2Source}) install`, /首版延后项.*subcipher=aead-v2.*退出 6/],
    [`env vlpt=443 sub=y subauth=n subcipher=aead-v2 bash <(curl -fsSL ${api.BUILD.dev2Source}) install`, /互斥错误优先，退出码 2/],
    ['agsbx cert rotate --switch-source', /首版延后项.*--switch-source.*退出 6/],
    ['agsbx cert reload --allow-sni-change', /首版延后项.*--allow-sni-change.*退出 6/],
  ]) {
    $('command-text').value = deferredCmd;
    $('command-text').dispatchEvent({ type: 'input', bubbles: true });
    api.restoreSavedCommand();
    const st = api.getState();
    assert.equal(st.commandMode, 'import', `deferred import must keep import mode for: ${deferredCmd}`);
    assert.equal(st.importError, true, `deferred import must flag error for: ${deferredCmd}`);
    assert.equal($('command-text').value, deferredCmd, `deferred import must preserve command verbatim: ${deferredCmd}`);
    assert.match(st.importMessage, expectedRe);
    assert.equal($('port-vlpt').value, '14443', 'deferred import must NOT mutate existing form state');
  }

  // 5. Case Family 23 management operations & rep omitted subauth round-trip
  const mgmtRoundTrips = [
    ['agsbx cert status', 'cert', { certAction: 'status' }],
    ['agsbx cert rotate', 'cert', { certAction: 'rotate' }],
    ['agsbx cert rollback', 'cert', { certAction: 'rollback' }],
    ['agsbx list full --redact --format=json', 'list', { listMode: 'full', listRedact: true, listFormat: 'json' }],
    ['agsbx export --format=all --out=/mnt/out --include-storage-secrets', 'export', { exportFormat: 'all', exportOut: '/mnt/out', exportIncludeStorageSecrets: true }],
    ['agsbx check full', 'check', { checkMode: 'full' }],
    ['agsbx doctor full', 'doctor', { doctorMode: 'full' }],
    ['agsbx tune apply net', 'tune', { tuneAction: 'apply', tuneScope: 'net' }],
    ['agsbx tx recover', 'tx', { txAction: 'recover' }],
    ['agsbx upacme', 'upacme', {}],
    ['agsbx clear-deploy', 'clear-deploy', {}],
    ['agsbx schema --json', 'schema', {}],
    ['agsbx version', 'version', {}],
    ['agsbx restore-ip', 'restore-ip', {}],
  ];
  for (const [cmd, expectedOp, expectedVals] of mgmtRoundTrips) {
    $('command-text').value = cmd;
    $('command-text').dispatchEvent({ type: 'input', bubbles: true });
    api.restoreSavedCommand();
    assert.equal(api.getState().importError, false, `round-trip failed for: ${cmd} (${api.getState().importMessage})`);
    assert.equal($('operation').value, expectedOp);
    for (const [k, v] of Object.entries(expectedVals)) {
      const actual = $(k).type === 'checkbox' ? $(k).checked : $(k).value;
      assert.equal(actual, v, `round-trip mismatch for ${cmd} field ${k}`);
    }
    assert.equal(api.getState().lastCommand, cmd, `regenerated command mismatch for: ${cmd}`);
  }

  // rep with omitted subauth restores to tri-state 'inherit' and keeps subauth omitted on regenerate
  const repInheritCmd = `env vlpt=443 sub=y bash <(curl -fsSL ${api.BUILD.dev2Source}) rep`;
  $('command-text').value = repInheritCmd;
  $('command-text').dispatchEvent({ type: 'input', bubbles: true });
  api.restoreSavedCommand();
  assert.equal(api.getState().importError, false, api.getState().importMessage);
  assert.equal($('operation').value, 'rep');
  assert.equal($('subauthInherit').checked, true);
  assert.equal($('subauth').checked, false);
  assert.equal($('subauthInherit').closest('[data-field]').hidden, false);
  assert.equal($('subauth').closest('[data-field]').hidden, true);
  assert.equal(api.getState().lastCommand.includes('subauth='), false, 'rep inherit must keep subauth omitted');

  // 6. Live bilingual switch to EN & zero CJK residue check
  api.resetConfiguration();
  $('ui-language').value = 'en';
  $('ui-language').dispatchEvent({ type: 'change', bubbles: true });
  const cjkRe = /[\u3400-\u9fff]/;
  const walker = document.createTreeWalker(document.documentElement, 4);
  const cjkDomHits = [];
  for (let t = walker.nextNode(); t; t = walker.nextNode()) {
    const p = t.parentElement;
    if (!p || p.closest('script,style,textarea,input,pre,[data-ui-raw]')) continue;
    const s = t.data.trim();
    if (!s || s === '中文' || s === '简体中文') continue;
    if (cjkRe.test(s)) cjkDomHits.push(`${p.tagName}#${p.id}: ${s}`);
  }
  assert.deepEqual(cjkDomHits, [], `untranslated CJK text nodes in EN mode: ${cjkDomHits.join(' | ')}`);

  // Dynamic composed strings must also translate cleanly with zero CJK residue
  for (const composed of [
    'mierurange 的范围覆盖了 vlpt 的 TCP 端口 443。',
    'shyjpt 范围包含常见特征端口：1194（OpenVPN）、1195（OpenVPN） 等共 6 个，建议调整跳跃范围。',
    'mierurange 范围包含常见特征端口：7890（Clash / Mihomo） 等共 6 个，建议调整端口段。',
    '检测到 v2.0.0 首版延后项（subcipher=aead-v2）：CLI 将零副作用退出 6，当前 GUI 不主动生成且禁止静默降级或静默丢弃。已原样保留上方命令文本，未改动表单。',
    `GUI ${api.BUILD.version} / 契约 2.0.0；三位版本格式校验通过；双代通道隔离通过（dev2/install.sh vs main/airgosbx.sh）。\n契约中 GUI 未覆盖的命令：无\n契约中 GUI 未覆盖的关键变量：无\n契约中 GUI 未覆盖的敏感键：无\n首版延后项保护：不主动生成 subcipher=aead-v2、--switch-source、--allow-sni-change，导入时保留原文提示。`,
  ]) {
    const tr = api.translateUiText(composed, 'en');
    assert.equal(cjkRe.test(tr), false, `CJK residue in dynamic EN translation: ${tr}`);
  }
  $('ui-language').value = 'zh';
  $('ui-language').dispatchEvent({ type: 'change', bubbles: true });

  // 7. Boundary Scenario 15 — Live 3-Way Equivalence (GUI vs Direct CLI vs TUI)
  const baseHost = {
    'host.tcp_query_ok': 'yes',
    'host.udp_query_ok': 'yes',
    'host.tcp_in_use': '22:foreign:sshd',
    'host.udp_in_use': '',
    'host.candidate_ports': '29100 29101 29102 29103 29104',
  };

  const scenarios = [
    {
      name: 'S15-A: multi-core direct + WARP + aes-v1 sub + DNS wildcard cert + runtime policies (install)',
      op: 'install',
      renewalPort: 'none',
      hostKv: baseHost,
      prevKv: {},
      setupGui() {
        api.resetConfiguration();
        $('operation').value = 'install';
        $('scriptSource').value = 'dev2';
        $('select-vlpt').checked = true; $('port-vlpt').value = '443';
        $('select-shypt').checked = true; $('port-shypt').value = '18443'; $('shyjpt').value = '20000-20010';
        $('select-mieru').checked = true; $('mierurange').value = '21000-21005'; $('mieruidle').value = '15m';
        $('warpEnabled').checked = true; $('warp').value = 'x4';
        $('certMode').value = 'acme'; $('acmeMethod').value = 'dns';
        $('certym').value = 'sub.example.com'; $('certwild').checked = true; $('CF_Token').value = 'cftoken1234567890';
        $('sub').checked = true; $('subauth').checked = true; $('subcipher').value = 'aes-v1';
        $('subpt').value = '28443'; $('subid').value = 'token123456789012'; $('subpass').value = 'PassSecret12345678';
        $('showlinks').value = 'n'; $('systune').value = 'net';
        api.update();
      },
      cliEnv: {
        vlpt: '443', shypt: '18443', shyjpt: '20000-20010',
        mierurange: '21000-21005', mieruidle: '15m',
        warp: 'x4',
        cert: 'dns', certym: 'sub.example.com', certwild: 'y', CF_Token: 'cftoken1234567890',
        sub: 'y', subauth: 'y', subcipher: 'aes-v1', subpt: '28443', subid: 'token123456789012', subpass: 'PassSecret12345678',
        showlinks: 'n', systune: 'net',
      },
      tuiTokens: [
        'vlpt=443', 'shypt=18443', 'shyjpt=20000-20010',
        'mierurange=21000-21005', 'mieruidle=15m',
        'warp=x4',
        'cert=dns', 'certym=sub.example.com', 'certwild=y', 'CF_Token=cftoken1234567890',
        'sub=y', 'subauth=y', 'subcipher=aes-v1', 'subpt=28443', 'subid=token123456789012', 'subpass=PassSecret12345678',
        'showlinks=n', 'systune=net',
      ],
    },
    {
      name: 'S15-B: rep + CDN + XHTTP Extra + FinalMask + Secondary B1 + omitted subauth + historical CDN subpt reuse',
      op: 'rep',
      renewalPort: 'none',
      hostKv: baseHost,
      prevKv: { 'prev.port.sub_proxy': '2083', 'prev.port.sub_backend': '29104' },
      setupGui() {
        api.resetConfiguration();
        $('operation').value = 'rep';
        $('scriptSource').value = 'dev2';
        $('select-xhpt').checked = true; $('port-xhpt').value = '8443';
        $('xhextra').checked = true; $('xhmode').value = 'packet-up'; $('xh_xpadding').value = '200-400';
        $('enable-xhfm').checked = true;
        document.querySelector('[data-mask-group="xhfm"][data-mask="fragment"]').checked = true;
        $('select-vxpt').checked = true; $('port-vxpt').value = '8080';
        $('cdnEnabled').checked = true; $('cdnym').value = 'cdn.example.com';
        $('secondaryEnabled').checked = true;
        api.addSecondaryGroup(1);
        const grp = api.getState().secondaryGroups.find(g => g.id === 1);
        grp.selection.add('vxpt');
        $('securl1').value = 'ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388';
        $('secuot1').value = 'on';
        $('sub').checked = true; $('subauthInherit').checked = true; $('subpt').value = '';
        api.update();
      },
      cliEnv: {
        xhpt: '8443', xhextra: 'y', xhmode: 'packet-up', xh_xpadding: '200-400', xhfm: 'fragment',
        vxpt: '8080', cdnym: 'cdn.example.com',
        secp1: 'vxpt', securl1: 'ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388', secuot1: 'on',
        sub: 'y',
      },
      tuiTokens: [
        'xhpt=8443', 'xhextra=y', 'xhmode=packet-up', 'xh_xpadding=200-400', 'xhfm=fragment',
        'vxpt=8080', 'cdnym=cdn.example.com',
        'secp1=vxpt', 'securl1=ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.5:8388', 'secuot1=on',
        'sub=y',
      ],
    },
    {
      name: 'S15-C: Fixed Argo + XDNS (domain:port) + XDRIVE local + Naive + ipv=4;6 (install)',
      op: 'install',
      renewalPort: 'none',
      hostKv: baseHost,
      prevKv: {},
      setupGui() {
        api.resetConfiguration();
        $('operation').value = 'install';
        $('scriptSource').value = 'dev2';
        $('select-xvargopt').checked = true; $('port-xvargopt').value = '18080';
        $('argoEnabled').checked = true; $('argo').value = 'xvargopt'; $('argoKind').value = 'fixed';
        $('agn').value = 'argo.example.com'; $('agk').value = 'argotok123456';
        $('select-xdns').checked = true; $('xdnsym').value = 't.example.com'; $('xdnsres').value = 'dns.google:53';
        $('select-xdrive').checked = true; $('xdriveservice').value = 'local'; $('xdrivefolder').value = '/mnt/shared/xdrive';
        $('select-naive').checked = true; $('naive').value = 'naive.example.com'; $('naivesite').value = 'other.example.net';
        $('ipv').value = '4;6';
        api.update();
      },
      cliEnv: {
        xvargopt: '18080', argo: 'xvargopt', agn: 'argo.example.com', agk: 'argotok123456',
        xdns: 'y', xdnsym: 't.example.com', xdnsres: 'dns.google:53',
        xdrive: 'y', xdriveservice: 'local', xdrivefolder: '/mnt/shared/xdrive',
        naive: 'naive.example.com', naivesite: 'other.example.net',
        ipv: '4;6',
      },
      tuiTokens: [
        'xvargopt=18080', 'argo=xvargopt', 'agn=argo.example.com', 'agk=argotok123456',
        'xdns=y', 'xdnsym=t.example.com', 'xdnsres=dns.google:53',
        'xdrive=y', 'xdriveservice=local', 'xdrivefolder=/mnt/shared/xdrive',
        'naive=naive.example.com', 'naivesite=other.example.net',
        "ipv='4;6'",
      ],
    },
  ];

  for (const sc of scenarios) {
    sc.setupGui();
    const errs = api.validateCurrent().filter(i => i.severity === 'error');
    assert.equal(errs.length, 0, `${sc.name}: GUI validation had unexpected errors: ${JSON.stringify(errs)}`);

    const guiCmd = api.getState().lastCommand;
    assert.ok(guiCmd.includes(api.BUILD.dev2Source), `${sc.name}: GUI must emit dev2/install.sh`);
    assert.equal(guiCmd.includes('main/airgosbx.sh'), false, `${sc.name}: GUI must never emit v1 URL`);

    // Verify GUI command round-trips cleanly back into the form
    $('command-text').value = guiCmd;
    $('command-text').dispatchEvent({ type: 'input', bubbles: true });
    api.restoreSavedCommand();
    assert.equal(api.getState().importError, false, `${sc.name}: GUI round-trip failed: ${api.getState().importMessage}`);
    assert.equal(api.getState().lastCommand, guiCmd, `${sc.name}: GUI round-trip command drifted`);

    const parsedGui = parseGuiGeneratedCommand(guiCmd);
    assert.equal(parsedGui.args[0], sc.op, `${sc.name}: parsed GUI op mismatch`);

    const outGui = runBashNormalizeAndPlan('cli', {
      op: sc.op, envMap: parsedGui.envMap, renewalPort: sc.renewalPort, hostKv: sc.hostKv, prevKv: sc.prevKv,
    });
    const outCli = runBashNormalizeAndPlan('cli', {
      op: sc.op, envMap: sc.cliEnv, renewalPort: sc.renewalPort, hostKv: sc.hostKv, prevKv: sc.prevKv,
    });
    const outTui = runBashNormalizeAndPlan('tui', {
      op: sc.op, tuiTokens: sc.tuiTokens, renewalPort: sc.renewalPort, hostKv: sc.hostKv, prevKv: sc.prevKv,
    });

    assert.equal(outGui.spec, outCli.spec, `${sc.name}: SPEC mismatch (GUI vs CLI)`);
    assert.equal(outGui.spec, outTui.spec, `${sc.name}: SPEC mismatch (GUI vs TUI)`);
    assert.equal(outGui.plan, outCli.plan, `${sc.name}: PLAN mismatch (GUI vs CLI)`);
    assert.equal(outGui.plan, outTui.plan, `${sc.name}: PLAN mismatch (GUI vs TUI)`);
    if (sc.name.startsWith('S15-B')) {
      assert.match(outGui.plan, /^port\.sub_proxy=2083$/m, 'S15-B must reuse historical CDN HTTPS port 2083');
      assert.match(outGui.spec, /^sub\.auth_state=inherit$/m, 'S15-B rep must preserve inherit subauth tri-state');
    }
  }

  console.log(`GUI_CASE23_OK (scenarios=${scenarios.length}, mgmt_roundtrips=${mgmtRoundTrips.length}, ui_en_entries=${Object.keys(api.UI_EN_TEXT).length})`);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});

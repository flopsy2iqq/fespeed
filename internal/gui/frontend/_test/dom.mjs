// A small DOM for running the window script under Node.js: the parts of
// Document, Element and CSS selectors that app.js uses, nothing more. It has
// no layout and no events beyond the ones a test dispatches itself.
//
// The directory name starts with "_" so that go:embed (internal/gui/assets.go)
// and "go ./..." both skip it: these files never ship in fespeed.exe.

const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

function decode(s) {
  return s.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (m, n) => {
    if (n[0] === "#") {
      const hex = n[1] === "x" || n[1] === "X";
      return String.fromCodePoint(parseInt(n.slice(hex ? 2 : 1), hex ? 16 : 10));
    }
    return ENTITIES[n.toLowerCase()] ?? m;
  });
}

export class Node {
  constructor(doc) {
    this.ownerDocument = doc;
    this.parentNode = null;
    this.childNodes = [];
  }
  get parentElement() {
    return this.parentNode instanceof Element ? this.parentNode : null;
  }
  remove() {
    if (!this.parentNode) return;
    const sib = this.parentNode.childNodes;
    sib.splice(sib.indexOf(this), 1);
    this.parentNode = null;
  }
}

export class Text extends Node {
  constructor(doc, data) {
    super(doc);
    this.data = String(data);
  }
  get textContent() {
    return this.data;
  }
  set textContent(v) {
    this.data = String(v);
  }
}

class Style {
  setProperty(name, value) {
    this[name] = String(value);
  }
  getPropertyValue(name) {
    return this[name] ?? "";
  }
  removeProperty(name) {
    delete this[name];
  }
}

class ClassList {
  constructor(el) {
    this.el = el;
  }
  #get() {
    return (this.el.getAttribute("class") || "").split(/\s+/).filter(Boolean);
  }
  #set(list) {
    this.el.setAttribute("class", list.join(" "));
  }
  contains(c) {
    return this.#get().includes(c);
  }
  add(...cs) {
    const l = this.#get();
    for (const c of cs) if (!l.includes(c)) l.push(c);
    this.#set(l);
  }
  remove(...cs) {
    this.#set(this.#get().filter((c) => !cs.includes(c)));
  }
  toggle(c, force) {
    const want = force === undefined ? !this.contains(c) : !!force;
    if (want) this.add(c);
    else this.remove(c);
    return want;
  }
  get length() {
    return this.#get().length;
  }
  [Symbol.iterator]() {
    return this.#get()[Symbol.iterator]();
  }
}

const dataAttr = (k) => "data-" + k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());

function makeDataset(el) {
  return new Proxy(
    {},
    {
      get: (_, k) => (typeof k === "string" && el.hasAttribute(dataAttr(k)) ? el.getAttribute(dataAttr(k)) : undefined),
      set: (_, k, v) => {
        el.setAttribute(dataAttr(String(k)), String(v));
        return true;
      },
      has: (_, k) => typeof k === "string" && el.hasAttribute(dataAttr(k)),
      deleteProperty: (_, k) => {
        el.removeAttribute(dataAttr(String(k)));
        return true;
      },
    },
  );
}

// A 2D context that accepts every call and property: the chart draws into it.
function canvasContext() {
  return new Proxy({}, { get: (t, k) => (k in t ? t[k] : () => {}), set: (t, k, v) => ((t[k] = v), true) });
}

// Shared by Document and Element.
const parentMethods = {
  querySelectorAll(sel) {
    const m = compile(sel);
    const out = [];
    walk(this, (e) => {
      if (m(e)) out.push(e);
    });
    return out;
  },
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] ?? null;
  },
  getElementById(id) {
    let found = null;
    walk(this, (e) => {
      if (!found && e.getAttribute("id") === id) found = e;
    });
    return found;
  },
  append(...nodes) {
    for (let n of nodes) {
      if (!(n instanceof Node)) n = new Text(this.ownerDocument, n);
      n.remove();
      n.parentNode = this;
      this.childNodes.push(n);
    }
  },
  appendChild(n) {
    this.append(n);
    return n;
  },
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  },
  removeEventListener(type, fn) {
    const l = this._listeners.get(type) || [];
    const i = l.indexOf(fn);
    if (i >= 0) l.splice(i, 1);
  },
  // dispatchEvent runs listeners and the on<type> property of this node only
  // (no bubbling) and returns what the on<type> handler returned, so a test
  // can await an async handler.
  dispatchEvent(ev) {
    if (!ev.target) ev.target = this;
    ev.currentTarget = this;
    for (const fn of [...(this._listeners.get(ev.type) || [])]) fn.call(this, ev);
    const h = this["on" + ev.type];
    return typeof h === "function" ? h.call(this, ev) : undefined;
  },
};

function walk(root, fn) {
  for (const n of root.childNodes) {
    if (n instanceof Element) {
      fn(n);
      walk(n, fn);
    }
  }
}

export class Element extends Node {
  constructor(doc, tag) {
    super(doc);
    this.localName = tag.toLowerCase();
    this.tagName = this.localName.toUpperCase();
    this._attrs = new Map();
    this._listeners = new Map();
    this.style = new Style();
    this.classList = new ClassList(this);
    this.dataset = makeDataset(this);
  }

  getAttribute(n) {
    n = n.toLowerCase();
    return this._attrs.has(n) ? this._attrs.get(n) : null;
  }
  setAttribute(n, v) {
    this._attrs.set(n.toLowerCase(), String(v));
  }
  hasAttribute(n) {
    return this._attrs.has(n.toLowerCase());
  }
  removeAttribute(n) {
    this._attrs.delete(n.toLowerCase());
  }
  toggleAttribute(n, force) {
    const want = force === undefined ? !this.hasAttribute(n) : !!force;
    if (want) this.setAttribute(n, "");
    else this.removeAttribute(n);
    return want;
  }

  get id() {
    return this.getAttribute("id") || "";
  }
  set id(v) {
    this.setAttribute("id", v);
  }
  get className() {
    return this.getAttribute("class") || "";
  }
  set className(v) {
    this.setAttribute("class", v);
  }
  get title() {
    return this.getAttribute("title") || "";
  }
  set title(v) {
    this.setAttribute("title", v);
  }
  get hidden() {
    return this.hasAttribute("hidden");
  }
  set hidden(v) {
    this.toggleAttribute("hidden", !!v);
  }
  get disabled() {
    return this.hasAttribute("disabled");
  }
  set disabled(v) {
    this.toggleAttribute("disabled", !!v);
  }
  get checked() {
    return this._checked ?? this.hasAttribute("checked");
  }
  set checked(v) {
    this._checked = !!v;
  }
  get selected() {
    return this._selected ?? this.hasAttribute("selected");
  }
  set selected(v) {
    this._selected = !!v;
  }
  get value() {
    if (this.localName === "select") {
      const opts = this.querySelectorAll("option");
      const o = opts.find((x) => x.selected) || opts[0];
      return o ? o.value : "";
    }
    if (this.localName === "option") return this.getAttribute("value") ?? this.textContent;
    return this._value ?? this.getAttribute("value") ?? "";
  }
  // Setting the value of a select selects the option with that value and
  // deselects the others, as in a browser.
  set value(v) {
    if (this.localName === "option") this.setAttribute("value", v);
    else if (this.localName === "select") for (const o of this.querySelectorAll("option")) o.selected = o.value === String(v);
    else this._value = String(v);
  }

  get children() {
    return this.childNodes.filter((n) => n instanceof Element);
  }
  get textContent() {
    return this.childNodes.map((n) => n.textContent).join("");
  }
  set textContent(v) {
    for (const n of this.childNodes) n.parentNode = null;
    this.childNodes = [];
    if (v !== null && v !== undefined && v !== "") this.append(String(v));
  }
  set innerHTML(html) {
    this.textContent = "";
    for (const n of parseFragment(this.ownerDocument, String(html))) this.append(n);
  }

  matches(sel) {
    return compile(sel)(this);
  }
  closest(sel) {
    const m = compile(sel);
    for (let e = this; e; e = e.parentElement) if (m(e)) return e;
    return null;
  }
  focus() {
    this.ownerDocument.activeElement = this;
  }
  blur() {
    if (this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = null;
  }
  getContext() {
    return (this._ctx ??= canvasContext());
  }
  getBoundingClientRect() {
    return { x: 0, y: 0, top: 0, left: 0, right: 400, bottom: 128, width: 400, height: 128 };
  }
}
Object.assign(Element.prototype, parentMethods);

export class Document extends Node {
  constructor() {
    super(null);
    this.ownerDocument = this;
    this._listeners = new Map();
    this.activeElement = null;
  }
  createElement(tag) {
    return new Element(this, tag);
  }
  createTextNode(t) {
    return new Text(this, t);
  }
  get documentElement() {
    return this.childNodes.find((n) => n instanceof Element) ?? null;
  }
  get body() {
    return this.querySelector("body");
  }
}
Object.assign(Document.prototype, parentMethods);

// ---------- HTML ----------

const TOKEN = /<!--[\s\S]*?-->|<![^>]*>|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:\s+[^\s=/>]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>"']+))?)*)\s*(\/?)>|([^<]+)/g;
const ATTR = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+)))?/g;

function parseFragment(doc, html) {
  const root = new Element(doc, "#fragment");
  const stack = [root];
  for (const m of html.matchAll(TOKEN)) {
    const [, close, open, attrs, selfClose, text] = m;
    const top = stack[stack.length - 1];
    if (text !== undefined) {
      top.append(new Text(doc, decode(text)));
    } else if (open) {
      const e = new Element(doc, open);
      for (const a of (attrs || "").matchAll(ATTR)) e.setAttribute(a[1], decode(a[2] ?? a[3] ?? a[4] ?? ""));
      top.append(e);
      if (!VOID.has(e.localName) && !selfClose) stack.push(e);
    } else if (close) {
      const name = close.toLowerCase();
      const i = stack.findLastIndex((e) => e.localName === name);
      if (i > 0) stack.length = i;
    }
  }
  const out = [...root.childNodes];
  for (const n of out) n.parentNode = null;
  root.childNodes = [];
  return out;
}

export function parseHTML(html) {
  const doc = new Document();
  for (const n of parseFragment(doc, html)) {
    n.parentNode = doc;
    doc.childNodes.push(n);
  }
  return doc;
}

// ---------- selectors ----------
// Supported: lists (a, b), descendant and child combinators, tag, *, #id,
// .class and [attr], [attr=v], [attr="v"], [attr='v']. Anything else throws,
// so a test never passes on a selector that silently matched nothing.

const compiled = new Map();

function compile(selector) {
  let m = compiled.get(selector);
  if (!m) {
    const list = splitTop(selector, ",").map((s) => parseComplex(s.trim()));
    m = (el) => list.some((parts) => matchAt(parts, parts.length - 1, el));
    compiled.set(selector, m);
  }
  return m;
}

// splitTop splits s at sep outside brackets and quotes.
function splitTop(s, sep) {
  const out = [];
  let depth = 0, quote = "", start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "[" || c === "(") depth++;
    else if (c === "]" || c === ")") depth--;
    else if (c === sep && depth === 0) {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  }
  out.push(s.slice(start));
  return out;
}

function parseComplex(s) {
  if (!s) throw new Error(`empty selector`);
  const parts = [];
  let i = 0, comb = null;
  while (i < s.length) {
    let ws = false;
    while (i < s.length && /\s/.test(s[i])) {
      i++;
      ws = true;
    }
    if (i >= s.length) break;
    if (s[i] === ">") {
      comb = ">";
      i++;
      continue;
    }
    if (parts.length && !comb && ws) comb = " ";
    const start = i;
    let depth = 0, quote = "";
    for (; i < s.length; i++) {
      const c = s[i];
      if (quote) {
        if (c === quote) quote = "";
      } else if (c === '"' || c === "'") quote = c;
      else if (c === "[") depth++;
      else if (c === "]") depth--;
      else if (depth === 0 && (/\s/.test(c) || c === ">")) break;
    }
    parts.push({ comb: parts.length ? comb || " " : null, test: parseCompound(s.slice(start, i), s) });
    comb = null;
  }
  return parts;
}

function parseCompound(c, whole) {
  const tests = [];
  let i = 0;
  const ident = () => {
    const m = /^[\w-]+/.exec(c.slice(i));
    if (!m) throw new Error(`bad selector ${JSON.stringify(whole)}`);
    i += m[0].length;
    return m[0];
  };
  if (c[0] === "*") i++;
  else if (/[a-zA-Z]/.test(c[0])) {
    const tag = ident().toLowerCase();
    tests.push((e) => e.localName === tag);
  }
  while (i < c.length) {
    const ch = c[i];
    if (ch === "#") {
      i++;
      const v = ident();
      tests.push((e) => e.getAttribute("id") === v);
    } else if (ch === ".") {
      i++;
      const v = ident();
      tests.push((e) => e.classList.contains(v));
    } else if (ch === "[") {
      let end = i + 1, quote = "";
      for (; end < c.length; end++) {
        const q = c[end];
        if (quote) {
          if (q === quote) quote = "";
        } else if (q === '"' || q === "'") quote = q;
        else if (q === "]") break;
      }
      if (end >= c.length) throw new Error(`unclosed attribute selector ${JSON.stringify(whole)}`);
      const inner = c.slice(i + 1, end);
      i = end + 1;
      const m = /^\s*([\w-]+)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"']+)))?\s*$/.exec(inner);
      if (!m) throw new Error(`unsupported attribute selector ${JSON.stringify(whole)}`);
      const name = m[1], val = m[2] ?? m[3] ?? m[4];
      tests.push(val === undefined ? (e) => e.hasAttribute(name) : (e) => e.getAttribute(name) === val);
    } else {
      throw new Error(`unsupported selector ${JSON.stringify(whole)}`);
    }
  }
  return (e) => tests.every((t) => t(e));
}

function matchAt(parts, k, el) {
  if (!parts[k].test(el)) return false;
  if (k === 0) return true;
  if (parts[k].comb === ">") {
    const p = el.parentElement;
    return !!p && matchAt(parts, k - 1, p);
  }
  for (let p = el.parentElement; p; p = p.parentElement) if (matchAt(parts, k - 1, p)) return true;
  return false;
}

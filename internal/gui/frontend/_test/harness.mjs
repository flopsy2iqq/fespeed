// Test harness for the window script: loads app.js against the DOM of
// index.html (dom.mjs), a fake clock and a scripted backend. Run through
// frontend_test.go, or from internal/gui/frontend: node --test _test/*.test.mjs
//
// /wails/runtime.js is redirected to fake-runtime.mjs, so app.js takes the
// same path as in the real window (Call.ByName and Events.On) instead of
// falling back to the demo backend.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { parseHTML } from "./dom.mjs";

const frontend = new URL("../", import.meta.url);

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "/wails/runtime.js") {
      // One runtime module per app.js instance: the query of app.js carries over.
      const q = context.parentURL ? new URL(context.parentURL).search : "";
      return { url: new URL("_test/fake-runtime.mjs" + q, frontend).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

const real = {
  setTimeout: globalThis.setTimeout,
  clearTimeout: globalThis.clearTimeout,
  setInterval: globalThis.setInterval,
  clearInterval: globalThis.clearInterval,
  setImmediate: globalThis.setImmediate,
};

// settle lets every pending promise chain of the page run to its next real
// wait (a timer of the fake clock or an unresolved backend call).
export async function settle() {
  for (let i = 0; i < 20; i++) await new Promise((r) => real.setImmediate(r));
}

async function until(cond, what, ms = 3000) {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => real.setTimeout(r, 2));
  }
}

// Clock is a manual clock for setTimeout and setInterval of the page.
export class Clock {
  constructor() {
    this.now = 0;
    this.timers = new Map();
    this.seq = 0;
    this.setTimeout = (fn, ms, ...args) => this.#add(fn, ms, args, false);
    this.setInterval = (fn, ms, ...args) => this.#add(fn, ms, args, true);
    this.clearTimeout = this.clearInterval = (id) => void this.timers.delete(id);
  }
  #add(fn, ms, args, repeat) {
    const d = Math.max(0, Number(ms) || 0);
    const id = ++this.seq;
    this.timers.set(id, { fn, at: this.now + d, every: Math.max(1, d), args, repeat });
    return id;
  }
  // tick advances the clock, running due timers in order, and settles after each.
  async tick(ms) {
    const end = this.now + ms;
    for (;;) {
      let next = null;
      for (const [id, t] of this.timers) if (t.at <= end && (!next || t.at < next[1].at)) next = [id, t];
      if (!next) break;
      const [id, t] = next;
      this.now = t.at;
      if (t.repeat) t.at += t.every;
      else this.timers.delete(id);
      t.fn(...t.args);
      await settle();
    }
    this.now = end;
    await settle();
  }
}

const clone = (v) => (v === undefined ? null : JSON.parse(JSON.stringify(v)));

// fakeBackend answers commands from handlers (cmd -> fn(args), returning a
// value or a promise; throwing rejects) and records every call.
export function fakeBackend(handlers) {
  const listeners = new Map();
  const calls = [];
  return {
    calls,
    handlers,
    argsOf: (cmd) => calls.filter((c) => c.cmd === cmd).map((c) => c.args),
    call(cmd, args) {
      calls.push({ cmd, args: args === undefined ? undefined : clone(args) });
      const h = handlers[cmd];
      if (!h) return Promise.resolve(null);
      try {
        return Promise.resolve(h(args)).then(clone);
      } catch (e) {
        return Promise.reject(e);
      }
    },
    on(name, fn) {
      if (!listeners.has(name)) listeners.set(name, []);
      listeners.get(name).push(fn);
    },
    emit(name, data) {
      for (const fn of listeners.get(name) || []) fn({ data });
    },
  };
}

export function snapshot(over = {}) {
  return {
    time: "",
    power: { wanted: true, active: true, reason: "" },
    mode: "stable",
    links: [],
    sensitiveLink: "",
    sensitivePin: "",
    sensitiveOther: 0,
    flowsSensitive: 0,
    flowsBulk: 0,
    totalRxBps: 0,
    totalTxBps: 0,
    warnings: [],
    ...over,
  };
}

export const REASON_MISSING = "адаптер не найден";

// sourcesService models the service side of the Sources panel
// (engine.cmdCandidates and engine.cmdSourcesSet): present adapters first,
// configured sources whose adapter is gone at the end; sources.set replaces
// the list and forgets what is not listed. With slow set, sources.candidates
// answers only when the test calls release (the 2 s internet probe).
export function sourcesService({ adapters = [], sources = [] } = {}) {
  const svc = {
    adapters,
    sources: sources.map((s) => ({ ...s })),
    slow: false,
    pending: [],
    release(i = 0) {
      svc.pending.splice(i, 1)[0]();
    },
    releaseAll() {
      while (svc.pending.length) svc.pending.shift()();
    },
  };
  const candidates = (all) => {
    const out = [];
    for (const a of svc.adapters) {
      const s = svc.sources.find((x) => x.guid === a.id);
      if (!s && a.hidden && !all) continue;
      const internet = a.internet !== false;
      out.push({
        info: { id: a.id, alias: a.alias, description: a.description || `${a.alias} adapter`, kind: a.kind || "other", ipv4: a.ipv4 || "192.168.0.2", ssid: a.ssid || "" },
        internet,
        reason: internet ? "" : a.reason || "нет интернета",
        selected: !!s,
        enabled: !!(s && s.enabled),
        primary: !!(s && s.primary),
      });
    }
    for (const s of svc.sources) {
      if (svc.adapters.some((a) => a.id === s.guid)) continue;
      out.push({
        info: { id: s.guid, alias: s.alias || s.guid, description: "", kind: s.kind || "other", ipv4: "", ssid: "" },
        internet: false,
        reason: REASON_MISSING,
        selected: true,
        enabled: !!s.enabled,
        primary: !!s.primary,
      });
    }
    return out;
  };
  const saved = () => svc.sources.map(({ guid, enabled, primary }) => ({ guid, enabled, primary, fingerprint: {} }));
  svc.handlers = {
    "status.get": () => ({ proto: 1, build: "test", power: snapshot().power, mode: "stable", sources: saved(), snapshot: snapshot() }),
    "sources.candidates": (args) => {
      const v = candidates(!!(args && args.all));
      if (!svc.slow) return v;
      return new Promise((r) => svc.pending.push(() => r(v)));
    },
    "sources.set": ({ sources: list }) => {
      if (list.length > 4) throw new Error("источников не может быть больше 4");
      const next = [];
      for (const s of list) {
        const old = svc.sources.find((x) => x.guid === s.guid);
        if (!old && !svc.adapters.some((a) => a.id === s.guid)) throw new Error(`адаптер ${s.guid} не найден`);
        if (next.some((x) => x.guid === s.guid)) throw new Error(`источник ${s.guid} указан дважды`);
        next.push({ ...old, guid: s.guid, enabled: !!s.enabled, primary: !!s.primary && !!s.enabled });
      }
      svc.sources = next;
      return saved();
    },
  };
  return svc;
}

const defaults = () => ({
  "gui.state": () => ({ state: "running", detail: "" }),
  "status.get": () => ({ proto: 1, build: "test", power: snapshot().power, mode: "stable", sources: [], snapshot: snapshot() }),
  "sources.candidates": () => [],
  "apps.list": () => ({ sensitive: [], bulk: [] }),
  "processes.list": () => [],
  "gui.autostart.get": () => ({ on: false }),
});

// installPage puts a fresh document and fake clock in the globals the page
// script uses and returns them.
export function installPage() {
  const doc = parseHTML(readFileSync(new URL("index.html", frontend), "utf8"));
  const clock = new Clock();
  Object.assign(globalThis, {
    document: doc,
    window: globalThis,
    getComputedStyle: () => ({ getPropertyValue: () => "" }),
    ResizeObserver: class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    setInterval: clock.setInterval,
    clearInterval: clock.clearInterval,
  });
  return { doc, clock };
}

export function restoreGlobals() {
  Object.assign(globalThis, {
    setTimeout: real.setTimeout,
    clearTimeout: real.clearTimeout,
    setInterval: real.setInterval,
    clearInterval: real.clearInterval,
  });
}

let instance = 0;

// boot loads a fresh app.js against handlers (merged over defaults) and waits
// until main() has asked for the service state and the status.
export async function boot(handlers = {}) {
  const { doc, clock } = installPage();
  const backend = fakeBackend({ ...defaults(), ...handlers });
  globalThis.__wailsFake = backend;
  instance++;
  await import(new URL(`app.js?instance=${instance}`, frontend).href);
  await until(() => backend.calls.some((c) => c.cmd === "gui.state"), "app.js to start");
  await settle();
  const $ = (id) => doc.getElementById(id);
  return {
    doc,
    clock,
    backend,
    $,
    toastText: () => $("toast").textContent,
    isOpen: (id) => $(id).getAttribute("aria-hidden") === "false",
  };
}

// click acts like a user's click: a disabled control ignores it.
export async function click(el) {
  assert.ok(el, "the element to click exists");
  if (!el.disabled) el.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {} });
  await settle();
}

// change sets properties of a form control (checked, value) and fires change.
export async function change(el, props) {
  assert.ok(el, "the control exists");
  Object.assign(el, props);
  el.dispatchEvent({ type: "change" });
  await settle();
}

export async function key(doc, k) {
  doc.dispatchEvent({ type: "keydown", key: k, preventDefault() {} });
  await settle();
}

export const text = (el) => (el ? el.textContent.replace(/\s+/g, " ").trim() : "");

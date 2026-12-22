import { BraidChart } from "./chart.js";
import { createDemoBackend } from "./demo.js";

// ---------- backend ----------
// In the real app Wails serves /wails/runtime.js and the Go Bridge forwards
// commands to the service. Opened in a plain browser, the page falls back to
// a demo backend with simulated data (used for design reviews).

const BRIDGE = "github.com/flopsy2iqq/fespeed/internal/gui.Bridge.Invoke";

async function createBackend() {
  try {
    const rt = await import("/wails/runtime.js");
    return {
      demo: false,
      call: (cmd, args = {}) => rt.Call.ByName(BRIDGE, cmd, args),
      on: (name, fn) => rt.Events.On(name, (ev) => fn(ev && "data" in ev ? ev.data : ev)),
    };
  } catch {
    return createDemoBackend();
  }
}

// ---------- helpers ----------

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

function fmtRate(bps) {
  const m = (bps || 0) / 1e6;
  if (m >= 1000) return { n: (m / 1000).toFixed(m >= 10000 ? 0 : 1).replace(".", ","), u: "Гбит/с" };
  if (m >= 10) return { n: Math.round(m).toString(), u: "Мбит/с" };
  if (m >= 0.05) return { n: m.toFixed(1).replace(".", ","), u: "Мбит/с" };
  if (bps > 0) return { n: Math.max(1, Math.round(bps / 1e3)).toString(), u: "кбит/с" };
  return { n: "0", u: "Мбит/с" };
}
const rateText = (bps) => {
  const r = fmtRate(bps);
  return `${r.n} ${r.u}`;
};

const KIND_LABEL = { ethernet: "Кабель", mobile: "Телефон", wifi: "Wi-Fi", other: "Сеть" };
const STATE_LABEL = { up: "работает", limited: "ограничен", down: "нет связи", probing: "проверка" };
const KIND_ICON = {
  ethernet: '<path d="M6 4h12v9H6zM9 13v4M15 13v4M12 13v7M9 7v2M12 7v2M15 7v2"/>',
  mobile: '<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>',
  wifi: '<path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a9.5 9.5 0 0 1 13 0M8.6 16a5 5 0 0 1 6.8 0"/><circle cx="12" cy="19.2" r="1"/>',
  other: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.5 2.5 3.5 5.5 3.5 8.5s-1 6-3.5 8.5c-2.5-2.5-3.5-5.5-3.5-8.5s1-6 3.5-8.5"/>',
};

// The service takes at most this many sources (model.MaxSources).
const MAX_SOURCES = 4;
// Candidate reason of a configured source whose adapter is absent
// (engine reasonAdapterMissing).
const REASON_MISSING = "адаптер не найден";

const PAUSE_TEXT = {
  off: "Выключено",
  forwarding: "Приостановлено: включена раздача интернета (хот-спот или ICS)",
  loop: "Приостановлено: трафик пошёл по кругу",
  "other-vpn": "Приостановлено: работает другой VPN",
  "all-down": "Приостановлено: нет связи ни через один источник",
  "crash-loop": "Приостановлено: служба падала несколько раз подряд",
  "no-sources": "Выберите источники интернета",
  starting: "Запуск",
  error: "Ошибка запуска",
  "driver-broken": "Драйвер Wintun повреждён",
};

// Lane colours: one per kind; a second source of the same kind gets the spare colour.
function laneColors(links) {
  const styles = getComputedStyle(document.documentElement);
  const pick = (name) => styles.getPropertyValue(name).trim();
  const used = new Set();
  const out = new Map();
  for (const l of links) {
    let c = `--lane-${l.kind in KIND_LABEL ? l.kind : "other"}`;
    if (used.has(c)) c = ["--lane-other", "--lane-wifi", "--lane-mobile", "--lane-ethernet"].find((x) => !used.has(x)) || c;
    used.add(c);
    out.set(l.id, { varName: c, value: pick(c) });
  }
  return out;
}

function laneTitle(l) {
  const kind = KIND_LABEL[l.kind] || KIND_LABEL.other;
  if (l.kind === "wifi" && l.ssid) return `${kind} ${l.ssid}`;
  return kind;
}

// ---------- state ----------

const state = {
  api: null,
  snap: null,
  sources: [],
  colors: new Map(),
  service: "connecting",
  serviceDetail: "",
  busy: false, // a Sources panel action is being applied
  wifiTarget: null,
  showAll: false,
  cands: [],
  candGen: 0, // number of the latest sources.candidates request
  candError: "", // why the last candidate request failed
  candLoading: false, // the first candidate list is on its way
  needForget: false, // a fifth source was refused: point at the forget buttons
  firstRun: false, // gui.install succeeded: preselect sources once the service is up
  restarting: false, // gui.start from the crash-loop warning is running
  retrying: false, // power.set from "Повторить" is on its way
  pinBusy: false, // sensitive.set is on its way
  pinOptions: "", // the options of the sensitive-link choice on screen, as JSON
};

let chart;

// ---------- rendering ----------

function renderSnapshot(s) {
  state.snap = s;
  const links = (s.links || []).filter((l) => l.enabled);
  state.colors = laneColors(links);

  // Power button and status line.
  const power = $("power");
  const active = s.power && s.power.active;
  const wanted = s.power && s.power.wanted;
  power.dataset.state = active ? "on" : wanted ? "paused" : "off";
  power.setAttribute("aria-pressed", wanted ? "true" : "false");

  const up = links.filter((l) => l.state === 1).length;
  const limited = links.filter((l) => l.state === 2).length;
  let text, tone;
  if (!wanted) {
    text = PAUSE_TEXT.off;
    tone = "";
  } else if (!active) {
    text = PAUSE_TEXT[s.power.reason] || "Приостановлено";
    if (s.power.detail) text += `: ${s.power.detail}`;
    tone = "warn";
  } else if (up >= 2) {
    text = `Объединено, источников: ${up}`;
    tone = "ok";
  } else if (up === 1) {
    text = links.length > 1 ? "Работает один источник" : "Работает через один источник";
    tone = links.length > 1 ? "warn" : "ok";
  } else if (limited > 0) {
    text = "Связь ограничена";
    tone = "warn";
  } else {
    text = "Нет связи";
    tone = "bad";
  }
  $("status").textContent = text;
  $("status").dataset.tone = tone;

  const total = fmtRate(s.totalRxBps);
  $("total").textContent = total.n;
  document.querySelector(".total .unit").textContent = total.u;
  $("sub").textContent = `приём ${rateText(s.totalRxBps)}, отдача ${rateText(s.totalTxBps)}`;

  // Chart.
  chart.push(links.map((l) => ({ id: l.id, color: state.colors.get(l.id).value, bps: l.rxBps + l.txBps })));
  $("scale-max").textContent = rateText(chart.scaleMax());

  // Mode.
  for (const b of document.querySelectorAll(".mode button")) {
    b.setAttribute("aria-checked", b.dataset.mode === s.mode ? "true" : "false");
  }

  renderLanes(s.links || []);
  renderWarnings(s.warnings || [], s.power);
  renderSensitivePin(s);
  renderFooter(s);
}

function renderFooter(s) {
  const links = s.links || [];
  const pin = s.sensitivePin ? links.find((l) => sameLink(l.id, s.sensitivePin)) : null;
  const sens = s.sensitiveLink ? links.find((l) => sameLink(l.id, s.sensitiveLink)) : null;
  // The service uses a pinned source only while it can carry traffic; the
  // footer names the source the calls really take.
  let foot;
  if (pin && sens && sameLink(pin.id, sens.id)) foot = `Игры и звонки: «${laneTitle(pin)}» (выбрано вручную)`;
  else if (pin && sens) foot = `Игры и звонки идут через «${laneTitle(sens)}»: выбранный «${laneTitle(pin)}» недоступен`;
  else if (pin) foot = `Игры и звонки: выбранный «${laneTitle(pin)}» недоступен`;
  else if (sens) foot = `Игры и звонки идут через «${laneTitle(sens)}»`;
  else foot = "Игры и звонки: источник выбирается";
  if (s.sensitiveOther > 0) foot += `, ещё ${s.sensitiveOther} на другом`;
  $("sensitive").textContent = foot;
  $("flow-count").textContent = String((s.flowsSensitive || 0) + (s.flowsBulk || 0));
}

// renderSensitivePin shows the source that games, calls and messengers use:
// automatic, or one of the enabled sources (a pinned source that has been
// switched off stays listed, so the choice still shows it). The options are
// rebuilt only when they change, so an open drop-down survives the stats that
// arrive every second; while sensitive.set is on its way the user's choice
// stays on screen.
function renderSensitivePin(s) {
  const sel = $("sensitive-link");
  const pin = s.sensitivePin || "";
  const opts = [["", "Автоматически (самый стабильный)"]];
  for (const l of s.links || []) {
    if (!l.enabled && !sameLink(l.id, pin)) continue;
    opts.push([l.id, `${laneTitle(l)}: ${l.alias}` + (l.enabled ? "" : " (выключен)")]);
  }
  const key = JSON.stringify(opts);
  if (key !== state.pinOptions) {
    state.pinOptions = key;
    const keep = sel.value;
    sel.textContent = "";
    for (const [value, label] of opts) {
      const o = el("option", "", label);
      o.value = value;
      sel.append(o);
    }
    sel.value = keep;
  }
  if (state.pinBusy) return;
  const want = (opts.find(([v]) => sameLink(v, pin)) || opts[0])[0];
  if (sel.value !== want) sel.value = want;
}

// setSensitivePin pins games, calls and messengers to a source ("" means
// automatic). A refused choice goes back to what the service has.
async function setSensitivePin(guid) {
  const sel = $("sensitive-link");
  state.pinBusy = true;
  sel.disabled = true;
  try {
    await state.api.call("sensitive.set", { guid });
    // The service has the new pin and uses it at once when the source can
    // carry traffic (an unpin keeps the current source); the stats that
    // confirm it are up to a second away.
    if (state.snap) {
      state.snap.sensitivePin = guid;
      if (guid) state.snap.sensitiveLink = guid;
    }
  } catch (e) {
    toast(errText(e));
  } finally {
    state.pinBusy = false;
    sel.disabled = false;
    if (state.snap) {
      renderSensitivePin(state.snap);
      renderFooter(state.snap);
    }
  }
}

function renderLanes(all) {
  const box = $("lanes");
  box.textContent = "";
  if (all.length === 0) {
    const e = el("div", "empty");
    e.append(el("p", "", "Источники ещё не выбраны."));
    const b = el("button", "text-btn", "Выбрать источники");
    b.onclick = openSources;
    e.append(b);
    box.append(e);
    return;
  }
  for (const l of all) {
    const row = el("div", "lane");
    const st = !l.present ? "down" : !l.enabled ? "probing" : (STATE_KEY[l.state] || "probing");
    row.dataset.state = st;
    const color = state.colors.get(l.id);
    row.style.setProperty("--lane", color ? `var(${color.varName})` : "var(--idle)");

    row.append(el("span", "lane-stripe"));
    const name = el("div", "lane-name");
    name.append(el("span", "what", laneTitle(l)));
    if (l.primary) name.append(el("span", "primary", "основной"));
    row.append(name);
    const r = fmtRate(l.rxBps + l.txBps);
    const sp = el("div", "lane-speed", r.n);
    sp.append(el("small", "", r.u));
    row.append(sp);

    let meta;
    if (!l.present) meta = `${l.description || l.alias}: адаптер не найден`;
    else if (!l.enabled) meta = `${l.alias}: выключен`;
    else {
      const parts = [l.alias];
      if (l.srttMs > 0) parts.push(`пинг ${Math.round(l.srttMs)} мс`);
      if (l.lossPct > 0.05) parts.push(`потери ${l.lossPct.toFixed(1).replace(".", ",")}%`);
      if (l.flaps1h > 0) parts.push(`падений за час: ${l.flaps1h}`);
      if (l.suspect) parts.push("проверяется");
      meta = parts.join(", ");
    }
    row.append(el("div", "lane-meta", meta));
    const stText = !l.present ? "не найден" : !l.enabled ? "выключен" : STATE_LABEL[st] || "";
    row.append(el("div", "lane-state", stText));
    box.append(row);
  }
}

const STATE_KEY = { 0: "probing", 1: "up", 2: "limited", 3: "down" };

const BAD_WARNINGS = new Set(["dns-unprotected", "loop", "driver-broken"]);

const TEXT_CRASH_LOOP = "Служба несколько раз упала подряд, перехват выключен до перезапуска.";

// Pauses after a failed start. Each has a box with "Повторить": the wait for
// the next attempt can be long, and with a broken driver there is none. The
// text is for a pause that came without a warning of its own.
const RETRY_TEXT = {
  "driver-broken": "Драйвер Wintun повреждён: Windows не может его установить. fespeed прекратил попытки.",
  error: "fespeed попробует снова сам. Пауза между попытками растёт до получаса.",
};

function renderWarnings(list, power) {
  const box = $("warnings");
  box.textContent = "";
  const all = [...list];
  // The crash-loop pause lasts until the service restarts, and only this
  // warning offers the restart, so it is never missing in that pause.
  if (power && power.reason === "crash-loop" && !all.some((w) => w.code === "crash-loop")) {
    all.push({ code: "crash-loop", text: TEXT_CRASH_LOOP });
  }
  const failed = power && RETRY_TEXT[power.reason] ? power.reason : "";
  if (failed && !all.some((w) => w.code === failed)) all.push({ code: failed, text: RETRY_TEXT[failed] });
  for (const w of all) {
    const d = el("div", "warn" + (BAD_WARNINGS.has(w.code) ? " bad" : ""));
    d.append(el("p", "", w.text));
    if (w.code === "equal-metrics") {
      const b = el("button", "text-btn", "Исправить");
      b.onclick = () => metrics("fix");
      d.append(b);
    }
    if (w.code === "source-missing") {
      const b = el("button", "text-btn", "Источники");
      b.onclick = openSources;
      d.append(b);
    }
    if (w.code === "crash-loop") {
      const b = el("button", "text-btn", "Перезапустить службу");
      b.disabled = state.restarting;
      b.onclick = restartService;
      d.append(b);
    }
    if (failed && w.code === failed) {
      const b = el("button", "text-btn", "Повторить");
      b.disabled = state.retrying;
      b.onclick = retryStart;
      d.append(b);
    }
    box.append(d);
  }
}

// retryStart asks the service for a new attempt now. Power is on already; the
// service takes a repeated power.set as "try again".
async function retryStart() {
  if (state.retrying) return;
  state.retrying = true;
  const again = () => state.snap && renderWarnings(state.snap.warnings || [], state.snap.power);
  again();
  try {
    await state.api.call("power.set", { on: true });
  } catch (e) {
    toast(errText(e));
  } finally {
    state.retrying = false;
    again();
  }
}

// restartService restarts the service through UAC (fespeed.exe start stops a
// running service first). An orderly stop clears the crash-loop breaker.
async function restartService() {
  if (state.restarting) return;
  state.restarting = true;
  const again = () => state.snap && renderWarnings(state.snap.warnings || [], state.snap.power);
  again();
  try {
    await state.api.call("gui.start");
  } catch (e) {
    toast(errText(e));
  } finally {
    state.restarting = false;
    again();
  }
}

// ---------- sheets ----------

function openSheet(id) {
  const s = $(id);
  s.setAttribute("aria-hidden", "false");
  const f = s.querySelector("button, input, select");
  if (f) f.focus({ preventScroll: true });
}
function closeSheet(id) {
  $(id).setAttribute("aria-hidden", "true");
}
function topSheet() {
  const open = [...document.querySelectorAll(".sheet[aria-hidden='false']")];
  return open[open.length - 1];
}
const isOpen = (id) => $(id).getAttribute("aria-hidden") === "false";

// leaveSheet closes a sheet the way the user does (Готово, Назад, Escape).
function leaveSheet(id) {
  if (id === "sheet-wifi") closeWifi();
  else closeSheet(id);
}

async function openSources() {
  state.needForget = false;
  openSheet("sheet-sources");
  await refreshCandidates();
}

// refreshCandidates reloads the Sources panel. The service re-probes the
// adapters when its 15 s cache has expired, which takes up to 2.5 s, so
// answers can arrive out of order: only the latest request is shown.
async function refreshCandidates() {
  const gen = ++state.candGen;
  if (state.cands.length === 0) {
    state.candError = "";
    state.candLoading = true;
    renderCandidates();
  }
  let cands = [];
  let err = "";
  try {
    cands = (await state.api.call("sources.candidates", { all: state.showAll })) || [];
  } catch (e) {
    err = errText(e);
  }
  if (gen !== state.candGen) return;
  state.cands = cands;
  state.candError = err;
  state.candLoading = false;
  renderCandidates();
}

const capitalize = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

function renderCandidates() {
  const box = $("cands");
  box.textContent = "";
  box.setAttribute("aria-busy", state.busy ? "true" : "false");
  if (!state.cands || state.cands.length === 0) {
    if (state.candError) {
      box.append(el("p", "empty bad", `Список адаптеров недоступен. ${capitalize(state.candError)}`));
    } else if (state.candLoading || state.busy) {
      box.append(el("p", "empty", "Проверяем адаптеры и интернет через них."));
    } else {
      box.append(el("p", "empty", "Подключённых сетевых адаптеров не найдено. Подключите кабель, телефон по USB или Wi-Fi-адаптер."));
    }
    return;
  }
  const colors = laneColors(state.cands.map((c) => ({ id: c.info.id, kind: c.info.kind })));
  for (const c of state.cands) {
    const i = c.info;
    const row = el("div", "cand");
    row.dataset.usable = c.internet ? "true" : "false";
    row.style.setProperty("--lane", `var(${colors.get(i.id).varName})`);
    const kind = el("span", "kind");
    kind.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${KIND_ICON[i.kind] || KIND_ICON.other}</svg>`;
    row.append(kind);
    row.append(el("div", "title", `${KIND_LABEL[i.kind] || "Сеть"}: ${i.alias}`));

    const ctrls = el("div", "ctrls");
    if (i.kind === "wifi") {
      const net = el("button", "pill-btn", "Сеть");
      net.onclick = () => openWifi(i);
      ctrls.append(net);
    }
    const prim = el("button", "pill-btn", "Основной");
    prim.setAttribute("aria-pressed", c.primary ? "true" : "false");
    prim.disabled = !c.enabled || state.busy;
    prim.title = "Через основной источник идут локальная сеть и имена роутера";
    prim.onclick = () => applySources(i.id, { primary: true });
    ctrls.append(prim);
    const sw = el("button", "switch");
    sw.setAttribute("role", "switch");
    sw.setAttribute("aria-checked", c.enabled ? "true" : "false");
    sw.setAttribute("aria-label", `Использовать ${i.alias}`);
    sw.disabled = state.busy;
    sw.onclick = () => applySources(i.id, { enabled: !c.enabled });
    ctrls.append(sw);
    // A remembered source stays in the configuration until it is forgotten;
    // switched off or with its adapter gone, it can be.
    if (c.selected && (!c.enabled || c.reason === REASON_MISSING)) {
      const x = el("button", "icon-btn forget" + (state.needForget ? " attention" : ""));
      x.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7l10 10M17 7 7 17"/></svg>';
      x.setAttribute("aria-label", `Забыть ${i.alias}`);
      x.title = "Забыть источник";
      x.disabled = state.busy;
      x.onclick = () => applySources(i.id, { remove: true });
      ctrls.append(x);
    }
    row.append(ctrls);

    const bits = [];
    if (i.ssid) bits.push(`сеть ${i.ssid}`);
    if (i.ipv4 && i.ipv4 !== "invalid IP") bits.push(i.ipv4);
    bits.push(i.description);
    const det = el("div", "detail" + (c.internet ? "" : " bad"), c.internet ? bits.join(", ") : c.reason || "нет интернета");
    row.append(det);
    box.append(row);
  }
}

// applySources applies one change of the panel: {enabled}, {primary: true}
// or {remove: true}. The service keeps every listed source (disabled ones
// stay remembered) and forgets sources that are not listed, so send the
// configured ones plus the one being changed, minus a removed one.
//
// One action at a time: until it is applied the controls are disabled and
// further clicks are dropped, not queued, because their change was computed
// from the list on screen, which is about to change.
async function applySources(id, change) {
  if (state.busy) return;
  const list = state.cands
    .filter((c) => c.selected || c.info.id === id)
    .map((c) => ({ guid: c.info.id, enabled: c.enabled, primary: c.primary }));
  const it = list.find((x) => x.guid === id);
  if (!it) return;
  if (change.remove) list.splice(list.indexOf(it), 1);
  if ("enabled" in change) {
    it.enabled = change.enabled;
    if (!it.enabled) it.primary = false;
  }
  if (change.primary) {
    for (const x of list) x.primary = x.guid === id;
    it.enabled = true;
  }
  // sources.set refuses more than MAX_SOURCES. A disabled source whose
  // adapter is gone gives way to a new one; any other has to be forgotten by
  // the user, never silently.
  const dropped = [];
  for (const c of state.cands) {
    if (list.length <= MAX_SOURCES) break;
    if (c.info.id === id || !c.selected || c.enabled || c.reason !== REASON_MISSING) continue;
    list.splice(list.findIndex((x) => x.guid === c.info.id), 1);
    dropped.push(c.info.alias);
  }
  if (list.length > MAX_SOURCES) {
    state.needForget = true;
    renderCandidates();
    toast(`Не больше ${MAX_SOURCES} источников: забудьте ненужный`);
    return;
  }
  if (!list.some((x) => x.primary && x.enabled)) {
    const first = list.find((x) => x.enabled);
    if (first) first.primary = true;
  }

  state.needForget = false;
  state.busy = true;
  renderCandidates();
  try {
    try {
      const saved = await state.api.call("sources.set", { sources: list });
      if (dropped.length) toast(`Забыты выключенные источники, адаптеров которых нет: ${dropped.join(", ")}`);
      // Show the stored configuration at once; the refresh below re-probes
      // the adapters and can take seconds.
      if (Array.isArray(saved)) {
        mergeSaved(saved);
        renderCandidates();
      }
    } catch (e) {
      toast(errText(e));
    }
    await refreshCandidates();
  } finally {
    state.busy = false;
    renderCandidates();
  }
}

const sameLink = (a, b) => String(a || "").replace(/[{}]/g, "").toUpperCase() === String(b || "").replace(/[{}]/g, "").toUpperCase();

// mergeSaved puts the configuration returned by sources.set into the
// candidate list: selected, enabled and primary per adapter; an absent
// adapter that is no longer configured has no row.
function mergeSaved(saved) {
  state.cands = state.cands
    .map((c) => {
      const s = saved.find((x) => sameLink(x.guid, c.info.id));
      return { ...c, selected: !!s, enabled: !!(s && s.enabled), primary: !!(s && s.enabled && s.primary) };
    })
    .filter((c) => c.selected || c.reason !== REASON_MISSING);
}

// firstRunSources opens the Sources panel after the first install with every
// candidate that has internet preselected and Ethernet, when there is one, as
// primary (spec 8). An existing configuration (a reinstall) is kept.
async function firstRunSources() {
  state.busy = true;
  state.candLoading = true;
  openSheet("sheet-sources");
  renderCandidates();
  try {
    const st = await state.api.call("status.get");
    if (!st || !Array.isArray(st.sources) || st.sources.length === 0) {
      const cands = (await state.api.call("sources.candidates", { all: false })) || [];
      const pick = preselect(cands);
      if (pick.length > 0) {
        const primary = pick.find((c) => c.info.kind === "ethernet") || pick[0];
        await state.api.call("sources.set", {
          sources: pick.map((c) => ({ guid: c.info.id, enabled: true, primary: c === primary })),
        });
      }
    }
  } catch (e) {
    toast(errText(e));
  } finally {
    state.busy = false;
  }
  await refreshCandidates();
}

// preselect returns the candidates with internet, at most MAX_SOURCES of them
// in panel order, Ethernet always among them.
function preselect(cands) {
  if (cands.some((c) => c.selected)) return [];
  const usable = cands.filter((c) => c.internet);
  const eth = usable.find((c) => c.info.kind === "ethernet");
  const keep = new Set(eth ? [eth] : []);
  for (const c of usable) if (keep.size < MAX_SOURCES) keep.add(c);
  return usable.filter((c) => keep.has(c));
}

function maybeFirstRun() {
  if (!state.firstRun || state.service !== "running") return;
  state.firstRun = false;
  firstRunSources();
}

async function openWifi(info) {
  state.wifiTarget = info;
  $("wifi-title").textContent = `Wi-Fi: ${info.alias}`;
  $("wifi-hint").textContent = info.ssid ? `Сейчас подключено к «${info.ssid}».` : "Адаптер не подключён к сети.";
  openSheet("sheet-wifi");
  await refreshWifi();
}

// closeWifi goes back to the Sources panel, which may show the adapter's
// old network: connecting changes its SSID, address and internet.
function closeWifi() {
  closeSheet("sheet-wifi");
  if (isOpen("sheet-sources")) refreshCandidates();
}

async function refreshWifi() {
  const box = $("nets");
  box.textContent = "";
  box.append(el("p", "hint", "Поиск сетей"));
  let nets = [];
  try {
    nets = await state.api.call("wifi.networks", { guid: state.wifiTarget.id });
  } catch (e) {
    box.textContent = "";
    box.append(el("p", "hint", errText(e)));
    return;
  }
  box.textContent = "";
  const now = (nets || []).find((n) => n.connected);
  $("wifi-hint").textContent = !now
    ? "Адаптер не подключён к сети."
    : now.ssid
      ? `Сейчас подключено к «${now.ssid}».`
      : "Сейчас подключено к скрытой сети.";
  if (!nets || nets.length === 0) {
    box.append(el("p", "hint", "Сетей не видно."));
    return;
  }
  for (const n of nets) {
    const row = el("div", "net");
    const bars = el("span", "bars");
    for (let k = 1; k <= 4; k++) {
      const b = el("i", n.signalPct >= k * 22 ? "on" : "");
      b.style.height = `${k * 4}px`;
      bars.append(b);
    }
    row.append(bars);
    const name = el("div", "ssid", n.ssid || "Скрытая сеть");
    name.append(el("small", "", n.connected ? "подключено" : n.hasProfile ? "сохранена" : n.secure ? "защищена, не сохранена" : "открытая, не сохранена"));
    row.append(name);
    if (n.connected) {
      row.append(el("span", "hint", "сейчас"));
    } else if (n.hasProfile) {
      const b = el("button", "pill-btn", "Подключить");
      b.onclick = async () => {
        b.disabled = true;
        try {
          await state.api.call("wifi.connect", { guid: state.wifiTarget.id, profile: n.profileName });
          toast(`Подключаемся к «${n.ssid}»`);
          // WlanConnect returns before the adapter is associated.
          setTimeout(() => {
            refreshWifi();
            if (isOpen("sheet-sources")) refreshCandidates();
          }, 2500);
        } catch (e) {
          toast(errText(e));
          b.disabled = false;
        }
      };
      row.append(b);
    } else {
      const b = el("button", "pill-btn", "В Windows");
      b.title = "Пароль вводится в окне Windows";
      b.onclick = () => state.api.call("gui.openWifiSettings");
      row.append(b);
    }
    box.append(row);
  }
}

async function openSettings() {
  openSheet("sheet-settings");
  try {
    const a = await state.api.call("gui.autostart.get");
    $("autostart").checked = !!(a && a.on);
  } catch {}
  await refreshApps();
  // Running programs are suggestions; any file name can be typed (spec 8).
  try {
    const procs = await state.api.call("processes.list");
    const list = $("proc-list");
    list.textContent = "";
    for (const exe of new Set((procs || []).map((p) => p.exe).filter(Boolean))) {
      const o = el("option");
      o.value = exe;
      list.append(o);
    }
  } catch {}
}

async function refreshApps() {
  let apps = { sensitive: [], bulk: [] };
  try {
    apps = (await state.api.call("apps.list")) || apps;
  } catch {}
  for (const [list, id] of [["sensitive", "apps-sensitive"], ["bulk", "apps-bulk"]]) {
    const box = $(id);
    box.textContent = "";
    for (const exe of apps[list] || []) {
      const chip = el("span", "app-chip", exe);
      const x = el("button", "", "×");
      x.setAttribute("aria-label", `Убрать ${exe}`);
      x.onclick = async () => {
        await state.api.call("apps.remove", { list, exe }).catch((e) => toast(errText(e)));
        refreshApps();
      };
      chip.append(x);
      box.append(chip);
    }
  }
}

async function addApp(list) {
  const input = $("proc-input");
  const exe = input.value.trim();
  if (!exe.toLowerCase().endsWith(".exe")) {
    toast("Введите имя файла программы, например game.exe");
    return;
  }
  try {
    await state.api.call("apps.add", { list, exe });
    input.value = "";
  } catch (e) {
    toast(errText(e));
  }
  refreshApps();
}

async function metrics(action) {
  try {
    await state.api.call("gui.metrics", { action });
    toast(action === "fix" ? "Метрики исправлены" : "Метрики возвращены");
  } catch (e) {
    toast(errText(e));
  }
}

let flowsTimer = 0;
async function openFlows() {
  openSheet("sheet-flows");
  await refreshFlows();
  clearInterval(flowsTimer);
  flowsTimer = setInterval(() => {
    if ($("sheet-flows").getAttribute("aria-hidden") === "true") return clearInterval(flowsTimer);
    refreshFlows();
  }, 2000);
}

async function refreshFlows() {
  let flows = [];
  try {
    flows = (await state.api.call("flows.list")) || [];
  } catch (e) {
    toast(errText(e));
  }
  const box = $("flows");
  box.textContent = "";
  if (flows.length === 0) {
    box.append(el("p", "hint", "Соединений пока нет."));
    return;
  }
  const links = (state.snap && state.snap.links) || [];
  for (const f of flows.slice(0, 300)) {
    const row = el("div", "flow");
    const c = state.colors.get(f.link);
    row.style.setProperty("--lane", c ? `var(${c.varName})` : "var(--idle)");
    row.append(el("span", "lane-stripe"));
    row.append(el("div", "host", f.host || f.dst));
    row.append(el("div", "rate", rateText(f.rxBps)));
    const l = links.find((x) => x.id === f.link);
    const who = [f.process, f.proto.toUpperCase(), l ? laneTitle(l) : ""].filter(Boolean).join(", ");
    row.append(el("div", "who", who));
    row.append(el("div", "cls", CLASS_LABEL[f.class] || f.class));
    box.append(row);
  }
}
const CLASS_LABEL = { sensitive: "игра или звонок", bulk: "загрузка", p2p: "p2p", local: "локальная сеть", dns: "dns" };

// ---------- service overlay ----------

const SERVICE_VIEW = {
  connecting: { title: "Подключение к службе", text: "Секунду.", action: null },
  "not-installed": {
    title: "Установим службу fespeed",
    text: "Служба работает с сетью от имени системы и запускается вместе с Windows. Windows один раз попросит подтверждение администратора.",
    action: { label: "Установить", cmd: "gui.install" },
  },
  // START_PENDING, and the first 10 s of STOPPED, when the detail is
  // "служба перезапускается" (spec 8).
  starting: {
    title: "Служба запускается",
    text: "Обычный интернет при этом работает. Секунду.",
    action: null,
    titleFromDetail: true,
  },
  stopped: {
    title: "Служба перезапускается",
    text: "Обычный интернет при этом работает. Если служба не поднимется сама, запустите её.",
    action: { label: "Запустить службу", cmd: "gui.start" },
  },
  unresponsive: {
    title: "Служба не отвечает",
    text: "Обычный интернет при этом работает. Перезапуск попросит подтверждение администратора.",
    action: { label: "Перезапустить службу", cmd: "gui.start" },
  },
  mismatch: {
    title: "Нужно обновить службу",
    text: "Окно новее службы. Обновление займёт несколько секунд и попросит подтверждение администратора.",
    action: { label: "Обновить службу", cmd: "gui.install" },
  },
  // The service is newer than this window: another fespeed.exe updated it,
  // and installing from here would put the old version back.
  outdated: {
    title: "Служба обновлена",
    text: "Это окно от прежней версии fespeed. Закройте его и откройте fespeed снова.",
    action: { label: "Закрыть окно", cmd: "gui.quit" },
  },
};

function renderService(st) {
  const prev = state.service;
  state.service = st.state;
  state.serviceDetail = st.detail || "";
  // An error belongs to the state whose button failed; a new detail alone
  // keeps it.
  if (st.state !== prev) $("overlay-error").textContent = "";
  const ov = $("overlay");
  // The overlay starts below the title bar, which stays usable for moving,
  // minimising and hiding the frameless window. The buttons there that need
  // the service go away, and so does every sheet they opened.
  const up = st.state === "running";
  $("btn-sources").hidden = !up;
  $("btn-settings").hidden = !up;
  if (up) {
    ov.setAttribute("aria-hidden", "true");
    maybeFirstRun();
    return;
  }
  for (const s of document.querySelectorAll(".sheet[aria-hidden='false']")) closeSheet(s.id);
  const v = SERVICE_VIEW[st.state] || SERVICE_VIEW.connecting;
  ov.setAttribute("aria-hidden", "false");
  $("overlay-title").textContent =
    v.titleFromDetail && st.detail ? st.detail[0].toUpperCase() + st.detail.slice(1) : v.title;
  $("overlay-text").textContent = v.text;
  const btn = $("overlay-action");
  btn.hidden = !v.action;
  if (v.action) {
    btn.textContent = v.action.label;
    btn.onclick = async () => {
      btn.disabled = true;
      $("overlay-error").textContent = "";
      try {
        await state.api.call(v.action.cmd);
        // First install: the Sources panel opens with a preselection as
        // soon as the service answers (spec 8), not on a timer.
        if (st.state === "not-installed") {
          state.firstRun = true;
          maybeFirstRun();
        }
      } catch (e) {
        $("overlay-error").textContent = errText(e);
      } finally {
        btn.disabled = false;
      }
    };
  }
}

// ---------- misc ----------

let toastTimer = 0;
function toast(text) {
  const t = $("toast");
  t.textContent = text;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 3200);
}

function errText(e) {
  if (!e) return "Ошибка";
  if (typeof e === "string") return e;
  const m = e.message || e.Message || String(e);
  try {
    const j = JSON.parse(m);
    if (j && j.message) return j.message;
  } catch {}
  return m;
}

// ---------- wiring ----------

async function main() {
  state.api = await createBackend();
  chart = new BraidChart($("chart"));

  $("btn-sources").onclick = openSources;
  $("btn-settings").onclick = openSettings;
  $("btn-flows").onclick = openFlows;
  $("btn-min").onclick = () => state.api.call("gui.minimize");
  $("btn-close").onclick = () => state.api.call("gui.hide");
  $("show-all").onchange = (e) => {
    state.showAll = e.target.checked;
    refreshCandidates();
  };
  $("wifi-rescan").onclick = refreshWifi;
  $("wifi-settings").onclick = () => state.api.call("gui.openWifiSettings");
  // The box shows what the Run key holds: on failure it goes back to what the
  // registry says. "on" is taken before the call, since a fast second click
  // may already have changed the box.
  $("autostart").onchange = async (e) => {
    const box = e.target;
    const on = box.checked;
    box.disabled = true;
    try {
      await state.api.call("gui.autostart.set", { on });
    } catch (err) {
      toast(errText(err));
      try {
        const a = await state.api.call("gui.autostart.get");
        box.checked = !!(a && a.on);
      } catch {
        box.checked = !on;
      }
    } finally {
      box.disabled = false;
    }
  };
  $("sensitive-link").onchange = (e) => setSensitivePin(e.target.value);
  $("add-sensitive").onclick = () => addApp("sensitive");
  $("add-bulk").onclick = () => addApp("bulk");
  $("metrics-fix").onclick = () => metrics("fix");
  $("metrics-restore").onclick = () => metrics("restore");

  for (const b of document.querySelectorAll("[data-close], [data-back]")) b.onclick = () => leaveSheet(b.closest(".sheet").id);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      const s = topSheet();
      if (s) leaveSheet(s.id);
    }
  });

  $("power").onclick = async () => {
    const wanted = state.snap && state.snap.power && state.snap.power.wanted;
    $("power").disabled = true;
    $("power").dataset.state = "busy";
    try {
      await state.api.call("power.set", { on: !wanted });
    } catch (e) {
      toast(errText(e));
    } finally {
      $("power").disabled = false;
    }
  };
  for (const b of document.querySelectorAll(".mode button")) {
    b.onclick = () => state.api.call("mode.set", { mode: b.dataset.mode }).catch((e) => toast(errText(e)));
  }

  state.api.on("fespeed:stats", (s) => renderSnapshot(s));
  state.api.on("fespeed:service", (st) => renderService(st));
  state.api.on("fespeed:toast", (t) => toast(t));

  try {
    renderService(await state.api.call("gui.state"));
    const st = await state.api.call("status.get");
    state.sources = st.sources || [];
    renderSnapshot(st.snapshot);
  } catch {}
}

main();

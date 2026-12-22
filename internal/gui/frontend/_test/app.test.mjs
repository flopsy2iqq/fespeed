// Behaviour of the window script (app.js) against a scripted service.

import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { boot, change, click, installPage, key, restoreGlobals, settle, snapshot, sourcesService, text } from "./harness.mjs";

afterEach(restoreGlobals);

const guid = (n) => `{0000000${n}-0000-0000-0000-00000000000${n}}`;
const [G1, G2, G3, G4, G5, G6] = [1, 2, 3, 4, 5, 6].map(guid);

// sw returns the "use this adapter" switch of the row for alias.
const sw = (p, alias) => p.doc.querySelector(`[aria-label="Использовать ${alias}"]`);
const forget = (p, alias) => p.doc.querySelector(`[aria-label="Забыть ${alias}"]`);
const buttonByText = (root, label) => root.querySelectorAll("button").find((b) => text(b) === label);
const lastSet = (p) => p.backend.argsOf("sources.set").at(-1);

// link is one source of a snapshot (model.LinkStats).
const link = (id, kind, alias, over = {}) => ({
  id, alias, description: `${alias} adapter`, kind, ssid: "", ipv4: "", gateway: "",
  present: true, enabled: true, primary: false, state: 1, stateName: "", suspect: false,
  rxBps: 0, txBps: 0, srttMs: 0, jitterMs: 0, lossPct: 0, flaps1h: 0, capRxBps: 0, capTxBps: 0, flows: 0, ipv6Blocked: false,
  ...over,
});

describe("harness", () => {
  test("app.js starts against the scripted service", async () => {
    const p = await boot();
    assert.equal(text(p.$("status")), "Нет связи");
    assert.equal(p.isOpen("overlay"), false);
  });
});

describe("Sources panel: forgetting a source", () => {
  test("a disabled source can be forgotten: it is left out of sources.set", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Ethernet", kind: "ethernet" },
        { id: G2, alias: "Phone A", kind: "mobile" },
      ],
      sources: [
        { guid: G1, enabled: true, primary: true },
        { guid: G2, enabled: false, primary: false },
      ],
    });
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    assert.equal(forget(p, "Ethernet"), null, "an enabled source whose adapter is present has no forget button");
    await click(forget(p, "Phone A"));
    assert.deepEqual(lastSet(p), { sources: [{ guid: G1, enabled: true, primary: true }] });
    assert.deepEqual(svc.sources.map((s) => s.guid), [G1]);
    assert.equal(forget(p, "Phone A"), null, "a forgotten source is no longer selected");
    assert.equal(sw(p, "Phone A").getAttribute("aria-checked"), "false");
  });

  test("a source whose adapter is gone can be forgotten; primary moves to an enabled source", async () => {
    const svc = sourcesService({
      adapters: [{ id: G3, alias: "Phone C", kind: "mobile" }],
      sources: [
        { guid: G1, enabled: true, primary: true, alias: "Phone A", kind: "mobile" },
        { guid: G3, enabled: true, primary: false },
      ],
    });
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    assert.ok(sw(p, "Phone A"), "the missing source has a row");
    await click(forget(p, "Phone A"));
    assert.deepEqual(lastSet(p), { sources: [{ guid: G3, enabled: true, primary: true }] });
    assert.equal(sw(p, "Phone A"), null, "the row of a forgotten absent adapter goes away");
  });

  test("turning on a fifth source is refused in the window, pointing at the forget buttons", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Ethernet", kind: "ethernet" },
        { id: G2, alias: "Phone A", kind: "mobile" },
        { id: G3, alias: "Dongle B", kind: "wifi" },
        { id: G4, alias: "Phone C", kind: "mobile" },
        { id: G5, alias: "USB modem", kind: "mobile" },
      ],
      sources: [
        { guid: G1, enabled: true, primary: true },
        { guid: G2, enabled: false, primary: false },
        { guid: G3, enabled: false, primary: false },
        { guid: G4, enabled: true, primary: false },
      ],
    });
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    await click(sw(p, "USB modem"));
    assert.equal(p.backend.argsOf("sources.set").length, 0, "no request that the service would refuse");
    assert.match(p.toastText(), /Не больше 4 источников/);
    for (const alias of ["Phone A", "Dongle B"]) {
      assert.ok(forget(p, alias).classList.contains("attention"), `the forget button of ${alias} is highlighted`);
    }
  });

  test("a disabled source whose adapter is gone makes room for a new one, and the window says so", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Ethernet", kind: "ethernet" },
        { id: G3, alias: "Dongle B", kind: "wifi" },
        { id: G4, alias: "Phone C", kind: "mobile" },
        { id: G5, alias: "USB modem", kind: "mobile" },
      ],
      sources: [
        { guid: G1, enabled: true, primary: true },
        { guid: G2, enabled: false, primary: false, alias: "Phone A", kind: "mobile" },
        { guid: G3, enabled: false, primary: false },
        { guid: G4, enabled: true, primary: false },
      ],
    });
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    await click(sw(p, "USB modem"));
    const set = lastSet(p);
    assert.ok(set, "sources.set was sent");
    assert.equal(set.sources.length, 4);
    assert.ok(!set.sources.some((s) => s.guid === G2), "the absent disabled source was dropped");
    assert.ok(set.sources.some((s) => s.guid === G5 && s.enabled), "the new source is on");
    assert.ok(set.sources.some((s) => s.guid === G3), "a present disabled source is kept");
    assert.match(p.toastText(), /Phone A/);
    assert.equal(sw(p, "USB modem").getAttribute("aria-checked"), "true");
  });

  test("the demo backend forgets sources left out of sources.set", async () => {
    installPage(); // the demo's stats timer runs on the fake clock
    const { createDemoBackend } = await import(new URL("../demo.js", import.meta.url).href);
    const api = createDemoBackend();
    const before = await api.call("sources.candidates", { all: false });
    const eth = before.find((c) => c.info.kind === "ethernet");
    const phone = before.find((c) => c.info.kind === "mobile");
    assert.ok(eth.selected && phone.selected);
    const saved = await api.call("sources.set", { sources: [{ guid: eth.info.id, enabled: true, primary: true }] });
    assert.deepEqual(saved.map((s) => s.guid), [eth.info.id]);
    const after = await api.call("sources.candidates", { all: false });
    assert.deepEqual(after.filter((c) => c.selected).map((c) => c.info.id), [eth.info.id]);
    assert.ok(after.some((c) => c.info.id === phone.info.id && !c.selected), "the forgotten phone is still a candidate");
    await assert.rejects(api.call("sources.set", { sources: before.concat(before).map((c) => ({ guid: c.info.id, enabled: true, primary: false })) }));
  });
});

describe("Sources panel: changes in flight", () => {
  const twoAdapters = () =>
    sourcesService({
      adapters: [
        { id: G1, alias: "Ethernet", kind: "ethernet" },
        { id: G2, alias: "Phone", kind: "mobile" },
      ],
    });

  test("a second switch pressed while the first change applies does not undo the first", async () => {
    const svc = twoAdapters();
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    svc.slow = true; // the candidate refresh after sources.set re-probes for ~2 s
    await click(sw(p, "Ethernet"));
    await click(sw(p, "Phone"));
    svc.releaseAll();
    await settle();
    for (const a of p.backend.argsOf("sources.set")) {
      assert.ok(a.sources.some((s) => s.guid === G1 && s.enabled), `sources.set keeps Ethernet: ${JSON.stringify(a)}`);
    }
    assert.ok(svc.sources.some((s) => s.guid === G1 && s.enabled), "Ethernet stays configured");
  });

  test("the switches are disabled until the change has been applied", async () => {
    const svc = twoAdapters();
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    svc.slow = true;
    await click(sw(p, "Ethernet"));
    assert.ok(sw(p, "Ethernet").disabled && sw(p, "Phone").disabled, "switches are disabled while applying");
    svc.releaseAll();
    await settle();
    assert.ok(!sw(p, "Ethernet").disabled && !sw(p, "Phone").disabled, "switches are enabled again");
  });

  test("the panel shows the saved selection as soon as sources.set answers", async () => {
    const svc = twoAdapters();
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    svc.slow = true;
    await click(sw(p, "Ethernet"));
    assert.equal(sw(p, "Ethernet").getAttribute("aria-checked"), "true", "shown before the slow refresh ends");
    svc.releaseAll();
    await settle();
    assert.equal(sw(p, "Ethernet").getAttribute("aria-checked"), "true");
  });

  test("an older candidate list that arrives late does not replace a newer one", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Ethernet", kind: "ethernet" },
        { id: G2, alias: "Radmin VPN", kind: "other", hidden: true, internet: false, reason: "это VPN" },
      ],
    });
    svc.slow = true;
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources")); // asks without hidden adapters
    await change(p.$("show-all"), { checked: true }); // asks again, with them
    svc.release(1); // the newer answer first
    await settle();
    svc.release(0); // then the older one
    await settle();
    assert.ok(sw(p, "Radmin VPN"), "the list asked for last stays on screen");
  });

  test("a failed sources.set re-enables the panel", async () => {
    const svc = twoAdapters();
    svc.handlers["sources.set"] = () => {
      throw new Error("Служба fespeed не ответила вовремя.");
    };
    const p = await boot(svc.handlers);
    await click(p.$("btn-sources"));
    await click(sw(p, "Ethernet"));
    assert.match(p.toastText(), /не ответила вовремя/);
    assert.equal(sw(p, "Ethernet").disabled, false);
    await click(sw(p, "Phone"));
    assert.equal(p.backend.argsOf("sources.set").length, 2, "the next action goes through");
  });
});

describe("service overlay", () => {
  test("while the overlay is up, only the window buttons stay in the title bar and sheets close", async () => {
    const p = await boot();
    await click(p.$("btn-sources"));
    assert.ok(p.isOpen("sheet-sources"));
    p.backend.emit("fespeed:service", { state: "stopped", detail: "" });
    await settle();
    assert.ok(p.isOpen("overlay"));
    assert.equal(p.$("btn-sources").hidden, true);
    assert.equal(p.$("btn-settings").hidden, true);
    assert.equal(p.$("btn-min").hidden, false);
    assert.equal(p.$("btn-close").hidden, false);
    assert.equal(p.isOpen("sheet-sources"), false, "an open sheet is closed");
    p.backend.emit("fespeed:service", { state: "running", detail: "" });
    await settle();
    assert.equal(p.isOpen("overlay"), false);
    assert.equal(p.$("btn-sources").hidden, false);
    assert.equal(p.$("btn-settings").hidden, false);
  });

  test("the service buttons start hidden while the service is not up", async () => {
    const p = await boot({ "gui.state": () => ({ state: "connecting", detail: "" }) });
    assert.ok(p.isOpen("overlay"));
    assert.equal(p.$("btn-sources").hidden, true);
    assert.equal(p.$("btn-settings").hidden, true);
  });

  test("an old error goes away when the service state changes, not when only the detail does", async () => {
    const p = await boot({
      "gui.state": () => ({ state: "not-installed", detail: "" }),
      "gui.install": () => {
        throw new Error("Действие отменено: пользователь не подтвердил запуск.");
      },
    });
    await click(p.$("overlay-action"));
    assert.match(text(p.$("overlay-error")), /Действие отменено/);
    p.backend.emit("fespeed:service", { state: "not-installed", detail: "другая подробность" });
    await settle();
    assert.match(text(p.$("overlay-error")), /Действие отменено/, "kept while the state is the same");
    p.backend.emit("fespeed:service", { state: "stopped", detail: "" });
    await settle();
    assert.equal(text(p.$("overlay-error")), "");
  });
});

describe("first launch", () => {
  const install = (svc, extra = {}) => ({
    ...svc.handlers,
    "gui.state": () => ({ state: "not-installed", detail: "" }),
    "gui.install": () => ({}),
    ...extra,
  });
  const comeUp = async (p) => {
    p.backend.emit("fespeed:service", { state: "starting", detail: "" });
    await settle();
    p.backend.emit("fespeed:service", { state: "running", detail: "" });
    await settle();
  };

  test("after installing, the panel opens with internet candidates preselected and Ethernet primary", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Phone 1", kind: "mobile" },
        { id: G2, alias: "Phone 2", kind: "mobile" },
        { id: G3, alias: "Wi-Fi", kind: "wifi" },
        { id: G4, alias: "Phone 3", kind: "mobile" },
        { id: G5, alias: "Ethernet", kind: "ethernet" },
        { id: G6, alias: "Phone 4", kind: "mobile", internet: false, reason: "нет подключения" },
      ],
    });
    const p = await boot(install(svc));
    await click(p.$("overlay-action"));
    assert.equal(p.backend.argsOf("gui.install").length, 1);
    await p.clock.tick(5000);
    assert.equal(p.backend.argsOf("sources.candidates").length, 0, "nothing is asked before the service is up");
    assert.equal(p.isOpen("sheet-sources"), false);
    await comeUp(p);
    const sets = p.backend.argsOf("sources.set");
    assert.equal(sets.length, 1, "one preselection");
    assert.deepEqual(
      sets[0].sources,
      [G1, G2, G3, G5].map((g) => ({ guid: g, enabled: true, primary: g === G5 })),
      "at most 4, Ethernet included and primary, adapters without internet left out",
    );
    assert.ok(p.isOpen("sheet-sources"));
    assert.equal(sw(p, "Ethernet").getAttribute("aria-checked"), "true");
    await comeUp(p);
    assert.equal(p.backend.argsOf("sources.set").length, 1, "only once");
  });

  test("without Ethernet the first candidate with internet is primary", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Wi-Fi", kind: "wifi", internet: false, reason: "нет подключения" },
        { id: G2, alias: "Phone", kind: "mobile" },
      ],
    });
    const p = await boot(install(svc));
    await click(p.$("overlay-action"));
    await comeUp(p);
    assert.deepEqual(lastSet(p), { sources: [{ guid: G2, enabled: true, primary: true }] });
  });

  test("a configuration that already exists is kept", async () => {
    const svc = sourcesService({
      adapters: [
        { id: G1, alias: "Ethernet", kind: "ethernet" },
        { id: G2, alias: "Phone", kind: "mobile" },
      ],
      sources: [{ guid: G2, enabled: true, primary: true }],
    });
    const p = await boot(install(svc));
    await click(p.$("overlay-action"));
    await comeUp(p);
    assert.equal(p.backend.argsOf("sources.set").length, 0);
    assert.ok(p.isOpen("sheet-sources"));
  });

  test("when the adapter list fails, the panel still opens and says why", async () => {
    const svc = sourcesService({ adapters: [{ id: G1, alias: "Ethernet", kind: "ethernet" }] });
    const p = await boot(
      install(svc, {
        "sources.candidates": () => {
          throw new Error("Нет связи со службой fespeed.");
        },
      }),
    );
    await click(p.$("overlay-action"));
    await comeUp(p);
    assert.ok(p.isOpen("sheet-sources"));
    const t = text(p.$("cands"));
    assert.match(t, /Нет связи со службой fespeed/);
    assert.doesNotMatch(t, /не найдено/);
  });

  test("updating the service does not preselect anything", async () => {
    const svc = sourcesService({ adapters: [{ id: G1, alias: "Ethernet", kind: "ethernet" }] });
    const p = await boot({ ...svc.handlers, "gui.state": () => ({ state: "mismatch", detail: "" }), "gui.install": () => ({}) });
    await click(p.$("overlay-action"));
    await comeUp(p);
    assert.equal(p.backend.argsOf("sources.set").length, 0);
    assert.equal(p.isOpen("sheet-sources"), false);
  });
});

describe("Sources panel errors", () => {
  test("the panel says the list is unavailable instead of 'no adapters' when it cannot be loaded", async () => {
    const p = await boot({
      "sources.candidates": () => {
        throw new Error("Нет связи со службой fespeed.");
      },
    });
    await click(p.$("btn-sources"));
    const t = text(p.$("cands"));
    assert.match(t, /Нет связи со службой fespeed/);
    assert.doesNotMatch(t, /не найдено/);
  });
});

describe("crash loop", () => {
  const crashLoop = (warnings) =>
    snapshot({
      power: { wanted: true, active: false, reason: "crash-loop" },
      warnings,
    });

  test("the crash-loop warning offers to restart the service", async () => {
    const p = await boot({ "gui.start": () => ({}) });
    p.backend.emit("fespeed:stats", crashLoop([{ code: "crash-loop", text: "Служба несколько раз упала подряд, перехват выключен до перезапуска." }]));
    await settle();
    const b = buttonByText(p.$("warnings"), "Перезапустить службу");
    assert.ok(b, "a restart button");
    await click(b);
    assert.equal(p.backend.argsOf("gui.start").length, 1);
  });

  test("a crash-loop pause without the warning still offers the restart", async () => {
    const p = await boot({ "gui.start": () => ({}) });
    p.backend.emit("fespeed:stats", crashLoop([]));
    await settle();
    assert.ok(buttonByText(p.$("warnings"), "Перезапустить службу"));
  });

  test("a refused restart is reported and can be tried again", async () => {
    const p = await boot({
      "gui.start": () => {
        throw new Error("Действие отменено.");
      },
    });
    p.backend.emit("fespeed:stats", crashLoop([{ code: "crash-loop", text: "x" }]));
    await settle();
    await click(buttonByText(p.$("warnings"), "Перезапустить службу"));
    assert.match(p.toastText(), /Действие отменено/);
    p.backend.emit("fespeed:stats", crashLoop([{ code: "crash-loop", text: "x" }]));
    await settle();
    assert.equal(buttonByText(p.$("warnings"), "Перезапустить службу").disabled, false);
  });
});

describe("failed start", () => {
  const paused = (reason, detail, warnings = []) =>
    snapshot({ power: { wanted: true, active: false, reason, detail }, warnings });

  test("a broken driver is named and can be tried again", async () => {
    const p = await boot({ "power.set": () => null });
    p.backend.emit("fespeed:stats", paused("driver-broken", "", [{ code: "driver-broken", text: "Драйвер Wintun повреждён: x" }]));
    await settle();
    assert.equal(text(p.$("status")), "Драйвер Wintun повреждён");
    await click(buttonByText(p.$("warnings"), "Повторить"));
    // Power is on already; asking for it again is the retry.
    assert.deepEqual(p.backend.argsOf("power.set"), [{ on: true }]);
  });

  test("the button is there even when the warning is missing", async () => {
    for (const reason of ["driver-broken", "error"]) {
      const p = await boot({ "power.set": () => null });
      p.backend.emit("fespeed:stats", paused(reason, "x"));
      await settle();
      assert.ok(buttonByText(p.$("warnings"), "Повторить"), reason);
    }
  });

  test("a refused retry is reported", async () => {
    const p = await boot({
      "power.set": () => {
        throw new Error("Нет связи со службой fespeed.");
      },
    });
    p.backend.emit("fespeed:stats", paused("error", "x"));
    await settle();
    await click(buttonByText(p.$("warnings"), "Повторить"));
    assert.match(p.toastText(), /Нет связи со службой fespeed/);
  });

  test("other pauses offer no retry", async () => {
    const p = await boot({});
    p.backend.emit("fespeed:stats", paused("other-vpn", "WARP"));
    await settle();
    assert.ok(!buttonByText(p.$("warnings"), "Повторить"));
  });
});

describe("Wi-Fi sheet", () => {
  const wifiService = () => {
    const adapter = { id: G1, alias: "Wi-Fi 2", kind: "wifi", ssid: "", internet: false, reason: "нет подключения" };
    const svc = sourcesService({ adapters: [adapter] });
    let connected = false;
    svc.handlers["wifi.networks"] = () => [
      { ssid: "Home", signalPct: 70, secure: true, hasProfile: true, profileName: "Home", connected },
    ];
    svc.handlers["wifi.connect"] = () => {
      // Windows associates a moment after WlanConnect returns.
      setTimeout(() => {
        connected = true;
        adapter.ssid = "Home";
        adapter.internet = true;
        adapter.reason = "";
      }, 1000);
      return {};
    };
    return svc;
  };
  const openWifi = async (p) => {
    await click(p.$("btn-sources"));
    await click(buttonByText(p.$("cands"), "Сеть"));
    assert.ok(p.isOpen("sheet-wifi"));
  };

  test("after connecting, the hint and the Sources list catch up", async () => {
    const svc = wifiService();
    const p = await boot(svc.handlers);
    await openWifi(p);
    assert.equal(text(p.$("wifi-hint")), "Адаптер не подключён к сети.");
    await click(buttonByText(p.$("nets"), "Подключить"));
    await p.clock.tick(2500);
    assert.equal(text(p.$("wifi-hint")), "Сейчас подключено к «Home».");
    assert.match(text(p.$("cands")), /сеть Home/, "the Sources row shows the new network");
  });

  test("going back from the Wi-Fi sheet refreshes the Sources list", async () => {
    const svc = wifiService();
    const p = await boot(svc.handlers);
    await openWifi(p);
    let asked = p.backend.argsOf("sources.candidates").length;
    await click(p.doc.querySelector("[data-back]"));
    assert.equal(p.isOpen("sheet-wifi"), false);
    assert.equal(p.backend.argsOf("sources.candidates").length, asked + 1, "Назад refreshes");
    await click(buttonByText(p.$("cands"), "Сеть"));
    asked = p.backend.argsOf("sources.candidates").length;
    await key(p.doc, "Escape");
    assert.equal(p.isOpen("sheet-wifi"), false);
    assert.ok(p.isOpen("sheet-sources"), "Escape closes only the top sheet");
    assert.equal(p.backend.argsOf("sources.candidates").length, asked + 1, "Escape refreshes");
  });
});

describe("settings", () => {
  test("a failed autostart change puts the checkbox back to what the registry says", async () => {
    const p = await boot({
      "gui.autostart.get": () => ({ on: false }),
      "gui.autostart.set": () => {
        throw new Error("Не удалось записать автозапуск: отказано в доступе");
      },
    });
    await click(p.$("btn-settings"));
    assert.equal(p.$("autostart").checked, false);
    await change(p.$("autostart"), { checked: true });
    assert.deepEqual(p.backend.argsOf("gui.autostart.set"), [{ on: true }]);
    assert.equal(p.$("autostart").checked, false);
    assert.equal(p.$("autostart").disabled, false);
    assert.match(p.toastText(), /Не удалось записать автозапуск/);
  });

  test("when the registry cannot be read either, the checkbox returns to its old value", async () => {
    let reads = 0;
    const p = await boot({
      "gui.autostart.get": () => {
        if (reads++ > 0) throw new Error("Не удалось прочитать автозапуск");
        return { on: true };
      },
      "gui.autostart.set": () => {
        throw new Error("Не удалось записать автозапуск");
      },
    });
    await click(p.$("btn-settings"));
    assert.equal(p.$("autostart").checked, true);
    await change(p.$("autostart"), { checked: false });
    assert.equal(p.$("autostart").checked, true);
  });

  test("a program can be added by typing its file name, not only from running ones", async () => {
    const p = await boot({
      "processes.list": () => [
        { pid: 1, exe: "chrome.exe" },
        { pid: 2, exe: "chrome.exe" },
        { pid: 3, exe: "steam.exe" },
      ],
      "apps.add": () => ({}),
    });
    await click(p.$("btn-settings"));
    const input = p.$("proc-input");
    assert.ok(input && input.localName === "input", "a text input");
    assert.equal(input.getAttribute("list"), "proc-list");
    assert.deepEqual(p.$("proc-list").querySelectorAll("option").map((o) => o.value), ["chrome.exe", "steam.exe"], "running programs are offered");
    input.value = "  cs2.exe ";
    await click(p.$("add-sensitive"));
    assert.deepEqual(p.backend.argsOf("apps.add"), [{ list: "sensitive", exe: "cs2.exe" }]);
    assert.equal(input.value, "", "cleared after adding");
  });

  test("a name that is not an exe file is refused, and a failed add keeps the text", async () => {
    let fail = false;
    const p = await boot({
      "apps.add": () => {
        if (fail) throw new Error("нужно имя файла программы, без пути");
        return {};
      },
    });
    await click(p.$("btn-settings"));
    const input = p.$("proc-input");
    input.value = "notepad";
    await click(p.$("add-bulk"));
    assert.equal(p.backend.argsOf("apps.add").length, 0);
    assert.match(p.toastText(), /имя файла программы/);
    fail = true;
    input.value = "game.exe";
    await click(p.$("add-bulk"));
    assert.equal(input.value, "game.exe");
  });
});

describe("stable source for games, calls and messengers", () => {
  const links = () => [
    link(G1, "ethernet", "Ethernet", { primary: true }),
    link(G2, "mobile", "Phone"),
    link(G3, "wifi", "Dongle", { enabled: false, ssid: "Home" }),
  ];
  const pinned = (pin) => snapshot({ links: links(), sensitiveLink: pin || G1, sensitivePin: pin });
  const bootWith = (pin = "", handlers = {}) =>
    boot({
      "status.get": () => ({ proto: 2, build: "test", power: snapshot().power, mode: "stable", sources: [], snapshot: pinned(pin) }),
      ...handlers,
    });
  const choice = (p) => p.$("sensitive-link");
  const options = (p) => choice(p).querySelectorAll("option").map((o) => [o.value, text(o)]);

  test("the choice offers automatic plus every enabled source, named like the lanes", async () => {
    const p = await bootWith();
    await click(p.$("btn-settings"));
    assert.equal(text(p.doc.querySelector('label[for="sensitive-link"]')), "Игры, звонки и мессенджеры через");
    assert.deepEqual(
      options(p),
      [
        ["", "Автоматически (самый стабильный)"],
        [G1, "Кабель: Ethernet"],
        [G2, "Телефон: Phone"],
      ],
      "a switched-off source is not offered",
    );
    assert.equal(choice(p).value, "");
    assert.ok(
      p.$("sheet-settings").querySelectorAll("h3").some((h) => text(h) === "Игры, звонки и мессенджеры"),
      "the apps list is named after what it holds",
    );
  });

  test("choosing a source pins it with sensitive.set; automatic sends an empty GUID", async () => {
    const p = await bootWith("", { "sensitive.set": () => ({}) });
    await click(p.$("btn-settings"));
    await change(choice(p), { value: G2 });
    await change(choice(p), { value: "" });
    assert.deepEqual(p.backend.argsOf("sensitive.set"), [{ guid: G2 }, { guid: "" }]);
  });

  test("the choice follows the pin of the snapshot", async () => {
    const p = await bootWith(G2);
    assert.equal(choice(p).value, G2);
    p.backend.emit("fespeed:stats", pinned(""));
    await settle();
    assert.equal(choice(p).value, "");
  });

  test("stats that arrive while sensitive.set is on its way do not undo the choice", async () => {
    let answer;
    const p = await bootWith("", { "sensitive.set": () => new Promise((r) => (answer = r)) });
    await change(choice(p), { value: G2 });
    assert.equal(choice(p).disabled, true, "disabled while applying");
    p.backend.emit("fespeed:stats", pinned(""));
    await settle();
    assert.equal(choice(p).value, G2);
    answer({});
    await settle();
    assert.equal(choice(p).disabled, false);
    assert.equal(choice(p).value, G2, "kept until the next stats confirm it");
    assert.equal(text(p.$("sensitive")), "Игры и звонки: «Телефон» (выбрано вручную)");
  });

  test("a refused choice is reported and goes back to what the service has", async () => {
    const p = await bootWith(G1, {
      "sensitive.set": () => {
        throw new Error("источник не настроен");
      },
    });
    await change(choice(p), { value: G2 });
    assert.match(p.toastText(), /источник не настроен/);
    assert.equal(choice(p).value, G1);
    assert.equal(choice(p).disabled, false);
  });

  test("a pinned source that is switched off is still shown as the choice", async () => {
    const p = await bootWith(G3);
    assert.equal(choice(p).value, G3);
    assert.deepEqual(options(p).at(-1), [G3, "Wi-Fi Home: Dongle (выключен)"]);
  });
});

describe("footer", () => {
  const two = () => [link(G1, "ethernet", "Ethernet"), link(G2, "mobile", "Phone")];

  test("a pinned source is named as chosen by hand", async () => {
    const p = await boot();
    p.backend.emit("fespeed:stats", snapshot({ links: two(), sensitiveLink: G2, sensitivePin: G2 }));
    await settle();
    assert.equal(text(p.$("sensitive")), "Игры и звонки: «Телефон» (выбрано вручную)");
  });

  test("a pinned source that is not in use is not named as the one carrying the calls", async () => {
    const p = await boot();
    const links = [link(G1, "ethernet", "Ethernet", { state: 3 }), link(G2, "mobile", "Phone")]; // the cable is Down
    p.backend.emit("fespeed:stats", snapshot({ links, sensitiveLink: G2, sensitivePin: G1, sensitiveOther: 1 }));
    await settle();
    assert.equal(text(p.$("sensitive")), "Игры и звонки идут через «Телефон»: выбранный «Кабель» недоступен, ещё 1 на другом");
  });

  test("without a pin the footer names the source picked automatically", async () => {
    const p = await boot();
    p.backend.emit("fespeed:stats", snapshot({ links: two(), sensitiveLink: G1, sensitivePin: "" }));
    await settle();
    assert.equal(text(p.$("sensitive")), "Игры и звонки идут через «Кабель»");
  });
});

describe("lanes", () => {
  test("a source that went down in the last hour says how many times", async () => {
    const p = await boot();
    p.backend.emit(
      "fespeed:stats",
      snapshot({ links: [link(G1, "ethernet", "Ethernet", { srttMs: 12, flaps1h: 3 }), link(G2, "mobile", "Phone")] }),
    );
    await settle();
    assert.deepEqual(p.doc.querySelectorAll(".lane-meta").map(text), ["Ethernet, пинг 12 мс, падений за час: 3", "Phone"]);
  });
});

describe("demo backend", () => {
  const demo = async () => {
    installPage(); // the demo's stats timer runs on the fake clock
    const { createDemoBackend } = await import(new URL("../demo.js", import.meta.url).href);
    return createDemoBackend();
  };
  const snap = async (api) => (await api.call("status.get")).snapshot;

  test("messengers are in the stable list from the start", async () => {
    const apps = await (await demo()).call("apps.list");
    for (const exe of ["discord.exe", "telegram.exe"]) assert.ok(apps.sensitive.includes(exe), exe);
  });

  test("sensitive.set pins a configured source and an empty GUID unpins it", async () => {
    const api = await demo();
    assert.equal((await snap(api)).sensitivePin, "");
    const phone = (await snap(api)).links.find((l) => l.kind === "mobile");
    await api.call("sensitive.set", { guid: phone.id });
    const s = await snap(api);
    assert.equal(s.sensitivePin, phone.id);
    assert.equal(s.sensitiveLink, phone.id, "games and calls go through the pinned source");
    await api.call("sensitive.set", { guid: "" });
    assert.equal((await snap(api)).sensitivePin, "");
    await assert.rejects(api.call("sensitive.set", { guid: "{FFFFFFFF-0000-0000-0000-000000000000}" }));
  });

  test("forgetting the pinned source goes back to automatic", async () => {
    const api = await demo();
    const { links } = await snap(api);
    const eth = links.find((l) => l.kind === "ethernet");
    const phone = links.find((l) => l.kind === "mobile");
    await api.call("sensitive.set", { guid: phone.id });
    await api.call("sources.set", { sources: [{ guid: eth.id, enabled: true, primary: true }] });
    assert.equal((await snap(api)).sensitivePin, "");
  });
});

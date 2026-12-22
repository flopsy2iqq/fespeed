// Demo backend: simulated service data for design reviews in a plain browser.
// The real app never loads it (Wails serves /wails/runtime.js there).

export function createDemoBackend() {
  const listeners = new Map();
  const emit = (name, data) => (listeners.get(name) || []).forEach((fn) => fn(data));

  // Every adapter of the demo machine.
  const adapters = [
    {
      id: "{AAAA0000-0000-0000-0000-000000000001}", alias: "Ethernet", description: "Realtek PCIe GbE Family Controller",
      kind: "ethernet", ipv4: "192.168.1.20", base: 82e6, srtt: 8, loss: 0,
    },
    {
      id: "{AAAA0000-0000-0000-0000-000000000002}", alias: "Ethernet 3", description: "Remote NDIS based Internet Sharing Device",
      kind: "mobile", ipv4: "192.168.42.129", base: 31e6, srtt: 41, loss: 0.8, flaps: 2,
    },
    {
      id: "{AAAA0000-0000-0000-0000-000000000003}", alias: "Беспроводная сеть", description: "TP-Link Wireless USB Adapter",
      kind: "wifi", ipv4: "192.168.43.17", ssid: "Phone hotspot", signalPct: 74, base: 24e6, srtt: 23, loss: 0,
    },
    {
      id: "{AAAA0000-0000-0000-0000-000000000004}", alias: "Work VPN", description: "WireGuard Tunnel",
      kind: "other", ipv4: "10.8.0.2", hidden: true,
    },
  ];
  // The configured sources, in configuration order, as the service keeps them:
  // sources.set replaces the list and forgets the adapters it leaves out.
  let links = [
    { ...adapters[0], present: true, enabled: true, primary: true, state: 1 },
    { ...adapters[1], present: true, enabled: true, primary: false, state: 1 },
  ];
  const linkId = (i) => (links.length ? links[i % links.length].id : "");
  const sources = () => links.map((l) => ({ guid: l.id, enabled: l.enabled, primary: l.primary, fingerprint: { description: l.description } }));
  // ?pause=<reason> starts the demo in that automatic pause.
  const pause = (globalThis.location && new URLSearchParams(location.search).get("pause")) || "";
  let power = { wanted: true, active: !pause, reason: pause };
  let mode = "stable";
  // The source pinned for games, calls and messengers; "" lets the service pick.
  let pin = "";
  const apps = { sensitive: ["cs2.exe", "discord.exe", "telegram.exe"], bulk: ["qbittorrent.exe"] };
  let t = 0;

  function snapshot() {
    t += 1;
    const ls = links.map((l, i) => {
      const wave = Math.sin(t / (6 + i * 3)) * 0.35 + Math.sin(t / 2.3 + i) * 0.12;
      const on = power.active && l.enabled && l.present;
      const rx = on ? Math.max(0, l.base * (0.62 + wave)) : 0;
      return {
        id: l.id, alias: l.alias, description: l.description, kind: l.kind, ssid: l.ssid || "", ipv4: l.ipv4, gateway: "",
        present: l.present, enabled: l.enabled, primary: l.primary, state: l.state, stateName: "", suspect: false,
        rxBps: rx, txBps: rx * 0.09, srttMs: l.srtt + Math.abs(Math.sin(t)) * 3, jitterMs: 2, lossPct: l.loss, flaps1h: l.flaps || 0,
        capRxBps: l.base, capTxBps: l.base / 5, flows: 20 + i * 7, ipv6Blocked: false,
      };
    });
    const totalRx = ls.reduce((a, l) => a + l.rxBps, 0);
    const pinned = links.some((l) => l.id === pin && l.enabled && l.present);
    return {
      time: new Date().toISOString(), power, mode, links: ls, sensitiveLink: pinned ? pin : linkId(0), sensitivePin: pin, sensitiveOther: 0,
      flowsSensitive: 3, flowsBulk: 46, totalRxBps: totalRx, totalTxBps: totalRx * 0.09, warnings: [],
    };
  }

  setInterval(() => emit("fespeed:stats", snapshot()), 1000);

  const candidates = (all) =>
    adapters
      .map((a) => ({ a, l: links.find((x) => x.id === a.id) }))
      .filter(({ a, l }) => all || l || !a.hidden)
      .map(({ a, l }) => ({
        info: { id: a.id, alias: a.alias, description: a.description, kind: a.kind, ipv4: a.ipv4, ssid: a.ssid || "" },
        internet: !a.hidden, reason: a.hidden ? "это VPN, интернета через него нет" : "",
        selected: !!l, enabled: !!(l && l.enabled), primary: !!(l && l.primary),
      }));

  const handlers = {
    "gui.state": () => ({ state: "running" }),
    "status.get": () => ({ proto: 2, build: "demo", power, mode, sources: sources(), snapshot: snapshot() }),
    "power.set": ({ on }) => {
      power = on ? { wanted: true, active: true, reason: "" } : { wanted: false, active: false, reason: "off" };
      return {};
    },
    "mode.set": ({ mode: m }) => {
      mode = m;
      return {};
    },
    "sources.candidates": ({ all }) => candidates(all),
    "sources.set": ({ sources: list }) => {
      if (list.length > 4) throw new Error("источников не может быть больше 4");
      for (const s of list) {
        if (!adapters.some((a) => a.id === s.guid)) throw new Error(`адаптер ${s.guid} не найден`);
      }
      links = list.map((s) => {
        let l = links.find((x) => x.id === s.guid);
        if (!l) {
          l = { base: 24e6, srtt: 23, loss: 0, ...adapters.find((a) => a.id === s.guid), present: true, state: 0 };
          setTimeout(() => (l.state = 1), 1500);
        }
        l.enabled = s.enabled;
        l.primary = s.primary && s.enabled;
        return l;
      });
      // A forgotten source cannot stay pinned.
      if (!links.some((l) => l.id === pin)) pin = "";
      return sources();
    },
    "sensitive.set": ({ guid }) => {
      if (guid && !links.some((l) => l.id === guid)) throw new Error(`источник ${guid} не настроен`);
      pin = guid || "";
      return {};
    },
    "wifi.networks": () => [
      { ssid: "Phone hotspot", signalPct: 74, secure: true, hasProfile: true, profileName: "Phone hotspot", connected: true },
      { ssid: "Home-5G", signalPct: 52, secure: true, hasProfile: true, profileName: "Home-5G", connected: false },
      { ssid: "Cafe Guest", signalPct: 31, secure: true, hasProfile: false, connected: false },
    ],
    "wifi.connect": () => ({}),
    "flows.list": () => [
      { id: 1, proto: "udp", src: "", dst: "155.133.252.41:27015", host: "valve.net", process: "cs2.exe", class: "sensitive", link: linkId(0), rxBps: 182e3 },
      { id: 2, proto: "tcp", src: "", dst: "", host: "cache5-ams1.steamcontent.com", process: "steam.exe", class: "bulk", link: linkId(1), rxBps: 21.4e6 },
      { id: 3, proto: "tcp", src: "", dst: "", host: "cache3-fra1.steamcontent.com", process: "steam.exe", class: "bulk", link: linkId(0), rxBps: 48.2e6 },
      { id: 4, proto: "udp", src: "", dst: "", host: "rr2---sn-axq7sn7z.googlevideo.com", process: "chrome.exe", class: "bulk", link: linkId(0), rxBps: 8.1e6 },
    ],
    "apps.list": () => apps,
    "apps.add": ({ list, exe }) => {
      if (!apps[list].includes(exe)) apps[list].push(exe);
      return {};
    },
    "apps.remove": ({ list, exe }) => {
      apps[list] = apps[list].filter((x) => x !== exe);
      return {};
    },
    "processes.list": () => ["chrome.exe", "cs2.exe", "discord.exe", "qbittorrent.exe", "steam.exe", "telegram.exe"].map((exe, i) => ({ pid: 100 + i, exe })),
    "gui.autostart.get": () => ({ on: true }),
    "gui.autostart.set": () => ({}),
  };

  return {
    demo: true,
    call: async (cmd, args = {}) => {
      const h = handlers[cmd];
      return h ? h(args) : {};
    },
    on: (name, fn) => {
      if (!listeners.has(name)) listeners.set(name, []);
      listeners.get(name).push(fn);
    },
  };
}

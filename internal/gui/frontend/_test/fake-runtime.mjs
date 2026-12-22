// Stands in for /wails/runtime.js (see harness.mjs). Each app.js instance
// gets its own copy of this module, bound to the backend of its test.

const BRIDGE = "github.com/flopsy2iqq/fespeed/internal/gui.Bridge.Invoke";
const backend = globalThis.__wailsFake;

export const Call = {
  ByName(name, cmd, args) {
    if (name !== BRIDGE) return Promise.reject(new Error(`unknown binding ${name}`));
    return backend.call(cmd, args);
  },
};

export const Events = {
  On(name, fn) {
    backend.on(name, fn);
    return () => {};
  },
};

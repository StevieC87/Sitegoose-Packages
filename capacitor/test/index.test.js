import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { test } from "node:test";

// Stands in for @capacitor/core, which isn't installed here.
globalThis.testPlatform = "android";
const CORE = "data:text/javascript,export const Capacitor = { isNativePlatform: () => testPlatform !== 'web', getPlatform: () => testPlatform };";
registerHooks({ resolve: (name, context, next) => (name === "@capacitor/core" ? { url: CORE, shortCircuit: true } : next(name, context)) });
const kept = new Map();
const page = new EventTarget();
const win = new EventTarget();
Object.defineProperty(globalThis, "navigator", { configurable: true, value: { userAgent: "Mozilla/5.0 (Linux; Android 15; Pixel 8; wv)", language: "de-DE" } });
globalThis.window = Object.assign(win, { screen: { width: 411.4, height: 914 } });
globalThis.document = Object.assign(page, { visibilityState: "visible" });
globalThis.localStorage = { getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v), removeItem: (k) => kept.delete(k) };
const sent = [];
globalThis.fetch = async (url, init) => { sent.push({ url, ...JSON.parse(init.body) }); return { status: 202, headers: new Headers() }; };
const { createAnalytics } = await import("../src/index.js");
const options = { siteId: "s", appId: { android: "com.acme" }, endpoint: "https://t.example.com" };

test("the client is React Native's, unchanged", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  assert.equal(read("../src/client.js"), read("../../react-native/src/client.js"), "run npm run sync");
});

test("counts screens, uncaught errors and the link it was opened with", async () => {
  const app = { getLaunchUrl: async () => ({ url: "acme://x?utm_source=qr" }), addListener() {} };
  const analytics = createAnalytics({ ...options, app });
  analytics.screen("Home");
  await Promise.resolve();
  win.dispatchEvent(new Event("error"));
  win.dispatchEvent(Object.assign(new Event("error"), { error: new TypeError("boom") }));
  win.dispatchEvent(Object.assign(new Event("unhandledrejection"), { reason: new Error("later") }));
  await analytics.flush();
  await analytics.flush();
  const events = sent.flatMap((batch) => batch.events);
  assert.deepEqual(events.map(({ type, kind, message }) => [type, kind, message]),
    [["screen", undefined, undefined], ["error", "error", "boom"], ["error", "rejection", "later"]]);
  assert.deepEqual(events[0].campaign, { source: "qr" });
  assert.deepEqual([sent[0].platform, sent[0].device.os_version, sent[0].device.width, sent[0].device.language], ["android", "15", 411, "de-DE"]);
  assert.equal(kept.size, 0);
});

test("going to the background sends what is waiting", async () => {
  sent.length = 0;
  const analytics = createAnalytics(options);
  analytics.screen("Cart");
  document.visibilityState = "hidden";
  page.dispatchEvent(new Event("visibilitychange"));
  await analytics.flush();
  assert.ok(sent.flatMap((batch) => batch.events).some(({ screen }) => screen === "Cart"));
  document.visibilityState = "visible";
});

test("after a yes, the visitor and what wasn't sent are there at the next start", async () => {
  sent.length = 0;
  const { fetch } = globalThis;
  globalThis.fetch = async () => { throw new TypeError("offline"); };
  const analytics = createAnalytics(options);
  await analytics.setConsent(true);
  analytics.screen("Offline");
  await analytics.flush();
  globalThis.fetch = fetch;
  const next = createAnalytics(options);
  await next.flush();
  await next.flush();
  assert.ok(sent[0].visitor);
  assert.deepEqual(sent[0].events.map(({ screen }) => screen), ["Offline"]);
  await next.setConsent(false);
  assert.equal(kept.size, 0);
});

test("opened in a browser it does nothing", async () => {
  sent.length = 0;
  globalThis.testPlatform = "web";
  const analytics = createAnalytics(options);
  await analytics.setConsent(true);
  analytics.setEnabled(true);
  analytics.screen("Home");
  await analytics.flush();
  assert.deepEqual([sent.length, kept.size], [0, 0]);
});

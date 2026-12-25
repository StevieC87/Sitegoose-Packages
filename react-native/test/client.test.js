import assert from "node:assert/strict";
import { test } from "node:test";
import { campaignOf, createClient, uuid } from "../src/client.js";

const MINUTE = 60_000;
const settle = async () => { for (let i = 0; i < 20; i += 1) await Promise.resolve(); };

function memory(initial = {}) {
  const items = { ...initial };
  return {
    items,
    getItem: async (key) => items[key] ?? null,
    setItem: async (key, value) => { items[key] = value; },
    removeItem: async (key) => { delete items[key]; },
  };
}

// A phone whose clock, timers and network the test moves.
function phone(options = {}, storage) {
  const it = { time: Date.parse("2026-12-25T10:00:00Z"), timers: [], sent: [], answer: { status: 202 } };
  it.client = createClient({ siteId: "site", appId: { ios: "com.acme" }, endpoint: "https://t.example.com/", appVersion: "2.1", storage, ...options }, {
    platform: "ios",
    device: () => ({ os_version: "19", width: 393, height: 852 }),
    now: () => it.time,
    setTimeout: (run, ms) => { const timer = { run, at: it.time + ms }; it.timers.push(timer); return timer; },
    clearTimeout: (timer) => { it.timers = it.timers.filter((other) => other !== timer); },
    fetch: async (url, init) => {
      const body = JSON.parse(init.body);
      it.sent.push({ url, ...body });
      if (it.answer === "offline") throw new TypeError("Network request failed");
      return { status: it.answer.status, headers: new Headers(it.answer.headers) };
    },
  });
  it.wait = async (ms) => {
    it.time += ms;
    const due = it.timers.filter((timer) => timer.at <= it.time);
    it.timers = it.timers.filter((timer) => timer.at > it.time);
    due.forEach((timer) => timer.run());
    await settle();
  };
  it.events = () => it.sent.flatMap((batch) => batch.events);
  return it;
}

test("counts screens, the time on them and events, in one batch with the phone's details", async () => {
  const it = phone();
  it.client.appState("active");
  it.client.screen("Home", { title: "Welcome" });
  it.time += 5000;
  it.client.screen("Cart");
  it.client.purchase({ orderId: 7, amount: 49.9, currency: "EUR" });
  await it.client.flush();
  assert.equal(it.sent.length, 1);
  const [batch] = it.sent;
  assert.equal(batch.url, "https://t.example.com/collectanalytics/app");
  assert.deepEqual([batch.site_id, batch.app_id, batch.platform, batch.device.app_version, "visitor" in batch], ["site", "com.acme", "ios", "2.1", false]);
  assert.deepEqual(batch.events.map(({ type, screen, engaged_ms }) => [type, screen, engaged_ms]),
    [["screen", "Home", undefined], ["engagement", "Home", 5000], ["screen", "Cart", undefined], ["event", "Cart", undefined]]);
  assert.deepEqual([batch.events[0].title, batch.events[3].name, batch.events[3].transaction_id], ["Welcome", "purchase", "7"]);
  assert.equal(new Set(batch.events.map((event) => event.session_id)).size, 1);
});

test("a visit ends after 30 quiet minutes, and the next starts with the open screen", async () => {
  const it = phone();
  it.client.screen("Home");
  it.client.appState("background");
  it.time += 31 * MINUTE;
  it.client.appState("active");
  it.client.track("tapped");
  await it.client.flush();
  await it.client.flush();
  const [first, second, third] = it.events().filter(({ type }) => type !== "engagement");
  assert.deepEqual([first.type, second.type, second.screen, third.type], ["screen", "screen", "Home", "event"]);
  assert.notEqual(first.session_id, second.session_id);
  assert.equal(second.session_id, third.session_id);
});

test("a short look at another app keeps the visit, and the time away isn't counted", async () => {
  const it = phone();
  it.client.screen("Home");
  it.time += 4000;
  it.client.appState("inactive");
  it.client.appState("background");
  it.time += 10 * MINUTE;
  it.client.appState("active");
  it.time += 2000;
  it.client.screen("Cart");
  await settle();
  await it.client.flush();
  assert.deepEqual(it.events().filter(({ type }) => type === "engagement").map((event) => event.engaged_ms), [4000, 2000]);
  assert.equal(new Set(it.events().map((event) => event.session_id)).size, 1);
});

test("offline events wait, keep their IDs, and are sent later", async () => {
  const it = phone();
  it.answer = "offline";
  it.client.screen("Home");
  await it.wait(10_000);
  assert.equal(it.sent.length, 1);
  await it.wait(1000);
  assert.equal(it.sent.length, 1);
  it.answer = { status: 202 };
  await it.wait(9000);
  assert.equal(it.sent.length, 2);
  assert.equal(it.sent[1].events[0].id, it.sent[0].events[0].id);
  await it.wait(60_000);
  assert.equal(it.sent.length, 2);
});

test("waits as long as the server asks, and drops what it refuses for good", async () => {
  const it = phone();
  it.answer = { status: 429, headers: { "Retry-After": "60" } };
  it.client.screen("Home");
  await it.client.flush();
  await it.client.flush();
  assert.equal(it.sent.length, 1);
  it.answer = { status: 400 };
  await it.wait(60_000);
  assert.equal(it.sent.length, 2);
  await it.wait(10 * MINUTE);
  assert.equal(it.sent.length, 2);
});

test("an event over three days old is dropped, not sent", async () => {
  const it = phone();
  it.answer = "offline";
  it.client.screen("Home");
  await it.client.flush();
  it.time += 73 * 60 * MINUTE;
  it.answer = { status: 202 };
  it.client.track("back");
  await it.client.flush();
  assert.deepEqual(it.sent[1].events.map(({ type }) => type), ["screen", "event"]);
  assert.notEqual(it.sent[1].events[0].id, it.sent[0].events[0].id);
});

test("nothing is kept on the phone before consent, and everything goes with it", async () => {
  const storage = memory();
  const it = phone({}, storage);
  it.answer = "offline";
  it.client.screen("Home");
  it.client.identify("42");
  await it.client.flush();
  assert.deepEqual(storage.items, {});
  assert.equal(it.events().some(({ type }) => type === "identify"), false);

  await it.client.setConsent(true);
  it.client.identify("42", { plan: "pro" });
  it.client.identify("sam@example.com");
  await settle();
  assert.equal(JSON.parse(storage.items["sitegoose.queue"]).filter(({ type }) => type === "identify").length, 1);

  // The app is closed and opened again.
  const next = phone({}, storage);
  next.client.screen("Home");
  await next.client.flush();
  assert.equal(next.sent[0].visitor, storage.items["sitegoose.visitor"]);
  assert.deepEqual(next.events().map(({ type }) => type), ["screen", "identify", "screen"]);
  assert.equal(storage.items["sitegoose.queue"], "[]");

  await next.client.setConsent(false);
  next.client.screen("Cart");
  await settle();
  assert.deepEqual(storage.items, {});
});

test("an app that passes on consent at every start keeps what was waiting", async () => {
  const visitor = uuid();
  const saved = () => ({ "sitegoose.consent": "yes", "sitegoose.visitor": visitor, "sitegoose.queue": JSON.stringify([{ id: uuid(), type: "screen", screen: "Old", at: new Date("2026-12-25T09:00:00Z").toISOString() }]) });
  const it = phone({}, memory(saved()));
  it.client.setConsent(true);
  it.client.screen("Home");
  await it.client.flush();
  assert.deepEqual(it.events().map(({ screen }) => screen), ["Old", "Home"]);
  assert.equal(it.sent[0].visitor, visitor);

  // A "no" said while the phone was still reading wins over what it reads.
  const storage = memory(saved());
  const no = phone({}, storage);
  no.client.setConsent(false);
  no.client.screen("Home");
  await no.client.flush();
  assert.deepEqual([no.events().map(({ screen }) => screen), "visitor" in no.sent[0], storage.items], [["Home"], false, {}]);
});

test("a property that can't be sent costs that event and no other", async () => {
  const it = phone();
  const loop = {};
  loop.self = loop;
  it.client.screen("Home");
  it.client.track("circular", { properties: loop });
  it.client.track("big", { value: 10n });
  it.client.track("fine", { properties: { plan: "free" } });
  await it.client.flush();
  assert.deepEqual(it.events().map(({ type, name }) => name || type), ["screen", "fine"]);
});

test("switched off, it counts, keeps and sends nothing, whatever was waiting", async () => {
  const storage = memory({ "sitegoose.consent": "yes", "sitegoose.visitor": uuid(), "sitegoose.queue": JSON.stringify([{ id: uuid(), at: new Date().toISOString() }]) });
  const it = phone({}, storage);
  it.client.setEnabled(false);
  it.client.screen("Home");
  await settle();
  await it.client.flush();
  assert.equal(it.sent.length, 0);
  assert.equal(storage.items["sitegoose.queue"], "[]");
  it.client.setEnabled(true);
  it.client.screen("Home");
  await it.client.flush();
  assert.equal(it.events().length, 1);
});

test("errors carry what came before them, at most ten a screen", async () => {
  const it = phone();
  it.client.screen("Cart");
  it.time += 500;
  for (let i = 0; i < 15; i += 1) it.client.captureError(new TypeError(`boom ${i}`));
  it.client.captureError(null);
  await it.client.flush();
  const errors = it.events().filter(({ type }) => type === "error");
  assert.equal(errors.length, 10);
  assert.deepEqual([errors[0].message, errors[0].error_type, errors[0].kind, errors[0].breadcrumbs], ["boom 0", "TypeError", "handled", [{ type: "navigation", text: "Cart", ms: 500 }]]);
});

test("a link's utm_ tags go on the visit's first screen, before or after it", async () => {
  assert.deepEqual(campaignOf("shop://x?a=1&utm_source=news+letter&utm_campaign=xmas%20sale&utm_medium=%#utm_term=no"), { source: "news letter", campaign: "xmas sale" });
  assert.equal(campaignOf(null), null);
  for (const linkFirst of [true, false]) {
    const it = phone();
    const steps = [() => it.client.openedFrom("https://a.com/?utm_source=mail"), () => it.client.screen("Home")];
    (linkFirst ? steps : steps.reverse()).forEach((step) => step());
    it.client.screen("Cart");
    await it.client.flush();
    assert.deepEqual(it.events().map((event) => event.campaign), [{ source: "mail" }, undefined]);
  }
});

test("missing settings or broken storage never break the app", async () => {
  const { warn } = console;
  console.warn = () => {};
  try {
    const none = phone({ appId: { android: "com.acme" } });
    none.client.screen("Home");
    none.client.setEnabled(true);
    await none.client.flush();
    assert.equal(none.sent.length, 0);
    const fail = async () => { throw new Error("disk full"); };
    const it = phone({}, { getItem: fail, setItem: fail, removeItem: fail });
    await it.client.setConsent(true);
    it.client.screen("Home");
    await it.client.flush();
    assert.equal(it.events().length, 1);
    await it.client.setConsent(false);
  } finally {
    console.warn = warn;
  }
});

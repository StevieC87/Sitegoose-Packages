// The whole client, with nothing from React Native or Capacitor in it: index.js
// hands it the phone's details, so it can be tested in plain Node. The wire
// format is sdk/protocols/app.md.
//
// Change it in sdk/react-native, then `npm run sync` in sdk/capacitor, which
// carries a copy (its test fails when they differ). sdk/flutter/lib/src/client.dart
// is the same client in Dart, so a rule changed here changes there.

const BATCH = 50;
const QUEUE_MAX = 1000;
const SEND_EVERY_MS = 10_000;
const RETRY_FIRST_MS = 10_000;
const RETRY_MAX_MS = 5 * 60_000;
const REQUEST_TIMEOUT_MS = 20_000;
const VISIT_GAP_MS = 30 * 60_000;
// The collector refuses anything older.
const LATE_MAX_MS = 72 * 60 * 60_000;
// A longer stay on one screen is a phone left on the table.
const ENGAGED_MAX_MS = 30 * 60_000;
const ERRORS_PER_SCREEN = 10;
const CRUMBS = 20;

const KEYS = { consent: "sitegoose.consent", visitor: "sitegoose.visitor", queue: "sitegoose.queue" };

export function uuid(crypto = globalThis.crypto) {
  const bytes = new Uint8Array(16);
  if (crypto?.getRandomValues) crypto.getRandomValues(bytes);
  else for (let i = 0; i < 16; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// { source, medium, campaign, term, content } of a link the app was opened
// with, or null. By hand: React Native's own URL can't read a query.
export function campaignOf(url) {
  const query = String(url || "").split("#")[0].split("?").slice(1).join("?");
  const campaign = {};
  for (const pair of query.split("&")) {
    const [name, ...rest] = pair.split("=");
    const key = /^utm_(source|medium|campaign|term|content)$/.exec(name)?.[1];
    if (!key) continue;
    try {
      const value = decodeURIComponent(rest.join("=").replace(/\+/g, " ")).trim();
      if (value) campaign[key] = value;
    } catch {
      // A badly encoded value is left out.
    }
  }
  return Object.keys(campaign).length ? campaign : null;
}

export function createClient(options, phone) {
  const { siteId, endpoint, appVersion = "", storage = null, debug = false } = options;
  const { platform, device, fetch, now = Date.now, setTimeout: later = setTimeout, clearTimeout: cancel = clearTimeout } = phone;
  const appId = typeof options.appId === "string" ? options.appId : options.appId?.[platform];
  const warn = (text) => { if (debug) console.warn(`[sitegoose] ${text}`); };
  const ready = Boolean(siteId && endpoint && appId);
  // Said whatever `debug` is: nothing will ever arrive.
  if (!ready) console.warn(`[sitegoose] siteId, endpoint and an appId for ${platform} are required: nothing is sent`);

  const url = `${String(endpoint || "").replace(/\/+$/, "")}/collectanalytics/app`;
  let enabled = ready;
  let consent = false;
  let visitor = "";
  let queue = [];
  let session = "";
  let lastActive = 0;
  let screen = null; // { name, title }
  let campaign = null; // of a link, waiting for the visit's next screen
  let visibleSince = null; // when the current screen came into view, null in the background
  let screenErrors = 0;
  let crumbs = [];
  let timer = null;
  let sending = null;
  let failures = 0;
  let waitUntil = 0;

  // One write at a time, in the order asked for, so an old copy of the queue
  // can't land on a newer one. Storage that fails costs the queue its safety
  // and nothing else.
  let writes = Promise.resolve();
  const write = (work) => {
    if (storage) writes = writes.then(work).catch(() => warn("could not write to storage"));
    return writes;
  };
  // Kept on the phone only once the person agreed. Many changes in a row are
  // one write, of the queue as it then is.
  let writing = false;
  const keepQueue = () => {
    if (!consent || writing) return writes;
    writing = true;
    return write(() => {
      writing = false;
      return consent ? storage.setItem(KEYS.queue, JSON.stringify(queue)) : undefined;
    });
  };

  // What an earlier run left: consent, the visitor and events never sent.
  // Nothing is sent or written before it is read: the first batch has its
  // visitor, and an app that says setConsent(true) on every start doesn't
  // write over what was waiting.
  let refused = false;
  const restored = (async () => {
    if (!storage) return;
    try {
      const saved = await storage.getItem(KEYS.consent);
      if (refused || saved !== "yes") return;
      const [id, kept] = [await storage.getItem(KEYS.visitor), await storage.getItem(KEYS.queue)];
      if (refused) return;
      consent = true;
      visitor = id || uuid();
      if (!id) write(() => storage.setItem(KEYS.visitor, visitor));
      const old = JSON.parse(kept || "[]");
      if (Array.isArray(old) && enabled) queue = [...old, ...queue].slice(-QUEUE_MAX);
      keepQueue();
    } catch {
      warn("could not read storage");
    } finally {
      if (consent) visitor ||= uuid();
    }
  })();
  writes = restored;

  const schedule = (ms = SEND_EVERY_MS) => {
    if (timer !== null || !queue.length || !enabled) return;
    timer = later(() => { timer = null; flush(); }, Math.max(ms, waitUntil - now()));
    // Node only: a test or script isn't kept alive by it.
    timer?.unref?.();
  };

  const push = (event, at = now()) => {
    queue.push({ id: uuid(), session_id: session, at: new Date(at).toISOString(), screen: screen?.name || "Home", ...event });
    if (queue.length > QUEUE_MAX) queue = queue.slice(-QUEUE_MAX);
    keepQueue();
    if (queue.length >= BATCH && now() >= waitUntil) flush();
    else schedule();
  };

  const crumb = (type, text) => { crumbs = [...crumbs, { type, text, at: now() }].slice(-CRUMBS); };

  // Time on the screen since it came into view or was last counted.
  const countEngaged = () => {
    if (visibleSince === null || !screen) return;
    const ms = Math.min(now() - visibleSince, ENGAGED_MAX_MS);
    visibleSince = now();
    if (ms >= 1000) push({ type: "engagement", engaged_ms: ms });
  };

  const recordScreen = () => {
    push({ type: "screen", ...(screen.title ? { title: screen.title } : {}), ...(campaign ? { campaign } : {}) });
    campaign = null;
    screenErrors = 0;
  };

  // The visit this moment belongs to: a new one after 30 quiet minutes. It
  // starts with the screen that is open, or it would have no page to count.
  const touch = ({ screenFollows = false } = {}) => {
    const time = now();
    const fresh = !session || time - lastActive > VISIT_GAP_MS;
    lastActive = time;
    if (!fresh) return;
    session = uuid();
    if (visibleSince !== null) visibleSince = time;
    if (screen && !screenFollows) recordScreen();
  };

  const guard = (work) => (...args) => {
    if (!enabled) return undefined;
    // Analytics must never be what breaks the app.
    try { return work(...args); } catch (error) { warn(error?.message); return undefined; }
  };

  async function send(batch) {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timeout = later(() => controller?.abort(), REQUEST_TIMEOUT_MS);
    timeout?.unref?.();
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          site_id: siteId, app_id: appId, platform, sent_at: new Date(now()).toISOString(),
          ...(consent && visitor ? { visitor } : {}),
          device: { ...device(), app_version: String(appVersion) }, events: batch,
        }),
        ...(controller ? { signal: controller.signal } : {}),
      });
      return { status: response.status, retryAfter: Number(response.headers?.get?.("Retry-After")) || 0 };
    } catch {
      return { status: 0, retryAfter: 0 };
    } finally {
      cancel(timeout);
    }
  }

  async function sendAll() {
    await restored;
    while (enabled && queue.length && now() >= waitUntil) {
      const oldest = now() - LATE_MAX_MS;
      queue = queue.filter((event) => Date.parse(event.at) > oldest);
      const batch = queue.slice(0, BATCH);
      if (!batch.length) break;
      const { status, retryAfter } = await send(batch);
      if (status === 0 || status === 429 || status >= 500) {
        failures += 1;
        warn(status ? `the collector answered ${status}: trying again later` : `${url} could not be reached: trying again later`);
        waitUntil = now() + Math.max(retryAfter * 1000, Math.min(RETRY_FIRST_MS * 2 ** (failures - 1), RETRY_MAX_MS));
        break;
      }
      failures = 0;
      // Refused for good: sending it again would only be refused again.
      if (status === 403) console.warn(`[sitegoose] ${appId} isn't on this site's list of apps. Add it in Site settings → Installation → Mobile apps`);
      else if (status >= 400) warn(`${batch.length} events refused (${status})`);
      const sent = new Set(batch.map(({ id }) => id));
      queue = queue.filter(({ id }) => !sent.has(id));
    }
    await keepQueue();
  }

  function flush() {
    if (!enabled) return Promise.resolve();
    if (timer !== null) { cancel(timer); timer = null; }
    sending ??= sendAll().catch((error) => warn(error?.message)).finally(() => { sending = null; schedule(); });
    return sending;
  }

  // A copy, as it will be sent. What can't be (a circular object, a BigInt)
  // throws here, where guard() drops that one event: in the queue it would
  // fail every batch after it.
  const sendable = (event) => JSON.parse(JSON.stringify(event));

  const showScreen = guard((name, { title } = {}) => {
    const next = String(name ?? "").trim() || "Home";
    countEngaged();
    touch({ screenFollows: true });
    screen = { name: next, title: title ? String(title) : "" };
    visibleSince = now();
    recordScreen();
    crumb("navigation", next);
  });

  const track = guard((name, details = {}) => {
    const text = String(name ?? "").trim();
    if (!text) return;
    const event = sendable({ ...details, type: "event", name: text });
    touch();
    push(event);
    crumb("note", text);
  });

  return {
    screen: showScreen,
    track,

    purchase({ orderId, ...details } = {}) {
      track("purchase", { ...details, ...(orderId === undefined || orderId === null ? {} : { transaction_id: String(orderId) }) });
    },

    identify: guard((userId, traits) => {
      // Tying visits to a person needs their consent, as on the website.
      if (!consent) { warn("identify() waits for setConsent(true)"); return; }
      const id = String(userId ?? "").trim();
      if (!id || id.includes("@")) { warn("identify() takes your own user ID, not an email address"); return; }
      const event = sendable({ type: "identify", user_id: id, ...(traits ? { traits } : {}) });
      touch();
      push(event);
    }),

    captureError: guard((error, { kind = "handled" } = {}) => {
      screenErrors += 1;
      if (screenErrors > ERRORS_PER_SCREEN) return;
      touch();
      const time = now();
      push({
        type: "error", kind,
        message: String(error?.message ?? error ?? "Unknown error").slice(0, 500),
        error_type: String(error?.name || "Error"),
        stack: String(error?.stack || "").slice(0, 4000),
        breadcrumbs: crumbs.map(({ at, ...entry }) => ({ ...entry, ms: Math.max(0, time - at) })),
      });
      // The app may be about to close.
      if (kind === "error") flush();
    }),

    // The link the app was opened with: its utm_ tags belong to the visit. The
    // phone may name it after the first screen was counted, so an unsent
    // screen of this visit takes them.
    openedFrom: guard((link) => {
      const found = campaignOf(link);
      if (!found) return;
      const first = sending ? null : queue.find((event) => event.type === "screen" && event.session_id === session);
      if (first && !first.campaign) { first.campaign = found; keepQueue(); } else campaign = found;
    }),

    // The person's answer to your consent question. Yes: a lasting visitor ID,
    // identify(), and unsent events kept on the phone. No: all of it removed.
    async setConsent(yes) {
      consent = yes === true;
      if (!consent) {
        refused = true;
        visitor = "";
        queue = queue.filter(({ type }) => type !== "identify");
        await write(() => Promise.all(Object.values(KEYS).map((key) => storage.removeItem(key))));
        return;
      }
      await restored;
      // Answered "no" while the phone was reading.
      if (!consent) return;
      visitor ||= uuid();
      await write(() => (consent ? Promise.all([storage.setItem(KEYS.consent, "yes"), storage.setItem(KEYS.visitor, visitor)]) : undefined));
      await keepQueue();
    },

    // Off: nothing is counted or sent, and what was waiting is dropped. Your
    // app remembers the choice and calls this again on its next start.
    setEnabled(on) {
      enabled = ready && on === true;
      if (enabled) { if (screen) visibleSince = now(); return; }
      queue = [];
      crumbs = [];
      session = "";
      visibleSince = null;
      if (timer !== null) { cancel(timer); timer = null; }
      keepQueue();
    },

    flush,

    // React Native's AppState: "active" when the app is in front.
    appState: guard((state) => {
      if (state === "active") {
        if (visibleSince !== null) return;
        visibleSince = now();
        if (screen) touch();
        flush();
      } else if (visibleSince !== null) {
        countEngaged();
        visibleSince = null;
        lastActive = now();
        flush();
      }
    }),
  };
}

import { Capacitor } from "@capacitor/core";
import { createClient } from "./client.js";

function device() {
  const agent = navigator.userAgent;
  return {
    os_version: (/Android (\d+(?:\.\d+)*)/.exec(agent) || /OS (\d+(?:_\d+)*) like Mac/.exec(agent))?.[1].replaceAll("_", ".") || "",
    model: "",
    // CSS pixels, which are the phone's own points.
    width: Math.round(window.screen.width),
    height: Math.round(window.screen.height),
    language: navigator.language || "",
    // An iPad's web view says it is a Mac.
    tablet: /iPad|Macintosh/.test(agent),
  };
}

// The web view's own storage, on the phone. The client uses it only after consent.
const storage = {
  getItem: async (key) => localStorage.getItem(key),
  setItem: async (key, value) => localStorage.setItem(key, value),
  removeItem: async (key) => localStorage.removeItem(key),
};

export function createAnalytics({ app, ...options } = {}) {
  const native = Capacitor.isNativePlatform();
  // The same code opened in a browser is a website: the tracking script counts that.
  const platform = native ? Capacitor.getPlatform() : "web";
  const client = createClient(
    native ? { ...options, storage } : { ...options, siteId: "off", endpoint: "off", appId: "off" },
    { platform, device, fetch: (...args) => globalThis.fetch(...args) },
  );
  const { appState, ...analytics } = client;
  if (!native) {
    client.setEnabled(false);
    return { ...analytics, setEnabled() {}, async setConsent() {} };
  }

  document.addEventListener("visibilitychange", () => appState(document.visibilityState === "visible" ? "active" : "background"));
  if (options.errors !== false) {
    window.addEventListener("error", (event) => {
      // A picture that didn't load has no error, and isn't one of the app's.
      if (event.error) client.captureError(event.error, { kind: "error" });
    });
    window.addEventListener("unhandledrejection", (event) => client.captureError(event.reason, { kind: "rejection" }));
  }
  if (app) {
    app.getLaunchUrl().then((launch) => client.openedFrom(launch?.url), () => {});
    app.addListener("appUrlOpen", ({ url }) => client.openedFrom(url));
  }
  return analytics;
}

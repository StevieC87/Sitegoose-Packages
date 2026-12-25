import { AppState, Dimensions, Linking, Platform } from "react-native";
import { createClient } from "./client.js";

function device() {
  const { width, height } = Dimensions.get("screen");
  const constants = Platform.constants || {};
  let language = "";
  try { language = Intl.DateTimeFormat().resolvedOptions().locale; } catch { /* no Intl in this engine */ }
  return {
    // Android's Platform.Version is its API level (34), not the version people know (14).
    os_version: String(constants.Release || Platform.Version),
    model: constants.Model || "",
    width: Math.round(width),
    height: Math.round(height),
    language,
    tablet: Platform.isPad === true,
  };
}

// Errors nothing caught. The handler that was there still runs after ours:
// the red box in development, the crash in a release.
function catchErrors(client) {
  const errors = globalThis.ErrorUtils;
  if (errors?.setGlobalHandler) {
    const previous = errors.getGlobalHandler?.();
    errors.setGlobalHandler((error, fatal) => {
      client.captureError(error, { kind: "error" });
      previous?.(error, fatal);
    });
  }
  // In development React Native reports these itself, and there is one place for a listener.
  const hermes = globalThis.HermesInternal;
  if (!globalThis.__DEV__ && hermes?.hasPromise?.()) {
    hermes.enablePromiseRejectionTracker?.({
      allRejections: true,
      onUnhandled: (_id, error) => client.captureError(error, { kind: "rejection" }),
    });
  }
}

export function createAnalytics(options = {}) {
  const client = createClient(
    { debug: globalThis.__DEV__ === true, ...options },
    { platform: Platform.OS, device, fetch: (...args) => globalThis.fetch(...args) },
  );
  AppState.addEventListener("change", client.appState);
  Linking.getInitialURL().then(client.openedFrom, () => {});
  Linking.addEventListener("url", ({ url }) => client.openedFrom(url));
  if (options.errors !== false) catchErrors(client);

  const { appState, ...analytics } = client;
  return {
    ...analytics,

    // <NavigationContainer {...analytics.navigation(ref)}>: a screen each time
    // the open one changes. The route's key tells one product from the next;
    // a change of the same screen's parameters isn't a new screen.
    navigation(ref) {
      let last = "";
      const report = () => {
        const route = ref.getCurrentRoute?.();
        if (!route || route.key === last) return;
        last = route.key;
        client.screen(route.name);
      };
      return { ref, onReady: report, onStateChange: report };
    },
  };
}

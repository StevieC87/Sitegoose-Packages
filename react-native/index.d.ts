export interface AnalyticsOptions {
  /** Your site's ID, from Site settings. */
  siteId: string;
  /** Your app's bundle ID and package name, as listed in Site settings → Installation → Mobile apps. */
  appId: string | { ios?: string; android?: string };
  /** The address events are sent to, from the same page. */
  endpoint: string;
  /** Your app's version, shown on errors and in the settings. */
  appVersion?: string;
  /** AsyncStorage, or anything with its three methods. Used only after setConsent(true). */
  storage?: {
    getItem(key: string): Promise<string | null>;
    setItem(key: string, value: string): Promise<unknown>;
    removeItem(key: string): Promise<unknown>;
  };
  /** false: errors nothing caught aren't reported. captureError() still works. */
  errors?: boolean;
  /** Log what goes wrong to the console. On in development. */
  debug?: boolean;
}

export type Properties = Record<string, string | number | boolean>;

export interface EventDetails {
  label?: string;
  value?: string | number;
  variant?: string;
  amount?: number | string;
  /** Three letters, like EUR. */
  currency?: string;
  properties?: Properties;
}

export interface Purchase {
  /** Your order's own number, so the same order sent twice counts once. */
  orderId?: string | number;
  amount: number | string;
  currency: string;
  coupon?: string;
  subtotal?: number | string;
  discount?: number | string;
  shipping?: number | string;
  tax?: number | string;
  items?: { name?: string; sku?: string; quantity?: number; price?: number | string; amount?: number | string }[];
  properties?: Properties;
}

export interface Analytics {
  /** Spread on <NavigationContainer>: counts a screen each time the open one changes. */
  navigation<T>(ref: T): { ref: T; onReady: () => void; onStateChange: () => void };
  screen(name: string, details?: { title?: string }): void;
  track(name: string, details?: EventDetails): void;
  purchase(order: Purchase): void;
  /** Your own ID for the signed-in person, never an email. Works after setConsent(true). */
  identify(userId: string | number, traits?: Properties): void;
  captureError(error: unknown): void;
  /** A link the app was opened with. The phone's own deep links are read already. */
  openedFrom(url: string | null): void;
  setConsent(agreed: boolean): Promise<void>;
  setEnabled(on: boolean): void;
  /** Send what is waiting now. */
  flush(): Promise<void>;
}

export function createAnalytics(options: AnalyticsOptions): Analytics;

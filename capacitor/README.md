# sitegoose-capacitor

Screens, events, purchases, time on screen and errors from your Capacitor or
Ionic app, in your [SiteGoose](https://sitegoose.com) dashboard next to your website.

JavaScript only: no native code, no dependencies.

## 1. List your app

In SiteGoose, open **Site settings → Installation → Mobile apps** and add your
app's bundle ID (iPhone) and package name (Android). Until it is on that list,
what it sends is refused.

## 2. Install

```bash
npm install sitegoose-capacitor
```

## 3. Create it once

```js
// analytics.js
import { App } from "@capacitor/app"; // optional: reads links that open the app
import { createAnalytics } from "sitegoose-capacitor";

export const analytics = createAnalytics({
  siteId: "YOUR_SITE_ID",
  appId: { ios: "com.example.shop", android: "com.example.shop" },
  endpoint: "https://YOUR_COLLECTOR_URL",
  appVersion: "1.0.0",
  app: App,
});
```

The same page has these lines with your own values in them. If the same code is
also your website, this does nothing in a browser: the tracking script counts that.

An app with a Content Security Policy needs the endpoint in its `connect-src`.

## 4. Count screens

Call `analytics.screen("Cart")` each time a screen opens. With React Router:

```jsx
const { pathname } = useLocation();
useEffect(() => { analytics.screen(pathname); }, [pathname]);
```

With Vue Router: `router.afterEach((to) => analytics.screen(to.path));`

## Events and purchases

```js
analytics.track("signup", { label: "free plan", properties: { plan: "free" } });
analytics.purchase({ orderId: "A-1001", amount: 49.9, currency: "EUR", items: [{ name: "Mug", quantity: 2, price: 9.95 }] });
```

## Errors

Errors nothing caught are reported by themselves, with the screens and events
just before them. Send the ones you catch:

```js
try { await pay(); } catch (error) { analytics.captureError(error); }
```

`errors: false` turns the automatic part off. Crashes inside native code
(Swift, Kotlin, a native library) aren't seen. A release build's stack trace
names lines of the bundle, not of your files.

## Consent

By default nothing is stored on the phone and a person is a new visitor each
day. If you ask people for consent, pass on the answer:

```js
analytics.setConsent(true);   // or false: everything stored is removed
```

After a yes, returning people are recognised (when returning visitors are on in your
site's privacy settings), `identify()` works, and events that couldn't be sent
are kept on the phone until they can be, for up to three days.

```js
analytics.identify("42", { plan: "pro" });  // your own ID, never an email
```

To let someone switch counting off altogether, call `analytics.setEnabled(false)`
each time your app starts.

## Links into the app

With `app: App`, the `utm_` tags of a link that opens the app become the visit's
campaign. For a link you get another way: `analytics.openedFrom(url)`.

## Good to know

- Events are sent every 10 seconds, and when the app goes to the background.
- A visit ends after 30 minutes without use.
- `debug: true` logs what goes wrong to the console as `[sitegoose] …`.

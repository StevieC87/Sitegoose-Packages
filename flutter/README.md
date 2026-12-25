# sitegoose_flutter

Screens, events, purchases, time on screen and errors from your Flutter app on
iPhone and Android, in your [SiteGoose](https://sitegoose.com) dashboard next to
your website.

Dart only, no native code of its own.

## 1. List your app

In SiteGoose, open **Site settings → Installation → Mobile apps** and add your
app's bundle ID (iPhone) and package name (Android). Until it is on that list,
what it sends is refused.

## 2. Install

```bash
flutter pub add sitegoose_flutter
```

An Android release build needs the internet permission in
`android/app/src/main/AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.INTERNET"/>
```

## 3. Start it

```dart
import 'package:sitegoose_flutter/sitegoose_flutter.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await SiteGoose.init(
    siteId: 'YOUR_SITE_ID',
    iosAppId: 'com.example.shop',
    androidAppId: 'com.example.shop',
    endpoint: 'https://YOUR_COLLECTOR_URL',
    appVersion: '1.0.0',
  );
  runApp(const MyApp());
}
```

The same page has these lines with your own values in them. On the web and on
desktop `init` does nothing.

## 4. Count screens

```dart
MaterialApp(
  navigatorObservers: [SiteGooseObserver()],
)
```

A screen is counted under its route's name (`settings.name`). A route without a
name isn't counted: give it one, or name it with `nameOf`:

```dart
SiteGooseObserver(nameOf: (route) => route.settings.name ?? 'Other')
```

With go_router, put the observer in `GoRouter(observers: [...])`. Tabs that don't
open a route need a call of their own: `SiteGoose.screen('Cart')`.

## Events and purchases

```dart
SiteGoose.track('signup', label: 'free plan', properties: {'plan': 'free'});
SiteGoose.purchase(orderId: 'A-1001', amount: 49.9, currency: 'EUR', items: [{'name': 'Mug', 'quantity': 2, 'price': 9.95}]);
```

## Errors

Errors nothing caught are reported by themselves, with the screens and events
just before them. Send the ones you catch:

```dart
try { await pay(); } catch (error, stack) { SiteGoose.captureError(error, stack); }
```

`errors: false` in `init` turns the automatic part off. Crashes inside native
code aren't seen, and a build with `--obfuscate` has unreadable names in its stacks.

## Consent

By default nothing is stored on the phone and a person is a new visitor each
day. If you ask people for consent, pass on the answer:

```dart
SiteGoose.setConsent(true);   // or false: everything stored is removed
```

After a yes, returning people are recognised (when returning visitors are on in your
site's privacy settings), `identify` works, and events that couldn't be sent
are kept on the phone until they can be, for up to three days.

```dart
SiteGoose.identify('42', traits: {'plan': 'pro'});  // your own ID, never an email
```

To let someone switch counting off altogether, call `SiteGoose.setEnabled(false)`
each time your app starts.

## Links into the app

Pass on a link that opened the app, and its `utm_` tags become the visit's
campaign: `SiteGoose.openedFrom(uri)`.

## Good to know

- Events are sent every 10 seconds, and when the app goes to the background.
- A visit ends after 30 minutes without use.
- In a debug build, what goes wrong is printed as `[sitegoose] …`.

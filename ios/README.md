# SiteGoose for iPhone and iPad

Screens, events, purchases, time on screen and errors from your iPhone or iPad
app, in your [SiteGoose](https://sitegoose.com) dashboard next to your website.

For apps written in Swift or Objective-C, with SwiftUI or UIKit. iOS 13 and
later, no dependencies.

## 1. List your app

In SiteGoose, open **Site settings → Installation → Mobile apps** and add your
app's bundle ID. Until it is on that list, what it sends is refused.

## 2. Install

In Xcode: **File → Add Package Dependencies…**, paste this address, and click **Add Package**:

```
https://github.com/StevieC87/Sitegoose-Packages
```

## 3. Start it

SwiftUI:

```swift
import SiteGoose

@main
struct MyApp: App {
    init() {
        SiteGoose.start(siteId: "YOUR_SITE_ID", endpoint: "https://YOUR_COLLECTOR_URL")
    }
    var body: some Scene { WindowGroup { ContentView() } }
}
```

UIKit: the same line in `application(_:didFinishLaunchingWithOptions:)`.
The app's ID and version are read by themselves.

## 4. Count screens

SwiftUI:

```swift
CartView().siteGooseScreen("Cart")
```

UIKit:

```swift
override func viewDidAppear(_ animated: Bool) {
    super.viewDidAppear(animated)
    SiteGoose.screen("Cart")
}
```

## Events and purchases

```swift
SiteGoose.track("signup", label: "free plan", properties: ["plan": "free"])
SiteGoose.purchase(orderId: "A-1001", amount: 49.9, currency: "EUR", items: [["name": "Mug", "quantity": 2, "price": 9.95]])
```

## Errors

Send the errors you catch:

```swift
do { try pay() } catch { SiteGoose.captureError(error) }
```

Crashes are reported by themselves (`errors: false` in `start` turns that off):

- An Objective-C exception is sent as it happens, with what came just before it.
- Swift's own crashes, such as a forced `nil` or an index out of range, come
  from Apple's crash report, which iOS hands over the next time the app starts
  (iOS 14 and later, on a real iPhone: the simulator makes none). They name your
  app and a place in it, such as `Shop + 0x1a2c`. To get the line, with the
  dSYM of that version: `atos -o Shop.app.dSYM -arch arm64 -offset 0x1a2c`.

## Consent

By default nothing is stored on the phone and a person is a new visitor each
day. If you ask people for consent, pass on the answer:

```swift
SiteGoose.setConsent(true)   // or false: everything stored is removed
```

After a yes, returning people are recognised (when returning visitors are on in your
site's privacy settings), `identify` works, and events that couldn't be sent
are kept on the phone until they can be, for up to three days.

```swift
SiteGoose.identify("42", traits: ["plan": "pro"])  // your own ID, never an email
```

To let someone switch counting off altogether, call `SiteGoose.setEnabled(false)`
each time your app starts, right after `start`.

## Links into the app

```swift
ContentView().onOpenURL { SiteGoose.openedFrom($0) }
```

The link's `utm_` tags become the visit's campaign.

## Objective-C

```objc
@import SiteGoose;

[SiteGoose startWithSiteId:@"YOUR_SITE_ID" endpoint:@"https://YOUR_COLLECTOR_URL"];
[SiteGoose screen:@"Cart"];
[SiteGoose track:@"signup" properties:@{ @"plan": @"free" }];
```

## Good to know

- Call it from any thread. Events are sent every 10 seconds, and when the app goes to the background.
- A visit ends after 30 minutes without use.
- In debug builds, what goes wrong is in Xcode's console as `[sitegoose] …`.
- The package carries Apple's privacy manifest. Your App Store privacy answers need to mention analytics as well.

## Publishing (us)

`Package.swift` is at the top of the repository, where Xcode looks for it.
A release is a version tag on it: `git tag 0.1.0 && git push origin 0.1.0`.

# SiteGoose for Android

Screens, events, purchases, time on screen and crashes from your Android app, in
your [SiteGoose](https://sitegoose.com) dashboard next to your website.

For apps written in Kotlin or Java. Android 5.0 and later, no dependencies.

## 1. List your app

In SiteGoose, open **Site settings → Installation → Mobile apps** and add your
app's package name (its `applicationId`). Until it is on that list, what it
sends is refused. A debug build with its own `applicationIdSuffix` is another app: list it too.

## 2. Install

In your app's `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.sitegoose:sitegoose-android:0.1.0")
}
```

## 3. Start it, in your Application class

```kotlin
import com.sitegoose.android.SiteGoose

class MyApp : Application() {
    override fun onCreate() {
        super.onCreate()
        SiteGoose.start(this, SiteGoose.Options("YOUR_SITE_ID", "https://YOUR_COLLECTOR_URL"))
    }
}
```

In Java it's the same with `new SiteGoose.Options(…)`. If the class is new, name it in
`AndroidManifest.xml`: `<application android:name=".MyApp" …>`. The app's ID and
version are read by themselves.

## 4. Count screens

**An activity per screen:** add `.activityScreens(true)` to the options.
`CheckoutActivity` is counted as `Checkout`.

**Jetpack Compose**, with Navigation:

```kotlin
val entry by navController.currentBackStackEntryAsState()
LaunchedEffect(entry) { entry?.destination?.route?.let { SiteGoose.screen(it) } }
```

**Anything else**, such as fragments: call `SiteGoose.screen("Cart")` when one opens.

## Events and purchases

```kotlin
import com.sitegoose.android.*

SiteGoose.track("signup", Event().label("free plan").property("plan", "free"))
SiteGoose.purchase(Purchase(49.9, "EUR").orderId("A-1001").item("Mug", 2, 9.95))
```

## Errors

Crashes are reported by themselves, with the screens and events just before
them. Send the errors you catch:

```kotlin
try { pay() } catch (error: IOException) { SiteGoose.captureError(error) }
```

`.errors(false)` in the options turns the automatic part off. Crashes in C or
C++ code and "app isn't responding" aren't seen. In an app shrunk by R8, a stack
trace has R8's short names.

## Consent

By default nothing is stored on the phone and a person is a new visitor each
day. If you ask people for consent, pass on the answer:

```kotlin
SiteGoose.setConsent(true)   // or false: everything stored is removed
```

After a yes, returning people are recognised (when returning visitors are on in your
site's privacy settings), `identify` works, and events that couldn't be sent
are kept on the phone until they can be, for up to three days.

```kotlin
SiteGoose.identify("42", mapOf("plan" to "pro"))  // your own ID, never an email
```

To let someone switch counting off altogether, call `SiteGoose.setEnabled(false)`
each time your app starts, right after `start`.

## Links into the app

`utm_` tags of a link that opens an activity are read by themselves. For a link
that reaches one already open:

```kotlin
override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    SiteGoose.openedFrom(intent.dataString)
}
```

## Good to know

- Call it from any thread. Events are sent every 10 seconds, and when the app goes to the background.
- A visit ends after 30 minutes without use.
- In debug builds, what goes wrong is in Logcat under `sitegoose`.

## Publishing (us)

1. `./gradlew :sitegoose:testReleaseUnitTest`
2. `./gradlew :sitegoose:publishReleasePublicationToBundleRepository -Psign` signs with your GPG key and
   writes `sitegoose/build/bundle/`.
3. In that folder, `zip -r bundle.zip com -x "*maven-metadata*"`, and upload the zip at https://central.sonatype.com/publishing.

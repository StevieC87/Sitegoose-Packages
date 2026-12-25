package com.sitegoose.android;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Your app's analytics. Call {@link #start} once in your Application's
 * onCreate, then the rest anywhere, on any thread. Nothing here throws, or
 * waits for the network.
 */
public final class SiteGoose {
    private static final long CRASH_WAIT_MS = 2000;

    private static volatile Client client;
    private static volatile AndroidPhone phone;

    private SiteGoose() {}

    /** What the app is started with. Only the site ID and the endpoint are needed. */
    public static final class Options {
        final String siteId;
        final String endpoint;
        String appId;
        String appVersion;
        boolean activityScreens;
        boolean errors = true;
        Boolean debug;

        /** Both are in SiteGoose under Site settings → Installation → Mobile apps. */
        public Options(String siteId, String endpoint) {
            this.siteId = siteId;
            this.endpoint = endpoint;
        }

        /** Counts a screen for every activity that opens: CheckoutActivity is "Checkout". Off unless asked. */
        public Options activityScreens(boolean on) {
            activityScreens = on;
            return this;
        }

        /** False: crashes aren't reported by themselves. */
        public Options errors(boolean on) {
            errors = on;
            return this;
        }

        /** The app's own applicationId unless given. */
        public Options appId(String id) {
            appId = id;
            return this;
        }

        /** The app's own versionName unless given. */
        public Options appVersion(String version) {
            appVersion = version;
            return this;
        }

        /** What goes wrong is written to Logcat under "sitegoose". On in debug builds unless given. */
        public Options debug(boolean on) {
            debug = on;
            return this;
        }
    }

    public static synchronized void start(Context context, Options options) {
        if (client != null) return;
        try {
            Context app = context.getApplicationContext() == null ? context : context.getApplicationContext();
            boolean debug = options.debug != null ? options.debug : (app.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            phone = new AndroidPhone(app, debug);
            Client made = new Client(phone, options.siteId, options.appId != null ? options.appId : app.getPackageName(),
                options.endpoint, options.appVersion != null ? options.appVersion : versionOf(app));
            // Before anything else reaches the client's thread.
            phone.post(made::restore);
            client = made;
            if (app instanceof Application) ((Application) app).registerActivityLifecycleCallbacks(new Activities(options.activityScreens));
            if (options.errors) catchCrashes();
        } catch (RuntimeException error) {
            Log.w("sitegoose", "could not start", error);
        }
    }

    /** A screen opened. */
    public static void screen(String name) {
        screen(name, null);
    }

    public static void screen(String name, String title) {
        run(it -> it.screen(name, title));
    }

    public static void track(String name) {
        track(name, new Event());
    }

    public static void track(String name, Event event) {
        send(name, event == null ? new Event().fields : event.fields);
    }

    public static void purchase(Purchase purchase) {
        if (purchase != null) send("purchase", purchase.fields);
    }

    /** Your own ID for the signed-in person, never an email. Works after setConsent(true). */
    public static void identify(String userId) {
        identify(userId, null);
    }

    public static void identify(String userId, Map<String, ?> traits) {
        JSONObject copy = traits == null ? null : copy("identify", traits);
        if (traits == null || copy != null) run(it -> it.identify(userId, copy));
    }

    /** An error your code caught. */
    public static void captureError(Throwable error) {
        run(it -> it.captureError(error, "handled"));
    }

    /**
     * A link the app was opened with: its utm_ tags become the visit's
     * campaign. The one that starts an activity is read by itself; call this
     * from onNewIntent.
     */
    public static void openedFrom(String link) {
        if (link != null) run(it -> it.openedFrom(link));
    }

    /**
     * The person's answer to your consent question. After a yes, returning
     * people are recognised, identify() works, and events that couldn't be sent
     * are kept on the phone. A no removes everything stored.
     */
    public static void setConsent(boolean agreed) {
        run(it -> it.setConsent(agreed));
    }

    /** False: count and send nothing. Remember the choice in your app and call this on each start. */
    public static void setEnabled(boolean on) {
        run(it -> it.setEnabled(on));
    }

    /** Send what is waiting now. */
    public static void flush() {
        run(it -> it.flush(null));
    }

    static void inFront(boolean yes) {
        run(it -> it.inFront(yes));
    }

    static void remade() {
        run(Client::remade);
    }

    private interface Work {
        void on(Client client);
    }

    private static void run(Work work) {
        Client it = client;
        if (it != null) phone.post(() -> work.on(it));
    }

    private static void send(String name, Map<String, Object> fields) {
        JSONObject copy = client == null ? null : copy(name, fields);
        if (copy != null) run(it -> it.track(name, copy));
    }

    // Made on the caller's thread: the app may change its values right after.
    private static JSONObject copy(String name, Map<String, ?> from) {
        try {
            return Json.copy(from);
        } catch (JSONException | RuntimeException error) {
            if (phone != null) phone.log(name + " was dropped: " + error.getMessage());
            return null;
        }
    }

    // The app closes when the handler that was there is done, so the report
    // gets two seconds to leave first. After consent it is on the phone as well,
    // and goes with the next start if it didn't.
    private static void catchCrashes() {
        Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> {
            try {
                CountDownLatch sent = new CountDownLatch(1);
                run(it -> {
                    it.captureError(error, "error");
                    it.keepNow();
                    it.flush(sent::countDown);
                });
                sent.await(CRASH_WAIT_MS, TimeUnit.MILLISECONDS);
            } catch (Throwable ignored) {
                // The app's own crash is what counts.
            }
            if (previous != null) previous.uncaughtException(thread, error);
        });
    }

    private static String versionOf(Context context) {
        try {
            PackageManager packages = context.getPackageManager();
            String name = context.getPackageName();
            String version = Build.VERSION.SDK_INT >= 33
                ? packages.getPackageInfo(name, PackageManager.PackageInfoFlags.of(0)).versionName
                : packages.getPackageInfo(name, 0).versionName;
            return version == null ? "" : version;
        } catch (PackageManager.NameNotFoundException | RuntimeException error) {
            return "";
        }
    }
}

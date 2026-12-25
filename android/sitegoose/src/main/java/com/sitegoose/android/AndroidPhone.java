package com.sitegoose.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.DisplayMetrics;
import android.util.Log;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONException;
import org.json.JSONObject;

/** The real phone: its own thread, network and preferences. */
final class AndroidPhone implements Phone {
    private final Context context;
    private final boolean debug;
    private final Handler handler;
    // Apart from the client's thread, so a slow network never holds up a crash report.
    private final ExecutorService network = Executors.newSingleThreadExecutor(work -> {
        Thread thread = new Thread(work, "sitegoose-network");
        thread.setDaemon(true);
        return thread;
    });
    private SharedPreferences preferences;

    AndroidPhone(Context context, boolean debug) {
        this.context = context;
        this.debug = debug;
        HandlerThread thread = new HandlerThread("sitegoose");
        thread.start();
        handler = new Handler(thread.getLooper());
    }

    @Override public long now() {
        return System.currentTimeMillis();
    }

    @Override public JSONObject device() throws JSONException {
        DisplayMetrics metrics = context.getResources().getDisplayMetrics();
        Configuration configuration = context.getResources().getConfiguration();
        return new JSONObject()
            .put("os_version", Build.VERSION.RELEASE)
            .put("model", Build.MODEL)
            .put("width", Math.round(metrics.widthPixels / metrics.density))
            .put("height", Math.round(metrics.heightPixels / metrics.density))
            .put("language", Locale.getDefault().toLanguageTag())
            .put("tablet", configuration.smallestScreenWidthDp >= 600);
    }

    @Override public void post(Runnable work) {
        handler.post(safe(work));
    }

    @Override public Runnable later(Runnable work, long ms) {
        Runnable safe = safe(work);
        handler.postDelayed(safe, ms);
        return () -> handler.removeCallbacks(safe);
    }

    // An exception on this thread would close the app. Storage throws one, for
    // example, before the phone is first unlocked.
    private Runnable safe(Runnable work) {
        return () -> {
            try {
                work.run();
            } catch (RuntimeException error) {
                log(String.valueOf(error));
            }
        };
    }

    @Override public void send(String url, String body, Reply reply) {
        network.execute(() -> {
            int status = 0;
            int retryAfter = 0;
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL(url).openConnection();
                connection.setConnectTimeout(10_000);
                connection.setReadTimeout(20_000);
                connection.setRequestMethod("POST");
                // Followed, it would arrive as a GET with nothing in it.
                connection.setInstanceFollowRedirects(false);
                connection.setRequestProperty("Content-Type", "application/json");
                connection.setDoOutput(true);
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                connection.setFixedLengthStreamingMode(bytes.length);
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(bytes);
                }
                int answered = connection.getResponseCode();
                retryAfter = connection.getHeaderFieldInt("Retry-After", 0);
                // Read to its end, so the connection is used again.
                try (InputStream in = answered >= 400 ? connection.getErrorStream() : connection.getInputStream()) {
                    byte[] rest = new byte[1024];
                    while (in != null && in.read(rest) >= 0) { }
                } catch (IOException ignored) {
                    // The status is all that matters.
                }
                status = answered;
            } catch (IOException | RuntimeException error) {
                // A RuntimeException is the phone refusing: no internet permission, or a bad address.
                if (debug) Log.w("sitegoose", String.valueOf(error));
            } finally {
                if (connection != null && status == 0) connection.disconnect();
            }
            int finalStatus = status;
            int finalRetryAfter = retryAfter;
            post(() -> reply.answered(finalStatus, finalRetryAfter));
        });
    }

    @Override public String read(String key) {
        return preferences().getString(key, null);
    }

    @Override public void write(String key, String value) {
        SharedPreferences.Editor editor = preferences().edit();
        if (value == null) editor.remove(key);
        else editor.putString(key, value);
        // Not apply(): this isn't the app's main thread, and the app may be about to close.
        editor.commit();
    }

    @Override public void log(String text) {
        if (debug) Log.w("sitegoose", text);
    }

    private SharedPreferences preferences() {
        if (preferences == null) preferences = context.getSharedPreferences("sitegoose", Context.MODE_PRIVATE);
        return preferences;
    }
}

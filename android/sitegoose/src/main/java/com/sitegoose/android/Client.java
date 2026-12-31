package com.sitegoose.android;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URLDecoder;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * The whole client, with nothing from Android in it: SiteGoose.java hands it a
 * Phone, so it can be tested in plain Java. The wire format is
 * sdk/protocols/app.md; sdk/react-native/src/client.js is the same client in
 * JavaScript, so a rule changed here changes there.
 *
 * Every method is called on one thread.
 */
final class Client {
    private static final int BATCH = 50;
    private static final int QUEUE_MAX = 1000;
    private static final long SEND_EVERY_MS = 10_000;
    private static final long RETRY_FIRST_MS = 10_000;
    private static final long RETRY_MAX_MS = 5 * 60_000;
    private static final long VISIT_GAP_MS = 30 * 60_000;
    // The collector refuses anything older.
    private static final long LATE_MAX_MS = 72 * 60 * 60_000L;
    // A longer stay on one screen is a phone left on the table.
    private static final long ENGAGED_MAX_MS = 30 * 60_000;
    private static final int ERRORS_PER_SCREEN = 10;
    private static final int CRUMBS = 20;
    private static final long REMADE_MS = 3000;
    private static final int STACK_MAX = 4000;

    static final String CONSENT = "consent";
    static final String VISITOR = "visitor";
    static final String QUEUE = "queue";

    private static final class Crumb {
        final String type;
        final String text;
        final long at;

        Crumb(String type, String text, long at) {
            this.type = type;
            this.text = text;
            this.at = at;
        }
    }

    private interface Work {
        void run() throws JSONException;
    }

    private final Phone phone;
    private final String siteId;
    private final String appId;
    private final String appVersion;
    private final String url;
    private final boolean ready;
    private final SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);

    private boolean enabled;
    private boolean consent;
    private String visitor = "";
    private List<JSONObject> queue = new ArrayList<>();
    private String session = "";
    private long lastActive;
    private String screen;
    private String title = "";
    private JSONObject campaign; // of a link, waiting for the visit's next screen
    private long visibleSince = -1; // when the current screen came into view, -1 in the background
    private int screenErrors;
    private long remadeAt = -REMADE_MS;
    private final ArrayDeque<Crumb> crumbs = new ArrayDeque<>();
    private Runnable cancelTimer;
    private boolean sending;
    private boolean writing;
    private int failures;
    private long waitUntil;
    private final List<Runnable> whenSent = new ArrayList<>();

    Client(Phone phone, String siteId, String appId, String endpoint, String appVersion) {
        this.phone = phone;
        this.siteId = siteId == null ? "" : siteId;
        this.appId = appId == null ? "" : appId;
        this.appVersion = appVersion == null ? "" : appVersion;
        String base = endpoint == null ? "" : endpoint;
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        url = base + "/collectanalytics/app";
        ready = !this.siteId.isEmpty() && !this.appId.isEmpty() && !base.isEmpty();
        enabled = ready;
        iso.setTimeZone(TimeZone.getTimeZone("UTC"));
        if (!ready) phone.log("siteId and endpoint are required: nothing is sent");
    }

    /** What an earlier run left: consent, the visitor and events never sent. */
    void restore() {
        guard(() -> {
            if (!"yes".equals(phone.read(CONSENT))) return;
            consent = true;
            visitor = phone.read(VISITOR);
            if (visitor == null || visitor.isEmpty()) {
                visitor = UUID.randomUUID().toString();
                phone.write(VISITOR, visitor);
            }
            String kept = phone.read(QUEUE);
            JSONArray old = new JSONArray(kept == null ? "[]" : kept);
            for (int i = 0; i < old.length(); i++) {
                JSONObject event = old.optJSONObject(i);
                if (event != null) queue.add(event);
            }
            schedule();
        });
    }

    void screen(String name, String newTitle) {
        guard(() -> {
            String next = name == null || name.trim().isEmpty() ? "Home" : name.trim();
            boolean remade = Math.abs(phone.now() - remadeAt) < REMADE_MS;
            remadeAt = -REMADE_MS;
            if (remade && next.equals(screen)) return;
            countEngaged();
            touch(true);
            screen = next;
            title = newTitle == null ? "" : newTitle;
            visibleSince = phone.now();
            recordScreen();
            crumb("navigation", screen);
        });
    }

    /**
     * Android makes a screen again when the phone is turned or its settings
     * change, and the app says it opened once more. That one isn't counted.
     */
    void remade() {
        remadeAt = phone.now();
    }

    /** details: already copied (Json.copy). */
    void track(String name, JSONObject details) {
        guard(() -> {
            String text = name == null ? "" : name.trim();
            if (text.isEmpty()) return;
            touch(false);
            push(details.put("type", "event").put("name", text));
            crumb("note", text);
        });
    }

    void identify(String userId, JSONObject traits) {
        guard(() -> {
            // Tying visits to a person needs their consent, as on the website.
            if (!consent) {
                phone.log("identify() waits for setConsent(true)");
                return;
            }
            String id = userId == null ? "" : userId.trim();
            if (id.isEmpty() || id.contains("@")) {
                phone.log("identify() takes your own user ID, not an email address");
                return;
            }
            touch(false);
            JSONObject event = new JSONObject().put("type", "identify").put("user_id", id);
            push(traits == null ? event : event.put("traits", traits));
        });
    }

    /** kind: "error" when nothing caught it, "handled" when the app did. */
    void captureError(Throwable error, String kind) {
        guard(() -> {
            // The one that closes the app is always worth sending.
            boolean crash = "error".equals(kind);
            screenErrors++;
            if (screenErrors > ERRORS_PER_SCREEN && !crash) return;
            touch(false);
            // The app is closing: the time on this screen has no later moment to go.
            if (crash) countEngaged();
            long now = phone.now();
            JSONArray before = new JSONArray();
            for (Crumb crumb : crumbs) {
                before.put(new JSONObject().put("type", crumb.type).put("text", crumb.text).put("ms", Math.max(0, now - crumb.at)));
            }
            String message = error == null || error.getMessage() == null ? "" : error.getMessage();
            String type = error == null ? "Error" : error.getClass().getName();
            push(new JSONObject()
                .put("type", "error")
                .put("kind", kind)
                .put("message", cut(message.isEmpty() ? type : message, 500))
                .put("error_type", type)
                .put("stack", stackOf(error))
                .put("breadcrumbs", before));
        });
    }

    /**
     * The link the app was opened with: its utm_ tags belong to the visit. It
     * may be known only after the first screen was counted, so an unsent screen
     * of this visit takes them.
     */
    void openedFrom(String link) {
        guard(() -> {
            JSONObject found = campaignOf(link);
            if (found == null) return;
            if (!sending) {
                for (JSONObject event : queue) {
                    if (!"screen".equals(event.optString("type")) || !session.equals(event.optString("session_id"))) continue;
                    if (event.has("campaign")) break;
                    event.put("campaign", found);
                    keepQueue();
                    return;
                }
            }
            campaign = found;
        });
    }

    /**
     * The person's answer to the app's consent question. Yes: a lasting visitor
     * ID, identify(), and unsent events kept on the phone. No: all of it removed.
     */
    void setConsent(boolean yes) {
        consent = yes;
        if (!yes) {
            visitor = "";
            for (Iterator<JSONObject> each = queue.iterator(); each.hasNext();) {
                if ("identify".equals(each.next().optString("type"))) each.remove();
            }
            for (String key : Arrays.asList(CONSENT, VISITOR, QUEUE)) phone.write(key, null);
            return;
        }
        if (visitor.isEmpty()) {
            visitor = UUID.randomUUID().toString();
            phone.write(VISITOR, visitor);
            phone.write(CONSENT, "yes");
        }
        keepQueue();
    }

    /**
     * Off: nothing is counted or sent, and what was waiting is dropped. The app
     * remembers the choice and calls this again on its next start.
     */
    void setEnabled(boolean on) {
        enabled = ready && on;
        if (enabled) {
            if (screen != null) visibleSince = phone.now();
            return;
        }
        queue.clear();
        crumbs.clear();
        session = "";
        visibleSince = -1;
        stopTimer();
        keepQueue();
    }

    void inFront(boolean yes) {
        guard(() -> {
            if (yes) {
                if (visibleSince >= 0) return;
                visibleSince = phone.now();
                if (screen != null) touch(false);
                flush(null);
            } else if (visibleSince >= 0) {
                countEngaged();
                visibleSince = -1;
                lastActive = phone.now();
                flush(null);
            }
        });
    }

    /** done, if any, runs once there is nothing left to send now. */
    void flush(Runnable done) {
        if (done != null) whenSent.add(done);
        if (sending) return;
        stopTimer();
        sendNext();
    }

    /** The queue as it is now, for an app about to close. */
    void keepNow() {
        if (consent) phone.write(QUEUE, new JSONArray(queue).toString());
    }

    // Analytics must never be what breaks the app.
    private void guard(Work work) {
        if (!enabled) return;
        try {
            work.run();
        } catch (JSONException | RuntimeException error) {
            phone.log(String.valueOf(error));
        }
    }

    // Kept on the phone only once the person agreed. Many changes in a row are
    // one write, of the queue as it then is.
    private void keepQueue() {
        if (!consent || writing) return;
        writing = true;
        phone.post(() -> {
            writing = false;
            keepNow();
        });
    }

    private void push(JSONObject event) throws JSONException {
        queue.add(event
            .put("id", UUID.randomUUID().toString())
            .put("session_id", session)
            .put("at", iso.format(phone.now()))
            .put("screen", screen == null ? "Home" : screen));
        if (queue.size() > QUEUE_MAX) queue = new ArrayList<>(queue.subList(queue.size() - QUEUE_MAX, queue.size()));
        keepQueue();
        if (queue.size() >= BATCH && phone.now() >= waitUntil) flush(null);
        else schedule();
    }

    private void crumb(String type, String text) {
        crumbs.add(new Crumb(type, text, phone.now()));
        if (crumbs.size() > CRUMBS) crumbs.remove();
    }

    // Time on the screen since it came into view or was last counted.
    private void countEngaged() throws JSONException {
        if (visibleSince < 0 || screen == null) return;
        long now = phone.now();
        long ms = Math.min(now - visibleSince, ENGAGED_MAX_MS);
        visibleSince = now;
        if (ms >= 1000) push(new JSONObject().put("type", "engagement").put("engaged_ms", ms));
    }

    private void recordScreen() throws JSONException {
        JSONObject event = new JSONObject().put("type", "screen");
        if (!title.isEmpty()) event.put("title", title);
        if (campaign != null) event.put("campaign", campaign);
        push(event);
        campaign = null;
        screenErrors = 0;
    }

    // The visit this moment belongs to: a new one after 30 quiet minutes. It
    // starts with the screen that is open, or it would have no page to count.
    private void touch(boolean screenFollows) throws JSONException {
        long now = phone.now();
        boolean fresh = session.isEmpty() || now - lastActive > VISIT_GAP_MS;
        lastActive = now;
        if (!fresh) return;
        session = UUID.randomUUID().toString();
        if (visibleSince >= 0) visibleSince = now;
        if (screen != null && !screenFollows) recordScreen();
    }

    private void schedule() {
        if (cancelTimer != null || sending || queue.isEmpty() || !enabled) return;
        cancelTimer = phone.later(() -> {
            cancelTimer = null;
            flush(null);
        }, Math.max(SEND_EVERY_MS, waitUntil - phone.now()));
    }

    private void stopTimer() {
        if (cancelTimer != null) cancelTimer.run();
        cancelTimer = null;
    }

    private void sendNext() {
        long now = phone.now();
        if (enabled && now >= waitUntil) {
            for (Iterator<JSONObject> each = queue.iterator(); each.hasNext();) {
                if (now - timeOf(each.next()) > LATE_MAX_MS) each.remove();
            }
        }
        if (!enabled || now < waitUntil || queue.isEmpty()) {
            sent();
            return;
        }
        List<JSONObject> batch = new ArrayList<>(queue.subList(0, Math.min(BATCH, queue.size())));
        String body;
        try {
            JSONObject json = new JSONObject()
                .put("site_id", siteId)
                .put("app_id", appId)
                .put("platform", "android")
                .put("sent_at", iso.format(now))
                .put("device", phone.device().put("app_version", appVersion))
                .put("events", new JSONArray(batch));
            if (consent && !visitor.isEmpty()) json.put("visitor", visitor);
            body = json.toString();
        } catch (JSONException | RuntimeException error) {
            phone.log(String.valueOf(error));
            queue.removeAll(batch);
            sent();
            return;
        }
        sending = true;
        phone.send(url, body, (status, retryAfter) -> {
            sending = false;
            if (status == 0 || status == 429 || status >= 500) {
                failures++;
                phone.log(status == 0 ? url + " could not be reached: trying again later" : "the collector answered " + status + ": trying again later");
                long backoff = Math.min(RETRY_FIRST_MS << Math.min(failures - 1, 10), RETRY_MAX_MS);
                waitUntil = phone.now() + Math.max(retryAfter * 1000L, backoff);
                sent();
                return;
            }
            failures = 0;
            // Refused for good: sending it again would only be refused again.
            if (status == 403) phone.log(appId + " isn't on this site's list of apps. Add it in Site settings → Installation → Mobile apps");
            else if (status >= 300) phone.log(batch.size() + " events refused (" + status + ")");
            queue.removeAll(batch);
            sendNext();
        });
    }

    private void sent() {
        keepQueue();
        schedule();
        List<Runnable> waiting = new ArrayList<>(whenSent);
        whenSent.clear();
        for (Runnable done : waiting) done.run();
    }

    // One it can't read is dropped as too old.
    private long timeOf(JSONObject event) {
        try {
            return iso.parse(event.optString("at")).getTime();
        } catch (ParseException error) {
            return 0;
        }
    }

    private static String cut(String text, int length) {
        return text.length() > length ? text.substring(0, length) : text;
    }

    // What really went wrong is Android's last "Caused by", often past what fits.
    static String stackOf(Throwable error) {
        if (error == null) return "";
        StringWriter text = new StringWriter();
        error.printStackTrace(new PrintWriter(text, true));
        String stack = text.toString();
        int cause = stack.lastIndexOf("Caused by: ");
        if (stack.length() <= STACK_MAX || cause < STACK_MAX / 2) return cut(stack, STACK_MAX);
        return stack.substring(0, STACK_MAX / 2 - 5) + "\n...\n" + cut(stack.substring(cause), STACK_MAX / 2);
    }

    /** The utm_ tags of a link, or null. */
    static JSONObject campaignOf(String link) throws JSONException {
        if (link == null) return null;
        String text = link.split("#", 2)[0];
        int start = text.indexOf('?');
        if (start < 0) return null;
        Map<String, Object> found = new HashMap<>();
        List<String> keys = Arrays.asList("utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content");
        for (String pair : text.substring(start + 1).split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length < 2 || !keys.contains(parts[0])) continue;
            try {
                String value = URLDecoder.decode(parts[1], "UTF-8").trim();
                if (!value.isEmpty()) found.put(parts[0].substring(4), value);
            } catch (java.io.UnsupportedEncodingException | IllegalArgumentException error) {
                // A badly encoded value is left out.
            }
        }
        return found.isEmpty() ? null : new JSONObject(found);
    }
}

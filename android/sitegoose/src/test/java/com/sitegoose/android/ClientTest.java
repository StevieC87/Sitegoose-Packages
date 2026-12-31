package com.sitegoose.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.math.BigDecimal;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.junit.Test;

public class ClientTest {
    private static final long MINUTE = 60_000;

    /** A phone whose clock, timers and network the test moves. */
    private static final class Fake implements Phone {
        long time = 1_798_192_800_000L;
        int status = 202;
        int retryAfter;
        boolean slow; // the answer waits for answer()
        final Map<String, String> stored;
        final List<JSONObject> sent = new ArrayList<>();
        final List<String> log = new ArrayList<>();
        final ArrayDeque<Runnable> posted = new ArrayDeque<>();
        final Map<Runnable, Long> timers = new HashMap<>();
        final ArrayDeque<Reply> replies = new ArrayDeque<>();
        final Client client;

        Fake(Map<String, String> stored) {
            this.stored = stored;
            client = new Client(this, "site", "com.acme", "https://t.example.com/", "2.1");
            client.restore();
        }

        Fake() {
            this(new HashMap<>());
        }

        @Override public long now() { return time; }
        @Override public JSONObject device() throws JSONException { return new JSONObject().put("os_version", "16"); }
        @Override public void post(Runnable work) { posted.add(work); }
        @Override public Runnable later(Runnable work, long ms) {
            timers.put(work, time + ms);
            return () -> timers.remove(work);
        }
        @Override public void send(String url, String body, Reply reply) {
            assertEquals("https://t.example.com/collectanalytics/app", url);
            try {
                sent.add(new JSONObject(body));
            } catch (JSONException error) {
                throw new AssertionError(error);
            }
            replies.add(reply);
            if (!slow) posted.add(this::answer);
        }
        @Override public String read(String key) { return stored.get(key); }
        @Override public void write(String key, String value) {
            if (value == null) stored.remove(key);
            else stored.put(key, value);
        }
        @Override public void log(String text) { log.add(text); }

        void answer() { replies.remove().answered(status, retryAfter); }

        void settle() {
            while (!posted.isEmpty()) posted.remove().run();
        }

        void flush() {
            client.flush(null);
            settle();
        }

        void pass(long ms) {
            time += ms;
            for (Runnable timer : new ArrayList<>(timers.keySet())) {
                if (timers.get(timer) <= time) {
                    timers.remove(timer);
                    timer.run();
                }
            }
            settle();
        }

        List<JSONObject> events() throws JSONException {
            List<JSONObject> all = new ArrayList<>();
            for (JSONObject batch : sent) {
                JSONArray events = batch.getJSONArray("events");
                for (int i = 0; i < events.length(); i++) all.add(events.getJSONObject(i));
            }
            return all;
        }

        /** "type:screen" or "type:name" of every event sent. */
        List<String> seen() throws JSONException {
            List<String> all = new ArrayList<>();
            for (JSONObject event : events()) all.add(event.getString("type") + ":" + event.optString("name", event.getString("screen")));
            return all;
        }

        List<JSONObject> events(String type) throws JSONException {
            List<JSONObject> some = new ArrayList<>();
            for (JSONObject event : events()) if (type.equals(event.getString("type"))) some.add(event);
            return some;
        }

        Set<String> sessions() throws JSONException {
            Set<String> all = new HashSet<>();
            for (JSONObject event : events()) all.add(event.getString("session_id"));
            return all;
        }
    }

    private static JSONObject details(Object... pairs) throws JSONException {
        JSONObject details = new JSONObject();
        for (int i = 0; i < pairs.length; i += 2) details.put((String) pairs[i], pairs[i + 1]);
        return details;
    }

    @Test public void countsScreensTheTimeOnThemAndEventsInOneBatch() throws JSONException {
        Fake it = new Fake();
        it.client.inFront(true);
        it.client.screen("Home", "Welcome");
        it.time += 5000;
        it.client.screen("Cart", null);
        it.client.track("purchase", Json.copy(new Purchase(49.9, "EUR").orderId("7").item("Mug", 2, 9.95).fields));
        it.flush();
        assertEquals(1, it.sent.size());
        JSONObject batch = it.sent.get(0);
        assertEquals("site com.acme android 2.1 16", batch.getString("site_id") + " " + batch.getString("app_id") + " " + batch.getString("platform")
            + " " + batch.getJSONObject("device").getString("app_version") + " " + batch.getJSONObject("device").getString("os_version"));
        assertFalse(batch.has("visitor"));
        assertEquals(Arrays.asList("screen:Home", "engagement:Home", "screen:Cart", "event:purchase"), it.seen());
        assertEquals("Welcome", it.events().get(0).getString("title"));
        assertEquals(5000, it.events().get(1).getInt("engaged_ms"));
        JSONObject order = it.events().get(3);
        assertEquals("7 EUR", order.getString("transaction_id") + " " + order.getString("currency"));
        assertEquals(2, order.getJSONArray("items").getJSONObject(0).getInt("quantity"));
        assertEquals("2026-12-25T10:00:00.000Z", it.events().get(0).getString("at"));
        assertEquals(1, it.sessions().size());
    }

    @Test public void aVisitEndsAfterThirtyQuietMinutesAndTheNextStartsWithTheOpenScreen() throws JSONException {
        Fake it = new Fake();
        it.client.screen("Home", null);
        it.client.inFront(false);
        it.time += 31 * MINUTE;
        it.client.inFront(true);
        it.client.track("tapped", new JSONObject());
        it.flush();
        it.flush();
        assertEquals(Arrays.asList("screen:Home", "screen:Home", "event:tapped"), it.seen());
        assertNotEquals(it.events().get(0).getString("session_id"), it.events().get(1).getString("session_id"));
        assertEquals(it.events().get(1).getString("session_id"), it.events().get(2).getString("session_id"));
    }

    @Test public void aShortLookAtAnotherAppKeepsTheVisitAndIsNotCounted() throws JSONException {
        Fake it = new Fake();
        it.client.screen("Home", null);
        it.time += 4000;
        it.client.inFront(false);
        it.client.inFront(false);
        it.time += 10 * MINUTE;
        it.client.inFront(true);
        it.time += 2000;
        it.client.screen("Cart", null);
        it.settle();
        it.flush();
        List<Integer> times = new ArrayList<>();
        for (JSONObject event : it.events("engagement")) times.add(event.getInt("engaged_ms"));
        assertEquals(Arrays.asList(4000, 2000), times);
        assertEquals(1, it.sessions().size());
    }

    @Test public void aScreenMadeAgainByTurningThePhoneIsCountedOnce() throws JSONException {
        Fake it = new Fake();
        it.client.screen("Cart", null);
        it.client.remade();
        it.time += 200;
        it.client.screen("Cart", null);
        // The next one with the same name is another product, not the same screen.
        it.client.screen("Cart", null);
        it.client.remade();
        it.client.screen("Pay", null);
        it.client.remade();
        it.time += 5000;
        it.client.screen("Pay", null);
        it.flush();
        List<String> screens = new ArrayList<>();
        for (JSONObject event : it.events("screen")) screens.add(event.getString("screen"));
        assertEquals(Arrays.asList("Cart", "Cart", "Pay", "Pay"), screens);
    }

    @Test public void offlineEventsWaitKeepTheirIdsAndAreSentLater() throws JSONException {
        Fake it = new Fake();
        it.status = 0;
        it.client.screen("Home", null);
        it.pass(10_000);
        assertEquals(1, it.sent.size());
        it.pass(1000);
        assertEquals(1, it.sent.size());
        it.status = 202;
        it.pass(9000);
        assertEquals(2, it.sent.size());
        assertEquals(it.events().get(0).getString("id"), it.events().get(1).getString("id"));
        it.pass(MINUTE);
        assertEquals(2, it.sent.size());
    }

    @Test public void waitsAsLongAsTheServerAsksAndDropsWhatItRefusesForGood() throws JSONException {
        Fake it = new Fake();
        it.status = 429;
        it.retryAfter = 60;
        it.client.screen("Home", null);
        it.flush();
        it.flush();
        assertEquals(1, it.sent.size());
        it.status = 403;
        it.pass(MINUTE);
        assertEquals(2, it.sent.size());
        assertTrue(it.log.get(it.log.size() - 1).startsWith("com.acme isn't on this site's list of apps"));
        it.pass(10 * MINUTE);
        assertEquals(2, it.sent.size());
    }

    @Test public void whatHappensDuringASendGoesWithTheNext() throws JSONException {
        Fake it = new Fake();
        it.slow = true;
        it.client.screen("Home", null);
        it.flush();
        it.client.screen("Cart", null);
        it.flush();
        assertEquals(1, it.sent.size());
        it.answer();
        assertEquals(Arrays.asList("screen:Home", "screen:Cart"), it.seen());
        it.answer();
        assertEquals(2, it.sent.size());
    }

    @Test public void anEventOverThreeDaysOldIsDropped() throws JSONException {
        Fake it = new Fake();
        it.status = 0;
        it.client.screen("Home", null);
        it.flush();
        it.time += 73 * 60 * MINUTE;
        it.status = 202;
        it.client.track("back", new JSONObject());
        it.flush();
        assertEquals(2, it.sent.get(1).getJSONArray("events").length());
        assertNotEquals(it.events().get(0).getString("id"), it.events().get(1).getString("id"));
    }

    @Test public void nothingIsKeptBeforeConsentAndEverythingGoesWithIt() throws JSONException {
        Map<String, String> stored = new HashMap<>();
        Fake it = new Fake(stored);
        it.status = 0;
        it.client.screen("Home", null);
        it.client.identify("42", null);
        it.flush();
        assertTrue(stored.isEmpty());
        assertTrue(it.events("identify").isEmpty());

        it.client.setConsent(true);
        it.client.identify("42", details("plan", "pro"));
        it.client.identify("sam@example.com", null);
        it.settle();
        assertEquals(2, new JSONArray(stored.get(Client.QUEUE)).length());

        // The app is closed and opened again, and says yes again as it does each time.
        Fake next = new Fake(stored);
        next.client.setConsent(true);
        next.client.screen("Home", null);
        next.flush();
        assertEquals(stored.get(Client.VISITOR), next.sent.get(0).getString("visitor"));
        assertEquals(Arrays.asList("screen:Home", "identify:Home", "screen:Home"), next.seen());
        assertEquals("[]", stored.get(Client.QUEUE));

        next.client.setConsent(false);
        next.client.screen("Cart", null);
        next.flush();
        assertTrue(stored.isEmpty());
        assertFalse(next.sent.get(1).has("visitor"));
    }

    @Test public void switchedOffItCountsKeepsAndSendsNothing() throws JSONException {
        Map<String, String> stored = new HashMap<>();
        stored.put(Client.CONSENT, "yes");
        stored.put(Client.VISITOR, "9c0d1f7e-6c0a-4a53-9a43-5d2b3f1f3d11");
        stored.put(Client.QUEUE, "[{\"type\":\"screen\",\"at\":\"2026-12-25T09:59:00.000Z\"}]");
        Fake it = new Fake(stored);
        it.client.setEnabled(false);
        it.client.screen("Home", null);
        it.flush();
        assertEquals(0, it.sent.size());
        assertEquals("[]", stored.get(Client.QUEUE));
        it.client.setEnabled(true);
        it.client.screen("Home", null);
        it.flush();
        assertEquals(1, it.events().size());
    }

    @Test public void brokenStorageCostsOnlyWhatWasStored() throws JSONException {
        Map<String, String> stored = new HashMap<>();
        stored.put(Client.CONSENT, "yes");
        stored.put(Client.QUEUE, "[{\"type\":");
        Fake it = new Fake(stored);
        it.client.screen("Home", null);
        it.flush();
        assertEquals(Collections.singletonList("screen:Home"), it.seen());
        assertEquals(stored.get(Client.VISITOR), it.sent.get(0).getString("visitor"));
    }

    @Test public void errorsCarryWhatCameBeforeAtMostTenAScreenButACrashAlwaysGoes() throws JSONException {
        Fake it = new Fake();
        it.client.screen("Cart", null);
        it.time += 500;
        for (int i = 0; i < 15; i++) it.client.captureError(new IllegalStateException("boom " + i), "handled");
        it.client.captureError(null, "handled");
        it.client.captureError(new NullPointerException(), "error");
        boolean[] done = { false };
        it.client.flush(() -> done[0] = true);
        assertFalse(done[0]);
        it.settle();
        assertTrue(done[0]);
        List<JSONObject> errors = it.events("error");
        assertEquals(11, errors.size());
        JSONObject first = errors.get(0);
        assertEquals("boom 0", first.getString("message"));
        assertEquals("java.lang.IllegalStateException", first.getString("error_type"));
        assertTrue(first.getString("stack").contains("ClientTest"));
        assertEquals(500, first.getJSONArray("breadcrumbs").getJSONObject(0).getInt("ms"));
        assertEquals("java.lang.NullPointerException error", errors.get(10).getString("message") + " " + errors.get(10).getString("kind"));
    }

    @Test public void aCrashTakesTheTimeOnItsScreenWithIt() throws JSONException {
        Fake it = new Fake();
        it.client.screen("Cart", null);
        it.time += 7000;
        it.client.captureError(new IllegalStateException(), "handled");
        it.client.captureError(new NullPointerException(), "error");
        it.client.flush(null);
        it.settle();
        assertEquals(1, it.events("engagement").size());
        assertEquals(7000, it.events("engagement").get(0).getInt("engaged_ms"));
    }

    @Test public void aLongStackKeepsItsCause() throws JSONException {
        Throwable cause = new IllegalArgumentException("the real one");
        Throwable error = cause;
        for (int i = 0; i < 60; i++) error = new RuntimeException("wrapped " + i, error);
        String stack = Client.stackOf(error);
        assertTrue(stack.length() <= 4000);
        assertTrue(stack.startsWith("java.lang.RuntimeException: wrapped 59"));
        assertTrue(stack.contains("Caused by: java.lang.IllegalArgumentException: the real one"));
    }

    @Test public void aLinksTagsGoOnTheVisitsFirstScreenBeforeOrAfterIt() throws JSONException {
        JSONObject found = Client.campaignOf("shop://x?a=1&utm_source=news+letter&utm_campaign=xmas%20sale&utm_medium=%#utm_term=no");
        assertEquals("news letter/xmas sale/2", found.getString("source") + "/" + found.getString("campaign") + "/" + found.length());
        assertNull(Client.campaignOf(null));
        assertNull(Client.campaignOf("shop://x"));
        for (boolean linkFirst : new boolean[] { true, false }) {
            Fake it = new Fake();
            if (linkFirst) it.client.openedFrom("https://a.com/?utm_source=mail");
            it.client.screen("Home", null);
            if (!linkFirst) it.client.openedFrom("https://a.com/?utm_source=mail");
            it.client.screen("Cart", null);
            it.flush();
            assertEquals("mail", it.events().get(0).getJSONObject("campaign").getString("source"));
            assertFalse(it.events().get(1).has("campaign"));
        }
    }

    @Test public void onlyWhatCanBeSentIsCopied() throws JSONException {
        Map<String, Object> properties = new HashMap<>();
        properties.put("total", new BigDecimal("49.90"));
        properties.put("tags", new String[] { "a", "b" });
        properties.put("none", null);
        JSONObject copy = new JSONObject(Json.copy(properties).toString());
        assertEquals(49.9, copy.getDouble("total"), 0);
        assertEquals("b", copy.getJSONArray("tags").getString(1));
        assertFalse(copy.has("none"));
        Map<String, Object> loop = new HashMap<>();
        loop.put("self", loop);
        for (Object bad : new Object[] { loop, Double.NaN, new Object() }) {
            try {
                Json.copy(Collections.singletonMap("bad", bad));
                throw new AssertionError("copied " + bad.getClass());
            } catch (JSONException expected) {
                // Dropped by SiteGoose.java, before the queue.
            }
        }
    }

    @Test public void missingSettingsSendNothing() throws JSONException {
        Fake it = new Fake();
        Client none = new Client(it, "", "com.acme", "https://t.example.com", "1");
        none.setEnabled(true);
        none.screen("Home", null);
        none.flush(null);
        it.settle();
        assertEquals(0, it.sent.size());
    }

    @Test public void anActivityIsNamedWithoutTheWordActivity() throws JSONException {
        assertEquals("Checkout", Activities.nameOf("CheckoutActivity"));
        assertEquals("Shop", Activities.nameOf("Shop"));
        assertEquals("Activity", Activities.nameOf("Activity"));
    }
}

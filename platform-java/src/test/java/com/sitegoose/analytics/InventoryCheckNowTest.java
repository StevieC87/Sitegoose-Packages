package com.sitegoose.analytics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The dashboard's Check now: the switches carry {id, at}, the next report answers it with refresh_id, once, and only while it is under two minutes old. */
class InventoryCheckNowTest {
    private static final String ID = "c".repeat(24);

    private HttpServer server;
    private Core core;
    private Inventory inventory;
    private volatile String config = "";
    private volatile String answer = "{\"ok\":true,\"every\":86400}";
    private final List<Map<String, Object>> reports = new ArrayList<>();
    private int woken;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            byte[] given = exchange.getRequestBody().readAllBytes();
            if (path.equals("/events/inventory")) {
                synchronized (reports) {
                    reports.add(Json.map(Json.parse(new String(given, StandardCharsets.UTF_8))));
                }
            }
            byte[] out = (path.equals("/events/platform/config") ? config : answer).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream body = exchange.getResponseBody()) {
                body.write(out);
            }
        });
        server.start();
        core = new Core("b".repeat(24), "secret", "http://127.0.0.1:" + server.getAddress().getPort(), false, "web-1");
        inventory = new Inventory(core, null, "web-1", getClass().getClassLoader());
        inventory.wake = () -> woken++;
    }

    @AfterEach
    void stop() {
        inventory.close();
        core.shutdown();
        server.stop(0);
    }

    private static String at(int secondsAgo) {
        return Instant.now().minusSeconds(secondsAgo).truncatedTo(ChronoUnit.MILLIS).toString();
    }

    private void sync(String modules, String refresh) {
        config = "{\"v\":1,\"modules\":" + modules + ",\"sync\":60,\"inventory_refresh\":" + refresh + "}";
        core.syncSwitches();
    }

    private static String request(String id, String at) {
        return "{\"id\":\"" + id + "\",\"at\":\"" + at + "\"}";
    }

    private Map<String, Object> lastReport() {
        synchronized (reports) {
            return reports.get(reports.size() - 1);
        }
    }

    @Test
    void aNewRequestWakesTheReportAndIsAnsweredOnce() {
        sync("{}", request(ID, at(0)));
        assertEquals(1, woken);
        inventory.report();
        assertEquals(ID, lastReport().get("refresh_id"));
        sync("{}", request(ID, at(0)));
        assertEquals(1, woken, "an answered request doesn't wake the report again");
    }

    @Test
    void aFailedSendIsTriedOnTheNextFetch() {
        answer = "{\"enabled\":false}";
        sync("{}", request(ID, at(0)));
        inventory.report();
        sync("{}", request(ID, at(0)));
        assertEquals(2, woken);
    }

    @Test
    void oldMissingBadOrSwitchedOffRequestsAreIgnored() {
        sync("{}", request(ID, at(130)));
        sync("{}", "null");
        sync("{}", request("not-an-id", at(0)));
        sync("{}", request(ID, "yesterday"));
        sync("{\"inventory\":false}", request(ID, at(0)));
        assertEquals(0, woken);
    }

    @Test
    void aClockALittleBehindOursStillAnswers() {
        sync("{}", request(ID, at(-30)));
        sync("{}", request("d".repeat(24), at(-90)));
        assertEquals(1, woken);
    }

    @Test
    void theDailyReportCarriesNoRefreshId() {
        inventory.report();
        assertFalse(lastReport().containsKey("refresh_id"));
    }
}

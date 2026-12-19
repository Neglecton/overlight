package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.AutoClose;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.suhoan.overlight.store.Store;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class AdminServerTest {
    private static final String LOOPBACK = "127.0.0.1";
    private static final String ALL = "0.0.0.0";
    private static final String PASSWORD = "local test password";
    @AutoClose private final HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();
    private URI url;
    private String cookie, csrf;

    private void start(AdminServer admin) {
        admin.start(new AdminServer.Operations() {
            @Override public JsonObject state() { return new JsonObject().put("rules", new JsonArray()); }
            @Override public void execute(String path, JsonObject input) { throw new Problem(404, "接口不存在。"); }
        });
        url = URI.create(admin.url());
        cookie = csrf = null;
        assertEquals(LOOPBACK, url.getHost());
    }

    private JsonObject setup(AdminServer admin) throws Exception {
        start(admin);
        var input = new JsonObject().put("password", PASSWORD).put("code", admin.setupCode());
        csrf = call("setup", input, 200).getString("csrf");
        return call("state", null, 200);
    }

    @Test void setupSecurityAndSettings(@TempDir Path dir) throws Exception {
        try (var occupied = new ServerSocket(0, 1, InetAddress.ofLiteral(LOOPBACK));
             var store = new Store(dir);
             var admin = new AdminServer(store, Settings.load(store), LOOPBACK, occupied.getLocalPort(), new Events())) {
            start(admin);
            assertNotEquals(occupied.getLocalPort(), url.getPort());
            assertFalse(call("session", null, 200).getBoolean("initialized"));
            call("state", null, 401);
            var setup = new JsonObject().put("password", PASSWORD).put("code", "invalid");
            call("setup", setup, 401);
            setup.put("code", admin.setupCode());
            var result = call("setup", setup, 200);
            assertTrue(result.getBoolean("authenticated"));
            assertNull(admin.setupCode());
            call("setup", setup, 409);
            call("settings", new JsonObject(), 403);
            call("state", null, 403);
            var cookieOnly = call("session", null, 200);
            assertFalse(cookieOnly.getBoolean("authenticated"));
            assertEquals("", cookieOnly.getString("csrf"));
            csrf = result.getString("csrf");
            assertTrue(call("session", null, 200).getBoolean("authenticated"));
            var state = call("state", null, 200);
            assertFalse(state.encode().contains(PASSWORD));
            assertFalse(state.encode().contains(setup.getString("code")));
            assertEquals(url.toString(), state.getString("adminUrl"));
            assertEquals(LOOPBACK + ":" + url.getPort(), state.getString("adminListen"));
            assertTrue(state.getBoolean("hostOverride"));
            assertTrue(state.getBoolean("portOverride"));
            assertEquals(new JsonArray(), state.getJsonObject("settings").getJsonArray("allowedDomains"));
            var invalid = state.getJsonObject("settings").put("port", 70000);
            call("settings", invalid, 400);
            call("settings", invalid.put("port", 9001), 200);
            assertEquals(9001, Settings.load(store).port());
            var request = HttpRequest.newBuilder(url.resolve("api/session")).header("Origin", "http://unrelated.test").build();
            assertEquals(403, http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode());
            call("password", new JsonObject().put("currentPassword", PASSWORD).put("password", PASSWORD + "2"), 200);
            call("state", null, 401);
            call("login", new JsonObject().put("password", PASSWORD), 401);
            csrf = call("login", new JsonObject().put("password", PASSWORD + "2"), 200).getString("csrf");
            call("logout", new JsonObject(), 200);
            call("state", null, 401);
        }
        try (var store = new Store(dir)) {
            assertNull(new Auth(store, Clock.systemUTC()).setupCode());
            assertEquals(9001, Settings.load(store).port());
        }
    }

    @Test void mappedHostsRequireValidAddressesAndSameOrigin(@TempDir Path dir) throws Exception {
        try (var store = new Store(dir);
             var admin = new AdminServer(store, Settings.load(store), ALL, 0, new Events())) {
            var state = setup(admin);
            String listen = ALL + ":" + url.getPort();
            assertEquals(listen, state.getString("adminListen"));
            assertEquals(LOOPBACK, state.getJsonObject("settings").getString("host"));
            assertEquals(Settings.load(store).port(), state.getJsonObject("settings").getInteger("port"));
            for (String host : List.of("192.0.2.10", "192.0.2.10:18088", "[2001:db8::2]", "[2001:db8::2]:65535")) {
                var mapped = stateAs(host, 200, "Origin: http://" + host, "Sec-Fetch-Site: same-origin");
                assertEquals("http://" + host + "/", mapped.getString("adminUrl"));
                assertEquals(listen, mapped.getString("adminListen"));
            }
            for (String host : List.of("unknown.test", "192.0.2.256", "192.0.2.10:", "192.0.2.10:0", "localhost:65536",
                    "127.0.0.1:abc", "user@192.0.2.10", "192.0.2.10/path", "2001:db8::2", "[2001:db8::z]",
                    "[2001:db8::2", "[2001:db8::2]:123:456", "[192.0.2.10]", "192.0.2.10.", "127.1", "192.0.2.010")) {
                stateAs(host, 403);
            }
            String host = "192.0.2.10:18088";
            stateAs(host, 403, "Origin: http://192.0.2.10:18089");
            stateAs(host, 403, "Origin: https://" + host);
            stateAs(host, 403, "Origin: http://" + host, "Origin: http://other.test");
            stateAs(host, 403, "Origin: http://" + host, "Sec-Fetch-Site: cross-site");
            csrf = "invalid";
            stateAs(host, 403, "Origin: http://" + host);
        }
    }

    @Test void exactDomainsApplyImmediatelyAndSurviveLegacyUpdates(@TempDir Path dir) throws Exception {
        try (var occupied = new ServerSocket(0, 1, InetAddress.ofLiteral(LOOPBACK))) {
            var legacy = new JsonObject().put("host", ALL).put("port", occupied.getLocalPort()).put("sessionMinutes", 30);
            try (var store = new Store(dir)) {
                store.put("admin", "settings", legacy);
            }
            var domains = JsonArray.of("admin.test", "xn--bcher-kva.test");
            try (var store = new Store(dir);
                 var admin = new AdminServer(store, Settings.load(store), null, 0, new Events())) {
                var state = setup(admin);
                assertFalse(state.getBoolean("hostOverride"));
                assertTrue(state.getBoolean("portOverride"));
                assertEquals(legacy.copy().put("allowedDomains", new JsonArray()), state.getJsonObject("settings"));
                stateAs("admin.test:18088", 403);
                // 修改监听地址要重启，域名变更应立即生效。
                var settings = legacy.copy().put("host", LOOPBACK).put("allowedDomains", JsonArray.of("ADMIN.Test", "Bücher.TEST"));
                call("settings", settings, 200);
                var mapped = stateAs("admin.test:18088", 200, "Origin: http://admin.test:18088");
                assertEquals(ALL + ":" + url.getPort(), mapped.getString("adminListen"));
                assertEquals(LOOPBACK, mapped.getJsonObject("settings").getString("host"));
                assertEquals("http://admin.test:18088/", mapped.getString("adminUrl"));
                assertEquals(domains, mapped.getJsonObject("settings").getJsonArray("allowedDomains"));
                stateAs("ADMIN.TEST", 200);
                stateAs("admin.test.:8088", 200);
                stateAs("other.test", 403, "X-Forwarded-Host: admin.test");
                stateAs("xn--bcher-kva.test", 200);
                stateAs("sub.admin.test", 403);
                stateAs("admin.test.other.test", 403);
                stateAs("admin.test:18088", 403, "Origin: http://xn--bcher-kva.test:18088");
                call("settings", settings.copy().put("allowedDomains", new JsonArray()), 200);
                stateAs("admin.test:18088", 403);
                stateAs("xn--bcher-kva.test", 403);
                call("settings", settings, 200);
                call("settings", legacy.put("sessionMinutes", 60), 200);
                assertEquals(domains, stateAs("admin.test", 200).getJsonObject("settings").getJsonArray("allowedDomains"));
            }
            try (var store = new Store(dir);
                 var admin = new AdminServer(store, Settings.load(store), LOOPBACK, null, new Events())) {
                start(admin);
                csrf = call("login", new JsonObject().put("password", PASSWORD), 200).getString("csrf");
                var state = call("state", null, 200);
                assertEquals(legacy.copy().put("allowedDomains", domains), state.getJsonObject("settings"));
                assertTrue(state.getBoolean("hostOverride"));
                assertFalse(state.getBoolean("portOverride"));
                assertNotEquals(occupied.getLocalPort(), url.getPort());
                assertEquals(LOOPBACK + ":" + url.getPort(), state.getString("adminListen"));
                stateAs("localhost", 200);
                stateAs("[::1]:18088", 200);
                stateAs("admin.test", 403);
                stateAs("192.0.2.10:18088", 403);
                stateAs("[2001:db8::2]", 403);
            }
        }
    }

    @Test void rejectsInvalidDomainListsWithoutChangingSettings(@TempDir Path dir) throws Exception {
        try (var store = new Store(dir);
             var admin = new AdminServer(store, Settings.load(store), null, 0, new Events())) {
            var settings = setup(admin).getJsonObject("settings");
            var domains = new JsonArray();
            for (int i = 0; i < 32; i++) domains.add("admin" + i + ".test");
            call("settings", settings.put("allowedDomains", domains), 200);
            for (Object invalid : List.of(1, "", "*.test", "http://admin.test", "admin.test:80", "admin.test/path",
                    "localhost", "192.0.2.10", "127.1", "0x7f000001", "0x7f.0x1", "admin.123", "[2001:db8::2]",
                    "bad..test", "-bad.test", "a".repeat(64) + ".test")) {
                call("settings", settings.copy().put("allowedDomains", JsonArray.of("valid.test", invalid)), 400);
            }
            call("settings", settings.copy().putNull("allowedDomains"), 400);
            call("settings", settings.copy().put("allowedDomains", "admin.test"), 400);
            call("settings", settings.copy().put("allowedDomains", domains.copy().add("extra.test")), 400);
            assertEquals(settings, call("state", null, 200).getJsonObject("settings"));
            assertEquals(settings, store.get("admin", "settings"));
        }
    }

    private JsonObject stateAs(String host, int expected, String... headers) throws IOException {
        try (var socket = new Socket(LOOPBACK, url.getPort())) {
            socket.setSoTimeout(5000);
            String request = "GET /api/state HTTP/1.1\r\nHost: " + host + "\r\nCookie: " + cookie + "\r\nX-CSRF-Token: " + csrf;
            for (String header : headers) request += "\r\n" + header;
            socket.getOutputStream().write((request + "\r\nConnection: close\r\n\r\n").getBytes(US_ASCII));
            String[] response = new String(socket.getInputStream().readAllBytes(), UTF_8).split("\r\n\r\n", 2);
            assertTrue(response[0].startsWith("HTTP/1.1 " + expected + " "), host + "\n" + response[0]);
            return new JsonObject(response[1]);
        }
    }

    private JsonObject call(String path, JsonObject data, int expected) throws Exception {
        var request = HttpRequest.newBuilder(url.resolve("api/" + path)).timeout(Duration.ofSeconds(10));
        if (cookie != null) request.header("Cookie", cookie);
        if (csrf != null) request.header("X-CSRF-Token", csrf);
        if (data != null) request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(data.encode()));
        var response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(expected, response.statusCode(), path + ": " + response.body());
        response.headers().firstValue("Set-Cookie").ifPresent(value -> {
            assertTrue(value.contains("HttpOnly; SameSite=Strict"));
            if (!value.contains("Max-Age=0")) cookie = value.split(";", 2)[0];
        });
        return new JsonObject(response.body());
    }

    @Test void rateLimitAndExpiry(@TempDir Path dir) {
        try (var store = new Store(dir)) {
            var time = new Clock() {
                Instant now = Instant.now();
                public Instant instant() { return now; }
                public ZoneId getZone() { return ZoneOffset.UTC; }
                public Clock withZone(ZoneId zone) { throw new UnsupportedOperationException(); }
            };
            var auth = new Auth(store, time);
            var input = new JsonObject().put("password", PASSWORD);
            for (int i = 0; i < 6; i++) assertEquals(401, assertThrows(Problem.class, () -> auth.login(LOOPBACK, input, true)).status);
            assertEquals(429, assertThrows(Problem.class, () -> auth.login(LOOPBACK, input, true)).status);
            time.now = time.now.plusSeconds(61);
            var session = auth.login(LOOPBACK, input.put("code", auth.setupCode()), true);
            time.now = time.now.plusSeconds(299);
            assertTrue(auth.session(session.token(), 5, false, false, session.response().getString("csrf")).getBoolean("authenticated"));
            time.now = time.now.plusSeconds(1);
            assertFalse(auth.session(session.token(), 5, false, false, session.response().getString("csrf")).getBoolean("authenticated"));
        }
    }
}

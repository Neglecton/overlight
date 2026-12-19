package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.suhoan.overlight.store.Store;

import java.net.InetAddress;
import java.net.ServerSocket;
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

import static org.junit.jupiter.api.Assertions.*;

class AdminServerTest {
    private static final String LOOPBACK = "127.0.0.1";
    private static final String PASSWORD = "local test password";
    private String url, cookie, csrf;
    private HttpClient http;

    @Test void setupSecurityAndSettings(@TempDir Path dir) throws Exception {
        try (var client = HttpClient.newHttpClient();
             var occupied = new ServerSocket(0, 1, InetAddress.ofLiteral(LOOPBACK));
             var store = new Store(dir);
             var admin = new AdminServer(store, Settings.load(store), LOOPBACK, occupied.getLocalPort(), new Events())) {
            http = client;
            admin.start(new AdminServer.Operations() {
                @Override public JsonObject state() { return new JsonObject().put("rules", new JsonArray()); }
                @Override public void execute(String path, JsonObject input) { throw new Problem(404, "接口不存在。"); }
            });
            url = admin.url();
            assertNotEquals(occupied.getLocalPort(), URI.create(url).getPort());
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
            var invalid = state.getJsonObject("settings").put("port", 70000);
            call("settings", invalid, 400);
            call("settings", invalid.put("port", 9001), 200);
            assertEquals(9001, Settings.load(store).port());
            var request = HttpRequest.newBuilder(URI.create(url + "api/session")).header("Origin", "http://unrelated.test").build();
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

    private JsonObject call(String path, JsonObject data, int expected) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(url + "api/" + path)).timeout(Duration.ofSeconds(10));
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

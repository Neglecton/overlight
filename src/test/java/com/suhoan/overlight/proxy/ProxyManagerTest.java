package com.suhoan.overlight.proxy;

import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import com.suhoan.overlight.Endpoints;
import com.suhoan.overlight.TestCertificates;
import com.suhoan.overlight.TlsMaterial;
import com.suhoan.overlight.store.Store;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(30)
class ProxyManagerTest {
    private static final String IP = "127.0.0.1";
    private Vertx vertx;
    private Store store;
    private ProxyManager manager;

    @BeforeEach void setUp(@TempDir Path data) {
        vertx = Vertx.vertx();
        store = new Store(data);
        manager = new ProxyManager(vertx, store, ignored -> {});
    }

    @AfterEach void tearDown() {
        try {
            manager.close();
        } finally {
            store.close();
            vertx.close().toCompletionStage().toCompletableFuture().join();
        }
    }

    private static int freePort() throws IOException {
        try (var socket = new ServerSocket(0, 1, InetAddress.ofLiteral(IP))) {
            return socket.getLocalPort();
        }
    }

    private HttpServer backend(Consumer<HttpServerRequest> handler) {
        return vertx.createHttpServer().requestHandler(handler::accept).listen(0, IP).toCompletionStage().toCompletableFuture().join();
    }

    private static JsonObject site(int port, int target) {
        return new JsonObject().put("name", "测试站点").put("bind", IP).put("port", port).put("protocol", "HTTP")
                .put("target", "http://" + IP + ":" + target);
    }

    private static String exchange(Socket socket, String request) throws IOException {
        try (socket) {
            socket.setSoTimeout(5000);
            socket.getOutputStream().write((request + "\r\nConnection: close\r\n\r\n").getBytes(US_ASCII));
            return new String(socket.getInputStream().readAllBytes(), US_ASCII);
        }
    }

    private static String get(int port, String host, String path) throws IOException {
        return exchange(new Socket(IP, port), "GET " + path + " HTTP/1.1\r\nHost: " + host);
    }

    @Test void keepsApplicationCookiesButNeverForwardsAdminSessions() throws Exception {
        int origin = backend(r -> r.response().end(String.join("; ", r.headers().getAll("cookie")))).actualPort();
        int port = freePort();
        manager.save(site(port, origin));
        var result = exchange(new Socket(IP, port), "GET /api/user HTTP/1.1\r\nHost: " + IP
                + "\r\nCookie: app=ok; overlight_session_8088=admin; lang=zh-CN");
        assertTrue(result.endsWith("app=ok; lang=zh-CN"), result);
    }

    @Test void routesByHostThenLongestPrefixAndReplacesUntrustedHeaders() throws Exception {
        int base = backend(r -> r.response().end("base")).actualPort();
        int special = backend(r -> r.response().end(String.join("|", r.uri(), r.getHeader("X-Forwarded-For"),
                r.getHeader("X-Forwarded-Host"), r.getHeader("X-Forwarded-Proto"), r.getHeader("X-Forwarded-Port"),
                r.getHeader("X-Real-IP"), r.getHeader("Forwarded"), r.getHeader("X-Forwarded-Prefix"), r.getHeader("X-Remove")))).actualPort();
        int port = freePort();
        JsonObject initial = manager.save(site(port, base));
        String id = initial.getString("id");
        assertTrue(initial.getBoolean("running"));
        assertEquals("", initial.getString("error"));
        assertEquals(60, initial.getInteger("timeout"));
        assertFalse(store.get("rules", id).containsKey("running"));
        initial.put("target", "bad");
        assertNotEquals(initial, manager.list().getFirst());
        manager.save(site(port, special).put("domain", "*.example.com").put("path", "/v"));
        manager.save(site(port, base).put("domain", "APP.EXAMPLE.COM"));
        manager.save(site(port, special).put("domain", "app.example.com").put("path", "/v/one"));
        assertTrue(get(port, "foo.example.com", "/v/one").contains("/v/one|127.0.0.1"));
        assertTrue(get(port, "foo.sub.example.com", "/v/one").endsWith("base"));
        assertTrue(get(port, "app.example.com", "/v/two").endsWith("base"));
        assertTrue(get(port, "example.com", "/v").endsWith("base"));
        String raw = exchange(new Socket(IP, port), "GET /v/one?q=a%2Fb HTTP/1.1\r\nHost: app.example.com:8080\r\n"
                + "X-Forwarded-For: fake\r\nX-Forwarded-Host: fake\r\nX-Forwarded-Proto: fake\r\nForwarded: fake\r\n"
                + "X-Forwarded-Prefix: fake\r\nX-Real-IP: fake\r\nConnection: X-Remove\r\nX-Remove: fake");
        assertTrue(raw.contains("/v/one?q=a%2Fb|127.0.0.1|app.example.com:8080|http|" + port + "|127.0.0.1|null|null|null"), raw);
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, base).put("domain", "app.example.com.")));
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, base).put("bind", "0.0.0.0").put("path", "/x")));
        assertTrue(exchange(new Socket(IP, port), "CONNECT app.example.com:443 HTTP/1.1\r\nHost: app.example.com").startsWith("HTTP/1.1 4"));
        assertTrue(get(port, "app.example.com", "http://elsewhere.example/").startsWith("HTTP/1.1 400"));
        assertTrue(get(port, "app.example.com", "//elsewhere.example/").startsWith("HTTP/1.1 400"));
        manager.delete(id);
        assertTrue(get(port, "unknown.example", "/").startsWith("HTTP/1.1 404"));
        assertTrue(get(port, "app.example.com", "/").endsWith("base"));
    }

    @Test void streamsChunkedBodiesAndKeepsInflightRequestDuringUpdate() throws Exception {
        var pending = new CompletableFuture<HttpServerRequest>();
        int origin = backend(r -> {
            if (r.path().equals("/wait")) pending.complete(r);
            else r.pipeTo(r.response().setChunked(true));
        }).actualPort();
        int replacement = backend(r -> r.response().end("new")).actualPort();
        int port = freePort();
        var rule = manager.save(site(port, origin));
        byte[] bytes = new byte[2 * 1024 * 1024 + 11];
        new Random(42).nextBytes(bytes);
        var uri = URI.create("http://" + IP + ":" + port);
        try (var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            var post = HttpRequest.newBuilder(uri.resolve("/stream")).timeout(Duration.ofSeconds(10))
                    .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(bytes))).build();
            assertArrayEquals(bytes, client.send(post, HttpResponse.BodyHandlers.ofByteArray()).body());
            var waiting = client.sendAsync(HttpRequest.newBuilder(uri.resolve("/wait")).build(), HttpResponse.BodyHandlers.ofString());
            var request = pending.get(5, TimeUnit.SECONDS);
            manager.save(rule.copy().put("target", "http://" + IP + ":" + replacement));
            assertTrue(get(port, "test.local", "/").endsWith("new"));
            request.response().end("old");
            assertEquals("old", waiting.get(5, TimeUnit.SECONDS).body());
            try (var occupied = new ServerSocket(0, 1, InetAddress.ofLiteral(IP))) {
                assertThrows(IllegalStateException.class, () -> manager.save(rule.copy().put("port", occupied.getLocalPort())));
            }
            assertTrue(get(port, "test.local", "/").endsWith("new"));
            assertEquals(port, store.get("rules", rule.getString("id")).getInteger("port"));
        }
    }

    @Test void drainsOldPortWhileServingNewPortAndAllowsImmediateReenable() throws Exception {
        var pending = new CompletableFuture<HttpServerRequest>();
        int origin = backend(r -> {
            if (r.path().equals("/wait")) pending.complete(r);
            else r.response().end("now");
        }).actualPort();
        int old = freePort();
        JsonObject saved = manager.save(site(old, origin));
        int next = freePort();
        try (var client = HttpClient.newHttpClient()) {
            var waiting = client.sendAsync(HttpRequest.newBuilder(URI.create("http://" + IP + ":" + old + "/wait"))
                    .timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofString());
            var request = pending.get(5, TimeUnit.SECONDS);
            var moved = manager.save(saved.copy().put("port", next));
            assertTrue(get(next, IP, "/").endsWith("now"));
            request.response().end("finished");
            assertEquals("finished", waiting.get(5, TimeUnit.SECONDS).body());
            manager.save(moved.copy().put("enabled", false));
            assertTrue(manager.save(moved).getBoolean("running"));
            assertTrue(get(next, IP, "/").endsWith("now"));
        }
    }

    @Test void repeatedlyReopensSamePortButRejectsAnotherListener() throws Exception {
        int origin = backend(r -> r.response().end("ready")).actualPort();
        int port = freePort();
        var rule = manager.save(site(port, origin));
        for (int i = 0; i < 32; i++) {
            assertTrue(get(port, IP, "/").endsWith("ready"));
            manager.save(rule.copy().put("enabled", false));
            assertTrue(manager.save(rule).getBoolean("running"));
        }
        // 同一个 Vert.x 实例中的其他网站也不能共享本规则的监听地址。
        assertThrows(IllegalStateException.class, () -> manager.save(rule.copy().put("port", origin)
                .put("target", "http://" + IP + ":" + freePort())));
        assertTrue(get(port, IP, "/").endsWith("ready"));
    }

    @Test void forwardsWebSocketUpgradeAndFrames() throws Exception {
        var echo = vertx.createHttpServer().webSocketHandler(socket -> socket.textMessageHandler(socket::writeTextMessage))
                .listen(0, IP).toCompletionStage().toCompletableFuture().join();
        int port = freePort();
        manager.save(site(port, echo.actualPort()));
        var answer = new CompletableFuture<String>();
        try (var client = HttpClient.newHttpClient()) {
            WebSocket socket = client.newWebSocketBuilder().connectTimeout(Duration.ofSeconds(5))
                    .buildAsync(URI.create("ws://" + IP + ":" + port + "/socket"), new WebSocket.Listener() {
                        @Override public CompletionStage<?> onText(WebSocket ws, CharSequence text, boolean last) {
                            answer.complete(text.toString());
                            return null;
                        }
                        @Override public void onError(WebSocket ws, Throwable error) { answer.completeExceptionally(error); }
                    }).get(5, TimeUnit.SECONDS);
            try {
                socket.sendText("握手成功", true).get(5, TimeUnit.SECONDS);
                assertEquals("握手成功", answer.get(5, TimeUnit.SECONDS));
            } finally {
                socket.abort();
            }
        }
    }

    @Test void isolatesBadRulesOnRestoreAndSupportsDisableAndDelete() throws Exception {
        int target = backend(r -> r.response().end("ok")).actualPort();
        int goodPort = freePort();
        var good = manager.save(site(goodPort, target));
        manager.close();
        String bad = UUID.randomUUID().toString();
        String malformed = UUID.randomUUID().toString();
        try (var occupied = new ServerSocket(0, 1, InetAddress.ofLiteral(IP))) {
            store.put("rules", bad, site(occupied.getLocalPort(), target).put("id", bad));
            store.put("rules", malformed, site(0, target).put("id", malformed).put("target", "http://user:secret@host").put("keyPem", "secret"));
            manager = new ProxyManager(vertx, store, ignored -> {});
            manager.restore();
            assertEquals(3, manager.list().size());
            assertEquals(1, manager.list().stream().filter(row -> row.getBoolean("running")).count());
            assertFalse(manager.list().toString().contains("secret"));
            assertTrue(get(goodPort, IP, "/").endsWith("ok"));
            for (var row : manager.list()) {
                if (row.getString("id").equals(good.getString("id"))) continue;
                assertFalse(row.getString("error").isEmpty());
                var disabled = manager.save(row.put("enabled", false));
                assertFalse(disabled.getBoolean("running"));
                assertEquals("", disabled.getString("error"));
                manager.delete(row.getString("id"));
            }
            assertEquals(1, store.list("rules").size());
        }
    }

    @Test void validatesTargetsAndCanSwitchBetweenHttpAndTcp() throws Exception {
        int target = backend(r -> r.response().end("ok")).actualPort();
        int port = freePort();
        for (String bad : List.of("http://host/abc", "https://host:0", "http://user@host", "ftp://host", "https://host#fragment")) {
            assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, target).put("target", bad)));
        }
        for (String bad : List.of("*", "a.*.example", "a b", "*.example.com:443", "bad..test")) {
            assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, target).put("domain", bad)));
        }
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, port)));
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, target).put("timeout", 86401)));
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, target).put("timeout", 0)));
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(65536, target)));
        manager.test(new JsonObject().put("protocol", "HTTP").put("target", "http://" + IP + ":" + target));
        manager.test(new JsonObject().put("protocol", "UDP").put("target", "[::1]:53"));
        var http = manager.save(site(port, target));
        var tcp = site(port, target).put("protocol", "TCP").put("target", IP + ":" + target);
        assertThrows(IllegalArgumentException.class, () -> manager.save(tcp));
        var udp = manager.save(tcp.copy().put("protocol", "UDP"));
        assertEquals(120, udp.getInteger("timeout"));
        assertTrue(udp.getBoolean("running"));
        manager.save(tcp.put("id", http.getString("id")));
        assertTrue(get(port, IP, "/").endsWith("ok"));
        int second = backend(r -> r.response().end("updated")).actualPort();
        manager.save(tcp.put("target", IP + ":" + second));
        assertTrue(get(port, IP, "/").endsWith("updated"));
        manager.save(http);
        assertTrue(get(port, IP, "/").endsWith("ok"));
    }

    @Test void rejectsLocalCyclesAndProtectsAdminDuringTestSaveAndRestore() throws Exception {
        int application = backend(r -> r.response().end("ok")).actualPort();
        int first = freePort();
        var base = manager.save(site(first, application));
        int second = freePort();
        manager.save(site(second, first));
        assertThrows(IllegalArgumentException.class, () -> manager.save(base.copy().put("target", "http://" + IP + ":" + second)));
        assertTrue(get(second, IP, "/").endsWith("ok"));
        Endpoints.adminPort(application);
        try {
            assertThrows(IllegalArgumentException.class, () -> manager.test(base));
            assertThrows(IllegalArgumentException.class, () -> manager.save(base));
            manager.test(new JsonObject().put("protocol", "UDP").put("target", IP + ":" + application));
            manager.close();
            manager = new ProxyManager(vertx, store, ignored -> {});
            manager.restore();
            var rejected = manager.list().stream().filter(row -> row.getInteger("port") == first).findFirst().orElseThrow();
            assertFalse(rejected.getBoolean("running"));
            assertFalse(rejected.getString("error").isEmpty());
            manager.save(rejected.put("enabled", false));
        } finally {
            Endpoints.adminPort(-1);
        }
    }

    @Test void rollsBackListenerWhenPersistenceFailsAndSupportsDefaultHttpClient() throws Exception {
        int origin = backend(r -> r.response().end("old")).actualPort();
        int port = freePort();
        var saved = manager.save(site(port, origin));
        try (var client = HttpClient.newHttpClient()) {
            var request = HttpRequest.newBuilder(URI.create("http://" + IP + ":" + port)).timeout(Duration.ofSeconds(5)).build();
            assertEquals("old", client.send(request, HttpResponse.BodyHandlers.ofString()).body());
        }
        store.close();
        var tcp = saved.copy().put("protocol", "TCP").put("target", IP + ":" + origin);
        var failure = assertThrows(IllegalStateException.class, () -> manager.save(tcp));
        assertTrue(failure.getMessage().contains("保存配置"), failure::getMessage);
        assertEquals(saved, manager.list().getFirst());
        assertTrue(get(port, IP, "/").endsWith("old"));
        int another = freePort();
        assertThrows(IllegalStateException.class, () -> manager.save(saved.copy().put("port", another)));
        try (var probe = new ServerSocket(another, 1, InetAddress.ofLiteral(IP))) {
            assertEquals(another, probe.getLocalPort());
        }
        assertTrue(get(port, IP, "/").endsWith("old"));
    }

    private static String tlsGet(int port, String host, TlsMaterial expected) throws Exception {
        // 仅信任本次预期的测试证书，并同时核对域名，避免复用旧会话掩盖换证失败。
        var trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        var cert = CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(expected.chainPem().getBytes(US_ASCII)));
        trust.setCertificateEntry("site", cert);
        var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(trust);
        var context = SSLContext.getInstance("TLS");
        context.init(null, factory.getTrustManagers(), null);
        try (var socket = (SSLSocket) context.getSocketFactory().createSocket(new Socket(IP, port), host, port, true)) {
            var params = socket.getSSLParameters();
            params.setServerNames(List.of(new SNIHostName(host)));
            params.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(params);
            return exchange(socket, "GET / HTTP/1.1\r\nHost: " + host);
        }
    }

    @Test void selectsSniAndRollsBackCertificateOnCommitFailure() throws Exception {
        var one = TestCertificates.create("a", "*.example.com");
        var two = TestCertificates.create("b", "www.example.com");
        var renewed = TestCertificates.create("b", "www.example.com");
        manager.install(one, () -> {});
        manager.install(two, () -> {});
        int backend = backend(r -> r.response().end(r.getHeader("X-Forwarded-Proto"))).actualPort();
        int port = freePort();
        var rule = site(port, backend).put("protocol", "HTTPS").put("domain", "*.example.com").put("certId", "a");
        manager.save(rule);
        var exact = manager.save(rule.copy().put("domain", "www.example.com").put("certId", "b"));
        assertTrue(tlsGet(port, "www.example.com", two).endsWith("https"));
        assertTrue(tlsGet(port, "blog.example.com", one).endsWith("https"));
        assertThrows(IllegalArgumentException.class, () -> manager.save(rule.copy().put("domain", "unrelated.test")));
        assertThrows(IllegalArgumentException.class, () -> manager.save(exact.copy().put("id", "").put("certId", "a").put("path", "/new")));
        assertThrows(IllegalArgumentException.class, () -> manager.remove("b", () -> fail("被引用的证书不应删除")));
        var failed = assertThrows(IllegalStateException.class, () -> manager.install(renewed, () -> { throw new IllegalStateException("secret"); }));
        assertFalse(failed.getMessage().contains("secret"));
        assertTrue(tlsGet(port, "www.example.com", two).endsWith("https"));
        manager.install(renewed, () -> {});
        assertTrue(tlsGet(port, "www.example.com", renewed).endsWith("https"));
        assertTrue(tlsGet(port, "blog.example.com", one).endsWith("https"));
        manager.delete(exact.getString("id"));
        manager.remove("b", () -> {});
        assertTrue(tlsGet(port, "www.example.com", one).endsWith("https"));
    }

    @Test void rejectsUntrustedHttpsUpstreamAndTimesOutIdleTarget() throws Exception {
        int backend = backend(r -> {}).actualPort();
        var selfSigned = TestCertificates.create("local", IP);
        manager.install(selfSigned, () -> {});
        int tlsPort = freePort();
        manager.save(site(tlsPort, backend).put("protocol", "HTTPS").put("certId", "local"));
        var rule = site(freePort(), backend).put("target", "https://" + IP + ":" + tlsPort);
        assertThrows(IllegalStateException.class, () -> manager.test(rule));
        var proxy = manager.save(rule);
        int port = rule.getInteger("port");
        assertTrue(get(port, IP, "/").startsWith("HTTP/1.1 502"));
        manager.save(site(port, backend).put("id", proxy.getString("id")).put("timeout", 1));
        assertTrue(get(port, IP, "/").startsWith("HTTP/1.1 50"));
    }

    @Test void sharesHttp01ByExactDomainAndTokenAndReleasesPort() throws Exception {
        manager.close();
        int port = freePort();
        manager = new ProxyManager(vertx, store, ignored -> {}, new Rule.Binding("HTTP", IP, port));
        String path = "/.well-known/acme-challenge/first";
        try (var temporary = manager.publish("site.example.com", "first", "answer")) {
            assertTrue(get(port, "site.example.com", path).endsWith("answer"));
            assertTrue(get(port, "other.example.com", path).startsWith("HTTP/1.1 404"));
        }
        int origin = backend(r -> r.response().end("normal")).actualPort();
        var saved = manager.save(site(port, origin));
        try (var first = manager.publish("site.example.com", "first", "answer")) {
            try (var second = manager.publish("site.example.com", "second", "answer2")) {
                assertTrue(get(port, "site.example.com", path + "-extra").endsWith("normal"));
                assertTrue(get(port, "site.example.com", path).endsWith("answer"));
                assertTrue(get(port, "site.example.com", path.replace("first", "second")).endsWith("answer2"));
            }
            assertTrue(get(port, "site.example.com", path.replace("first", "second")).endsWith("normal"));
        }
        assertTrue(get(port, "site.example.com", path).endsWith("normal"));
        manager.delete(saved.getString("id"));
    }
}

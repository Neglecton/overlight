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
import java.net.SocketException;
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
import java.util.Locale;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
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

    private static JsonObject redirect(int port, String target) {
        return site(port, 0).put("action", "redirect").put("target", target);
    }

    // 不附加 Connection: close，用于验证长连接和带正文的请求。对端关闭后读到 EOF。
    private static String raw(int port, String request) throws IOException {
        try (var socket = new Socket(IP, port)) {
            socket.setSoTimeout(5000);
            socket.getOutputStream().write(request.getBytes(US_ASCII));
            return new String(socket.getInputStream().readAllBytes(), US_ASCII);
        }
    }

    private static String header(String response, String name) {
        for (String line : response.split("\r\n")) {
            if (line.regionMatches(true, 0, name + ":", 0, name.length() + 1)) return line.substring(name.length() + 1).strip();
        }
        return null;
    }

    // 读到响应头结束为止，不等待对端关闭。
    private static String head(Socket socket) throws IOException {
        var text = new StringBuilder();
        int next;
        while ((next = socket.getInputStream().read()) >= 0) {
            text.append((char) next);
            if (text.toString().endsWith("\r\n\r\n")) break;
        }
        return text.toString();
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

    @Test void redirectsWith301And302WithoutContactingUpstream() throws Exception {
        var hits = new AtomicInteger();
        int origin = backend(r -> {
            hits.incrementAndGet();
            r.response().end("upstream");
        }).actualPort();
        int port = freePort();
        manager.save(redirect(port, "HTTPS://例子.测试:443/公告?q=中文#片段").put("name", "固定地址"));
        manager.save(redirect(port, "/maintenance.html").put("domain", "down.example.com").put("path", "/app").put("redirectStatus", 302));
        var kept = manager.save(redirect(port, "http://" + IP + ":" + origin).put("domain", "legacy.example.com").put("redirectKeepPath", true));
        assertEquals("http://" + IP + ":" + origin, kept.getString("target"));

        String fixed = get(port, "www.example.com", "/deep/link?q=1");
        assertTrue(fixed.startsWith("HTTP/1.1 301"), fixed);
        // 协议与域名规范化，路径和参数中的非 ASCII 字符按 UTF-8 百分号编码后才能放进响应头。
        String location = "https://xn--fsqu00a.xn--0zwm56d:443/%E5%85%AC%E5%91%8A?q=%E4%B8%AD%E6%96%87#%E7%89%87%E6%AE%B5";
        assertEquals(location, header(fixed, "Location"));
        String local = get(port, "down.example.com", "/app/page");
        assertTrue(local.startsWith("HTTP/1.1 302"), local);
        assertEquals("/maintenance.html", header(local, "Location"));
        assertEquals("http://" + IP + ":" + origin + "/a/b?q=a%2Fb&x=1", header(get(port, "legacy.example.com", "/a/b?q=a%2Fb&x=1"), "Location"));

        // 没有正文的请求保持长连接，同一条连接上的后续请求照常跳转。
        String pipelined = raw(port, "GET /one HTTP/1.1\r\nHost: www.example.com\r\n\r\nPOST /two HTTP/1.1\r\nHost: www.example.com\r\n"
                + "Content-Length: 0\r\n\r\nGET /three HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n");
        String[] responses = pipelined.split("HTTP/1.1 301");
        assertEquals(4, responses.length, pipelined);
        assertFalse(responses[1].toLowerCase(Locale.ROOT).contains("connection: close"), pipelined);
        assertFalse(responses[2].toLowerCase(Locale.ROOT).contains("connection: close"), pipelined);
        // 带正文的请求不读取正文，响应后丢弃正文并关闭连接。
        String post = raw(port, "POST /form HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 5\r\n\r\nhello");
        assertTrue(post.startsWith("HTTP/1.1 301"), post);
        assertEquals("close", header(post, "Connection"));
        // 等待 100 Continue 的客户端不必发送正文就能拿到最终状态，正文到达后连接才关闭。
        try (var socket = new Socket(IP, port)) {
            socket.setSoTimeout(5000);
            var out = socket.getOutputStream();
            out.write("POST /form HTTP/1.1\r\nHost: www.example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n".getBytes(US_ASCII));
            assertTrue(head(socket).startsWith("HTTP/1.1 100"), "服务端会自动应答 100 Continue");
            String early = head(socket);
            assertTrue(early.startsWith("HTTP/1.1 301"), early);
            assertEquals(location, header(early, "Location"));
            out.write("hello".getBytes(US_ASCII));
            assertEquals(-1, socket.getInputStream().read(), "正文到达后应关闭连接");
        }
        // 正文超过丢弃上限时不再接收，直接关闭连接。访问者此前已经收到响应。
        try (var socket = new Socket(IP, port)) {
            socket.setSoTimeout(5000);
            var out = socket.getOutputStream();
            out.write("POST /upload HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 2621440\r\n\r\n".getBytes(US_ASCII));
            String first = head(socket);
            assertTrue(first.startsWith("HTTP/1.1 301"), first);
            assertEquals("close", header(first, "Connection"));
            var chunk = new byte[64 * 1024];
            try {
                for (int i = 0; i < 40; i++) out.write(chunk);
            } catch (IOException closed) {
                // 对端已关闭
            }
            try {
                assertEquals(-1, socket.getInputStream().read(), "超过上限后应关闭连接");
            } catch (SocketException reset) {
                // 接收缓冲区仍有未读数据时关闭连接，对端看到的是重置
            }
        }
        String head = exchange(new Socket(IP, port), "HEAD / HTTP/1.1\r\nHost: www.example.com");
        assertTrue(head.startsWith("HTTP/1.1 301") && head.endsWith("\r\n\r\n"), head);
        assertEquals(0, hits.get());
    }

    @Test void routesRedirectRulesAmongProxyRulesByDomainAndLongestPrefix() throws Exception {
        int origin = backend(r -> r.response().end("upstream")).actualPort();
        int port = freePort();
        manager.save(redirect(port, "https://www.example.com").put("domain", "*.example.com").put("path", "/old"));
        manager.save(redirect(port, "/maintenance.html").put("domain", "*.example.com").put("path", "/old/special").put("redirectStatus", 302));
        manager.save(redirect(port, "https://new.example.com").put("domain", "*.example.com").put("path", "/deep").put("redirectKeepPath", true));
        manager.save(site(port, origin).put("domain", "app.example.com"));
        manager.save(site(port, origin).put("domain", "app.example.com").put("path", "/deep"));
        manager.save(redirect(port, "https://elsewhere.example/"));

        assertEquals("https://www.example.com", header(get(port, "foo.example.com", "/old/page"), "Location"));
        assertEquals("/maintenance.html", header(get(port, "foo.example.com", "/old/special/page"), "Location"));
        assertEquals("https://new.example.com/deep/page?q=1", header(get(port, "foo.example.com", "/deep/page?q=1"), "Location"));
        assertEquals("https://elsewhere.example", header(get(port, "foo.example.com", "/unknown"), "Location"));
        // 精确域名优先于通配域名，同一域名内最长路径前缀优先。
        assertTrue(get(port, "app.example.com", "/old/page").endsWith("upstream"));
        assertTrue(get(port, "app.example.com", "/deep/page").endsWith("upstream"));
        assertEquals("https://elsewhere.example", header(get(port, "unknown.test", "/anywhere"), "Location"));
        assertEquals("https://elsewhere.example", header(get(port, "unknown.test", "/.well-known/acme-challenge/none"), "Location"));
    }

    @Test void rejectsInvalidRedirectSettingsAndKeepsPreviousRule() throws Exception {
        int target = backend(r -> r.response().end("ok")).actualPort();
        int port = freePort();
        var saved = manager.save(redirect(port, "https://www.example.com/ok"));
        var edit = redirect(port, "https://www.example.com/ok").put("id", saved.getString("id"));
        for (Object bad : List.of(300, 307, 308, 301.5, "301", true)) {
            var failure = assertThrows(IllegalArgumentException.class, () -> manager.save(edit.copy().put("redirectStatus", bad)));
            assertEquals("重定向状态码应为 301 或 302。", failure.getMessage());
        }
        assertThrows(IllegalArgumentException.class, () -> manager.save(edit.copy().put("redirectKeepPath", "yes")));
        assertThrows(IllegalArgumentException.class, () -> manager.save(site(port, target).put("action", "rewrite")));
        String message = "重定向地址应为完整的 http:// 或 https:// 地址，或以 / 开头的本站路径，不能包含空格或账号。";
        for (String bad : List.of("", "//evil.example/x", "javascript:alert(1)", "ftp://host/", "http://user:pass@host/", "http://@host/",
                "https:///x", "https://host/a b", "https://host/a\\b", "relative/path",
                "https://host/" + "a".repeat(2100), "https://host/\r\nInjected: 1", "https://host\t/x")) {
            var failure = assertThrows(IllegalArgumentException.class, () -> manager.save(edit.copy().put("target", bad)), bad);
            assertEquals(message, failure.getMessage());
        }
        for (String bad : List.of("https://host:0/x", "https://host:65536/x")) {
            var failure = assertThrows(IllegalArgumentException.class, () -> manager.save(edit.copy().put("target", bad)), bad);
            assertEquals("目标端口应在 1 到 65535 之间。", failure.getMessage());
        }
        var path = assertThrows(IllegalArgumentException.class, () -> manager.save(edit.copy().put("redirectKeepPath", true)));
        assertEquals("保留请求路径时，重定向地址只填协议、主机和可选端口，不能带路径。", path.getMessage());
        assertThrows(IllegalArgumentException.class, () -> manager.save(edit.copy().put("redirectKeepPath", true).put("target", "/x")));
        // 每次失败后，已保存的规则、监听和运行状态都不变。
        assertEquals(saved, manager.list().getFirst());
        assertEquals("https://www.example.com/ok", header(get(port, IP, "/"), "Location"));
        // 保存成功时规范化地址：协议小写，省略末尾斜杠，国际化域名转成 ASCII。
        var normalized = manager.save(edit.copy().put("target", "HTTPS://例子.测试:443/"));
        assertEquals("https://xn--fsqu00a.xn--0zwm56d:443", normalized.getString("target"));
        // TCP、UDP 不能重定向，提交的目标类型按转发处理。
        var tcp = manager.save(site(freePort(), target).put("protocol", "TCP").put("target", IP + ":" + target)
                .put("action", "redirect").put("redirectKeepPath", true));
        assertEquals("forward", tcp.getString("action"));
        assertFalse(tcp.getBoolean("redirectKeepPath"));
        assertTrue(tcp.getBoolean("running"));
    }

    @Test void rejectsRedirectLoops() throws Exception {
        int origin = backend(r -> r.response().end("upstream")).actualPort();
        int port = freePort();
        String loop = "重定向地址与本规则入口相同，会造成循环重定向，请更换地址、协议或端口。";
        var failure = assertThrows(IllegalArgumentException.class, () -> manager.save(redirect(port, "http://example.com:" + port + "/").put("domain", "example.com")));
        assertEquals(loop, failure.getMessage());
        assertThrows(IllegalArgumentException.class, () -> manager.save(redirect(port, "http://" + IP + ":" + port + "/x")));
        // 路径前缀覆盖了跳转目标的本站路径。
        assertThrows(IllegalArgumentException.class, () -> manager.save(redirect(port, "/x")));
        assertThrows(IllegalArgumentException.class, () -> manager.save(redirect(port, "http://app.example.com:" + port)
                .put("domain", "*.example.com").put("redirectKeepPath", true)));
        assertTrue(manager.list().isEmpty());

        // 换协议、换端口，或跳转后的路径由同入口的其他规则响应时不成环。
        manager.save(redirect(port, "https://example.com").put("domain", "example.com").put("redirectKeepPath", true));
        manager.save(redirect(port, "http://example.com:" + origin).put("domain", "example.com").put("path", "/port").put("redirectKeepPath", true));
        manager.save(site(port, origin).put("domain", "other.test").put("path", "/moved"));
        manager.save(redirect(port, "http://other.test:" + port + "/moved/page").put("domain", "other.test").put("path", "/old"));
        assertThrows(IllegalArgumentException.class, () -> manager.save(redirect(port, "http://other.test:" + port + "/legacy/page").put("domain", "other.test").put("path", "/legacy")));
        assertThrows(IllegalArgumentException.class, () -> manager.save(redirect(port, "http://other.test:" + port)
                .put("domain", "other.test").put("path", "/older").put("redirectKeepPath", true)));
        // 通配域名跳到已有精确域名规则的主机时，请求由那条规则响应，不成环。
        manager.save(site(port, origin).put("domain", "app.example.com"));
        manager.save(redirect(port, "http://app.example.com:" + port).put("domain", "*.example.com").put("redirectKeepPath", true));
        assertEquals("http://app.example.com:" + port + "/page", header(get(port, "blog.example.com", "/page"), "Location"));
        assertTrue(get(port, "app.example.com", "/page").endsWith("upstream"));
        assertEquals(6, manager.list().size());
    }

    @Test void keepsRedirectFieldsForOldClientsAndRestoresBothKinds() throws Exception {
        int target = backend(r -> r.response().end("ok")).actualPort();
        int port = freePort();
        int moved = freePort();
        String legacy = UUID.randomUUID().toString();
        String jump = UUID.randomUUID().toString();
        String broken = UUID.randomUUID().toString();
        store.put("rules", legacy, site(port, target).put("id", legacy));
        store.put("rules", jump, redirect(moved, "https://www.example.com/moved").put("id", jump).put("redirectStatus", 302));
        store.put("rules", broken, redirect(moved, "/x").put("id", broken).put("redirectStatus", 308).put("redirectKeepPath", true));
        manager.close();
        manager = new ProxyManager(vertx, store, ignored -> {});
        manager.restore();
        assertEquals(3, manager.list().size());
        // 没有目标类型字段的旧记录按转发加载。
        var old = manager.list().stream().filter(row -> row.getString("id").equals(legacy)).findFirst().orElseThrow();
        assertEquals("forward", old.getString("action"));
        assertEquals(301, old.getInteger("redirectStatus"));
        assertFalse(old.getBoolean("redirectKeepPath"));
        assertTrue(get(port, IP, "/").endsWith("ok"));
        assertEquals("https://www.example.com/moved", header(get(moved, IP, "/anywhere"), "Location"));
        // 恢复失败的规则仍回显目标类型字段，可以直接停用。
        var failed = manager.list().stream().filter(row -> row.getString("id").equals(broken)).findFirst().orElseThrow();
        assertFalse(failed.getString("error").isEmpty());
        assertEquals(308, failed.getInteger("redirectStatus"));
        assertTrue(failed.getBoolean("redirectKeepPath"));
        assertFalse(manager.save(failed.put("enabled", false)).getBoolean("running"));

        // 旧版页面只发送原有字段。
        var row = manager.list().stream().filter(item -> item.getString("id").equals(jump)).findFirst().orElseThrow();
        var oldClient = new JsonObject();
        for (String key : List.of("id", "name", "protocol", "bind", "port", "domain", "path", "target", "certId", "enabled", "timeout")) {
            oldClient.put(key, row.getValue(key));
        }
        var stopped = manager.save(oldClient.copy().put("enabled", false));
        assertEquals("redirect", stopped.getString("action"));
        assertEquals(302, stopped.getInteger("redirectStatus"));
        assertFalse(stopped.getBoolean("running"));
        var renamed = manager.save(oldClient.put("name", "旧版页面改名"));
        assertEquals("redirect", renamed.getString("action"));
        assertEquals("旧版页面改名", renamed.getString("name"));
        assertEquals("https://www.example.com/moved", store.get("rules", jump).getString("target"));
        var tcp = manager.save(oldClient.copy().put("protocol", "TCP").put("target", IP + ":" + target));
        assertEquals("forward", tcp.getString("action"));
        assertEquals(301, tcp.getInteger("redirectStatus"));
        // 新版页面显式提交目标类型时才修改。
        var forwarded = manager.save(tcp.copy().put("protocol", "HTTP").put("action", "redirect").put("target", "https://www.example.com/back"));
        assertEquals("redirect", forwarded.getString("action"));
        assertEquals("https://www.example.com/back", header(get(moved, IP, "/"), "Location"));

        // 测试连接：完整地址探测主机，本站路径只校验格式。
        manager.test(new JsonObject().put("protocol", "HTTP").put("action", "redirect").put("target", "/local/path"));
        manager.test(new JsonObject().put("protocol", "HTTP").put("action", "redirect").put("target", "http://" + IP + ":" + target + "/moved"));
        assertThrows(IllegalStateException.class, () -> manager.test(new JsonObject().put("protocol", "HTTP").put("action", "redirect")
                .put("target", "http://" + IP + ":" + freePort())));
        assertThrows(IllegalArgumentException.class, () -> manager.test(new JsonObject().put("protocol", "HTTP").put("action", "redirect")
                .put("redirectStatus", 308).put("target", "/x")));
        manager.test(new JsonObject().put("protocol", "TCP").put("action", "redirect").put("target", IP + ":" + target));
    }

    @Test void servesRedirectOverTlsAndKeepsHttp01AheadOfIt() throws Exception {
        var cert = TestCertificates.create("a", "www.example.com");
        manager.install(cert, () -> {});
        int secure = freePort();
        var https = site(secure, 0).put("protocol", "HTTPS").put("domain", "www.example.com").put("certId", "a")
                .put("action", "redirect").put("target", "https://new.example.com").put("redirectKeepPath", true);
        manager.save(https);
        String tls = tlsGet(secure, "www.example.com", cert);
        assertTrue(tls.startsWith("HTTP/1.1 301"), tls);
        assertEquals("https://new.example.com/", header(tls, "Location"));
        // HTTPS 入口要先完成握手，证书缺失或与域名不符时不能启用重定向规则。
        assertThrows(IllegalArgumentException.class, () -> manager.save(https.copy().put("id", "").put("path", "/other").put("domain", "other.example.com")));
        assertThrows(IllegalArgumentException.class, () -> manager.save(https.copy().put("id", "").put("path", "/other").put("certId", "")));
        assertThrows(IllegalArgumentException.class, () -> manager.remove("a", () -> fail("被引用的证书不应删除")));
        manager.close();

        // HTTP-01 验证路径仍优先于重定向，其他路径照常跳转。
        int plain = freePort();
        manager = new ProxyManager(vertx, store, ignored -> {}, new Rule.Binding("HTTP", IP, plain));
        manager.save(redirect(plain, "https://new.example.com").put("redirectStatus", 302));
        String path = "/.well-known/acme-challenge/token";
        try (var challenge = manager.publish("www.example.com", "token", "answer")) {
            assertTrue(get(plain, "www.example.com", path).endsWith("answer"));
            assertTrue(get(plain, "www.example.com", path + "-extra").startsWith("HTTP/1.1 302"));
            assertTrue(get(plain, "other.example.com", path).startsWith("HTTP/1.1 302"));
        }
        assertTrue(get(plain, "www.example.com", path).startsWith("HTTP/1.1 302"));
    }

    @Test void switchesBetweenForwardAndRedirectAndKeepsOldRouteOnFailure() throws Exception {
        int origin = backend(r -> r.response().end("upstream")).actualPort();
        int port = freePort();
        String id = manager.save(site(port, origin)).getString("id");
        var jump = manager.save(redirect(port, "https://www.example.com").put("id", id));
        assertEquals("redirect", store.get("rules", id).getString("action"));
        assertTrue(get(port, IP, "/").startsWith("HTTP/1.1 301"));
        // 不带目标类型的保存沿用重定向，显式提交才切回转发。
        assertEquals("redirect", manager.save(site(port, origin).put("id", id)).getString("action"));
        var back = manager.save(site(port, origin).put("id", id).put("action", "forward"));
        assertEquals("forward", back.getString("action"));
        assertTrue(get(port, IP, "/").endsWith("upstream"));
        var again = manager.save(redirect(port, "https://www.example.com/next").put("id", id).put("redirectStatus", 302));
        assertTrue(get(port, IP, "/").startsWith("HTTP/1.1 302"));
        assertEquals("https://www.example.com/next", header(get(port, IP, "/"), "Location"));
        store.close();
        assertThrows(IllegalStateException.class, () -> manager.save(site(port, origin).put("id", id)));
        assertEquals(again, manager.list().getFirst());
        assertTrue(get(port, IP, "/").startsWith("HTTP/1.1 302"));
    }

    @Test void waitsForAPortThatIsStillBeingReleasedAfterItsListenerClosed() throws Exception {
        int origin = backend(r -> r.response().end("ok")).actualPort();
        int port = freePort();
        var rule = manager.save(site(port, origin));
        // 模拟监听关闭后端口晚几毫秒才释放：停用后的前三次试绑报告被占用。
        AtomicInteger stale = new AtomicInteger();
        manager.checkPortsWith(binding -> {
            if (stale.getAndDecrement() > 0) throw new IllegalStateException("模拟端口尚未释放");
            WebListener.checkAvailable(binding);
        });
        stale.set(3);
        manager.save(rule.copy().put("enabled", false));
        long started = System.nanoTime();
        var enabled = manager.save(rule);
        assertTrue(enabled.getBoolean("running"));
        assertTrue(stale.get() < 0);
        assertTrue(System.nanoTime() - started >= TimeUnit.MILLISECONDS.toNanos(10), "应等待端口释放后才重新监听");
        assertTrue(get(port, IP, "/").endsWith("ok"));
    }

    @Test void givesUpWhenThePortStaysBusyAfterReleaseAndKeepsTheRuleDisabled() throws Exception {
        int origin = backend(r -> r.response().end("ok")).actualPort();
        int port = freePort();
        var rule = manager.save(site(port, origin));
        manager.save(rule.copy().put("enabled", false));
        manager.checkPortsWith(binding -> { throw new IllegalStateException("模拟端口被占用"); });
        long started = System.nanoTime();
        var failure = assertThrows(IllegalStateException.class, () -> manager.save(rule));
        long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertEquals("模拟端口被占用", failure.getMessage());
        assertTrue(millis >= 900 && millis < 5000, () -> "等待了 " + millis + " 毫秒");
        var saved = manager.list().getFirst();
        assertFalse(saved.getBoolean("running"));
        assertEquals("", saved.getString("error"));
        // 失败后不留下监听，端口仍可由其他程序使用。
        try (var probe = new ServerSocket(port, 1, InetAddress.ofLiteral(IP))) {
            assertEquals(port, probe.getLocalPort());
        }
    }

    @Test void reportsAPortHeldByAnotherProgramWithoutWaiting() throws Exception {
        int origin = backend(r -> r.response().end("ok")).actualPort();
        int port = freePort();
        try (var occupied = new ServerSocket(port, 1, InetAddress.ofLiteral(IP))) {
            long started = System.nanoTime();
            var failure = assertThrows(IllegalStateException.class, () -> manager.save(site(port, origin)));
            assertTrue(failure.getMessage().contains("无法监听端口 " + port), failure::getMessage);
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(1), "被其他程序占用时不应等待");
        }
        assertTrue(manager.list().isEmpty());
    }
}

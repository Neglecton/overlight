package com.suhoan.overlight;

import com.sun.net.httpserver.HttpServer;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** 仅操作本测试启动的父子进程和独立临时数据库。 */
class RecoveryTest {
    private final LinkedBlockingQueue<String> lines = new LinkedBlockingQueue<>();
    private String admin, cookie, csrf;
    private HttpClient http;

    @Test @Timeout(75) void restartsAfterLosingWorkerAndRestoresRules(@TempDir Path directory) throws Exception {
        verifyRecovery(directory, new ProcessBuilder(javaExecutable(), "-cp", System.getProperty("java.class.path"), Launcher.class.getName()));
    }

    static String javaExecutable() {
        return Path.of(System.getProperty("java.home"), "bin", "java").toString();
    }

    void verifyRecovery(Path directory, ProcessBuilder launcher) throws Exception {
        var loopback = InetAddress.ofLiteral("127.0.0.1");
        var backend = HttpServer.create(new InetSocketAddress(loopback, 0), 8);
        backend.createContext("/", exchange -> {
            try (exchange) {
                exchange.sendResponseHeaders(200, 2);
                exchange.getResponseBody().write("ok".getBytes(UTF_8));
            }
        });
        backend.start();
        int port;
        try (var socket = new ServerSocket(0, 1, loopback)) { port = socket.getLocalPort(); }
        launcher.command().addAll(List.of("--port", "0", "--data", directory.resolve("独立数据 1").toString()));
        var supervisor = launcher.redirectErrorStream(true).start();
        Thread.startVirtualThread(() -> {
            try (var reader = new BufferedReader(new InputStreamReader(supervisor.getInputStream(),
                    java.nio.charset.Charset.forName(System.getProperty("native.encoding", "UTF-8"))))) {
                reader.lines().forEach(lines::offer);
            } catch (Exception ignored) {
                // 测试退出期间管道可能已经关闭。
            } finally {
                lines.offer("<进程输出已结束>");
            }
        });
        ProcessHandle worker = null;
        try (var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            http = client;
            worker = worker(supervisor);
            String code = waitFor(" ([A-Z2-9]{12})$");
            assertTrue(get(admin).contains("<title>Overlight"));
            var credentials = new JsonObject().put("password", "local recovery test");
            post("setup", credentials.copy().put("code", code));
            post("rules/save", new JsonObject().put("name", "恢复验证").put("protocol", "HTTP")
                    .put("bind", "127.0.0.1").put("port", port).put("target", "http://127.0.0.1:" + backend.getAddress().getPort()));
            String endpoint = "http://127.0.0.1:" + port + "/hello";
            assertEquals("ok", get(endpoint));
            int jump;
            try (var socket = new ServerSocket(0, 1, loopback)) { jump = socket.getLocalPort(); }
            post("rules/save", new JsonObject().put("name", "跳转验证").put("protocol", "HTTP")
                    .put("bind", "127.0.0.1").put("port", jump).put("action", "redirect")
                    .put("redirectStatus", 301).put("target", "https://example.com/moved"));
            assertRedirect(jump);
            long before = System.nanoTime();
            assertTrue(worker.destroyForcibly());
            worker.onExit().get(10, TimeUnit.SECONDS);
            ProcessHandle replacement = worker(supervisor);
            assertNotEquals(worker.pid(), replacement.pid());
            worker = replacement;
            assertEquals("ok", get(endpoint));
            assertRedirect(jump);
            System.out.printf("工作进程退出至代理恢复耗时 %d 毫秒%n", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - before));
            cookie = csrf = null;
            post("login", credentials);
            var rules = new JsonObject(get(admin + "api/state")).getJsonArray("rules");
            var rule = rules.stream().map(item -> (JsonObject) item).filter(item -> "恢复验证".equals(item.getString("name")))
                    .findFirst().orElseThrow();
            assertTrue(rule.getBoolean("running"));
            var restored = rules.stream().map(item -> (JsonObject) item).filter(item -> "跳转验证".equals(item.getString("name")))
                    .findFirst().orElseThrow();
            assertTrue(restored.getBoolean("running"));
            assertEquals("redirect", restored.getString("action"));
        } finally {
            backend.stop(0);
            supervisor.destroy();
            if (!supervisor.waitFor(16, TimeUnit.SECONDS)) supervisor.destroyForcibly();
            if (worker != null && worker.isAlive()) {
                try { worker.onExit().get(15, TimeUnit.SECONDS); }
                finally { if (worker.isAlive()) worker.destroyForcibly(); }
            }
        }
        assertFalse(worker.isAlive());
        try (var reopened = new com.suhoan.overlight.store.Store(directory.resolve("独立数据 1"))) {
            assertEquals(2, reopened.list("rules").size());
        }
    }

    // JDK HttpClient 默认不跟随重定向，这里核对代理自己返回的状态和 Location。
    private void assertRedirect(int port) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/hello")).timeout(Duration.ofSeconds(5)).build();
        var result = http.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(301, result.statusCode(), result.body());
        assertEquals("https://example.com/moved", result.headers().firstValue("Location").orElseThrow());
    }

    private ProcessHandle worker(Process supervisor) throws Exception {
        long pid = Long.parseLong(waitFor("worker PID=([0-9]+)"));
        ProcessHandle child = supervisor.children().filter(candidate -> candidate.pid() == pid).findFirst().orElseThrow();
        admin = waitFor("(http://127\\.0\\.0\\.1:[0-9]+/)");
        return child;
    }

    private String waitFor(String expression) throws Exception {
        Pattern pattern = Pattern.compile(expression);
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (System.nanoTime() < end) {
            String line = lines.poll(1, TimeUnit.SECONDS);
            if (line == null) continue;
            if (line.startsWith("启动失败") || line.startsWith("<进程输出已结束>")) throw new AssertionError(line);
            var match = pattern.matcher(line);
            if (match.find()) return match.group(1);
        }
        throw new AssertionError("进程未输出预期内容 " + expression);
    }

    private void post(String path, JsonObject value) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(admin + "api/" + path)).timeout(Duration.ofSeconds(8))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(value.encode()));
        if (cookie != null) request.header("Cookie", cookie).header("X-CSRF-Token", csrf);
        var result = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, result.statusCode(), result.body());
        if (cookie == null) {
            cookie = result.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
            csrf = new JsonObject(result.body()).getString("csrf");
        }
    }

    private String get(String url) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5));
        if (cookie != null && url.startsWith(admin)) request.header("Cookie", cookie).header("X-CSRF-Token", csrf);
        var result = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, result.statusCode(), result.body());
        return result.body();
    }
}

package com.suhoan.overlight;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import com.suhoan.overlight.proxy.ProxyManager;
import com.suhoan.overlight.store.Store;

import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class LoadTest {
    private static final String LOCAL = "127.0.0.1";

    @Test @Timeout(90) void transfersConcurrentlyThroughLocalProxy(@TempDir Path data) throws Exception {
        var vertx = Vertx.vertx();
        int readers = 32;
        int rounds = Integer.getInteger("overlight.rounds", 32);
        var memory = ManagementFactory.getMemoryMXBean();
        var body = Buffer.buffer(new byte[16 * 1024]);
        try (var store = new Store(data); var manager = new ProxyManager(vertx, store, _ -> {});
             var pool = Executors.newVirtualThreadPerTaskExecutor();
             var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            var upstream = vertx.createHttpServer().requestHandler(req -> req.response().end(body))
                    .listen(0, LOCAL).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
            int port;
            try (var available = new ServerSocket(0, 1, InetAddress.ofLiteral(LOCAL))) { port = available.getLocalPort(); }
            var rule = manager.save(new JsonObject().put("protocol", "HTTP").put("name", "并发验证").put("bind", LOCAL)
                    .put("port", port).put("target", "http://" + LOCAL + ":" + upstream.actualPort()));
            var request = HttpRequest.newBuilder(URI.create("http://" + LOCAL + ":" + port + "/sample")).timeout(Duration.ofSeconds(10)).build();
            for (int i = 0; i < 32; i++) check(client, request, body.length());
            long heap = memory.getHeapMemoryUsage().getUsed();
            var times = new long[readers * rounds];
            long start = System.nanoTime();
            var tasks = new ArrayList<Future<?>>();
            for (int i = 0; i < readers; i++) {
                int offset = i * rounds;
                tasks.add(pool.submit(() -> {
                    for (int j = 0; j < rounds; j++) {
                        long before = System.nanoTime();
                        check(client, request, body.length());
                        times[offset + j] = System.nanoTime() - before;
                    }
                    return null;
                }));
            }
            for (var task : tasks) task.get();
            double seconds = (System.nanoTime() - start) / 1e9;
            Arrays.sort(times);
            System.out.printf("回环 HTTP，%d 路并发，共 %d 次，%.2f 秒，%.0f 次/秒，%.1f MiB/s，P95 %.2f ms，测试 JVM 堆 %.1f → %.1f MiB%n",
                    readers, times.length, seconds, times.length / seconds, times.length * (double) body.length() / seconds / 1048576,
                    times[(int) (times.length * 0.95)] / 1e6, heap / 1048576.0, memory.getHeapMemoryUsage().getUsed() / 1048576.0);
            manager.delete(rule.getString("id"));
            assertTrue(manager.list().isEmpty());
            upstream.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
        } finally {
            vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        }
    }

    private static void check(HttpClient client, HttpRequest request, int expected) throws Exception {
        var response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, response.statusCode());
        assertEquals(expected, response.body().length);
    }
}

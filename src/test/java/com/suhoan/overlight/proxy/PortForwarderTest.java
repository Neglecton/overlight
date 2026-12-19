package com.suhoan.overlight.proxy;

import io.vertx.core.Vertx;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Random;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@Timeout(15)
class PortForwarderTest {
    private static final InetAddress LOCAL = InetAddress.ofLiteral("127.0.0.1");
    private static Vertx vertx;

    @BeforeAll static void setUp() { vertx = Vertx.vertx(); }

    @AfterAll static void tearDown() throws Exception {
        vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
    }

    @Test void forwardsLargeRequestAndResponseAfterClientFin() throws Exception {
        byte[] data = new byte[2 * 1024 * 1024 + 17];
        new Random(42).nextBytes(data);
        int port = tcpPort();
        try (var target = listen();
             var _ = open(rule("TCP", port, target.getLocalPort()));
             var client = connect(port);
             var backend = accept(target);
             var tasks = Executors.newVirtualThreadPerTaskExecutor()) {
            // 目标读到 FIN 才响应。请求和响应都超过一般套接字的收发缓冲区。
            var exchange = tasks.submit(() -> {
                client.getOutputStream().write(data);
                client.shutdownOutput();
                return client.getInputStream().readAllBytes();
            });
            assertArrayEquals(data, backend.getInputStream().readAllBytes());
            backend.getOutputStream().write(data);
            backend.shutdownOutput();
            assertArrayEquals(data, exchange.get(5, TimeUnit.SECONDS));
        }
    }

    @Test void tcpUpdateKeepsExistingRouteAndTimesOutOnlyNewIdleClient() throws Exception {
        int port = tcpPort();
        try (var first = listen(); var second = listen();
             var proxy = open(rule("TCP", port, first.getLocalPort()));
             var client = connect(port); var oldBackend = accept(first)) {
            var next = rule("TCP", port, second.getLocalPort()).put("timeout", 1);
            proxy.update(next);
            assertThrows(IllegalArgumentException.class, () -> proxy.update(next.copy().put("protocol", "UDP")));
            assertThrows(IllegalArgumentException.class, () -> proxy.update(next.copy().put("target", "[invalid]:1")));
            try (var idle = connect(port); var newBackend = accept(second)) {
                assertEquals(-1, idle.getInputStream().read());
                assertEquals(-1, newBackend.getInputStream().read());
            }
            // 旧连接仍按原超时工作，目标先半关闭也允许客户端继续发送。
            oldBackend.shutdownOutput();
            assertEquals(-1, client.getInputStream().read());
            client.getOutputStream().write(73);
            client.shutdownOutput();
            assertArrayEquals(new byte[]{73}, oldBackend.getInputStream().readAllBytes());
        }
    }

    @Test void tcpStopDrainsAndReleasesPortBeforeWaiting() throws Exception {
        int port = tcpPort();
        try (var target = listen();
             var proxy = open(rule("TCP", port, target.getLocalPort()));
             var client = connect(port); var backend = accept(target);
             var tasks = Executors.newVirtualThreadPerTaskExecutor()) {
            client.shutdownOutput();
            assertEquals(-1, backend.getInputStream().read());
            var stopped = tasks.submit(proxy::close);
            // 端口已可重新绑定时，原连接仍应有机会发完响应。
            try (var replacement = new ServerSocket()) {
                replacement.setReuseAddress(true);
                var bind = new InetSocketAddress(LOCAL, port);
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
                while (true) {
                    try {
                        replacement.bind(bind);
                        break;
                    } catch (java.net.BindException busy) {
                        if (System.nanoTime() >= deadline) throw busy;
                        Thread.sleep(10);
                    }
                }
                backend.getOutputStream().write(99);
                backend.shutdownOutput();
                assertArrayEquals(new byte[]{99}, client.getInputStream().readAllBytes());
            }
            stopped.get(3, TimeUnit.SECONDS);
            assertThrows(IllegalStateException.class, () -> proxy.update(rule("TCP", port, target.getLocalPort())));
        }
    }

    @Test void tcpStopForcesUnfinishedConnectionsClosedAfterGracePeriod() throws Exception {
        int port = tcpPort();
        try (var target = listen();
             var proxy = open(rule("TCP", port, target.getLocalPort()));
             var client = connect(port); var backend = accept(target);
             var tasks = Executors.newVirtualThreadPerTaskExecutor()) {
            // 双方都不主动结束连接，关闭仍须在默认空闲超时之前完成。
            tasks.submit(proxy::close).get(4, TimeUnit.SECONDS);
            assertEquals(-1, client.getInputStream().read());
            assertEquals(-1, backend.getInputStream().read());
        }
    }

    @Test void udpPreservesEmptyDatagramsAndRejectsForgedReply() throws Exception {
        int port = udpPort();
        var address = new InetSocketAddress(LOCAL, port);
        try (var target = datagram(); var other = datagram(); var client = datagram();
             var _ = open(rule("UDP", port, target.getLocalPort()))) {
            send(client, address, new byte[0]);
            var packet = receive(target);
            assertEquals(0, packet.getLength());
            send(other, packet.getSocketAddress(), new byte[]{-1});
            client.setSoTimeout(300);
            assertThrows(SocketTimeoutException.class, () -> receive(client));
            client.setSoTimeout(4000);
            target.send(packet);
            assertEquals(0, receive(client).getLength());
        }
    }

    @Test void udpSeparatesConcurrentClients() throws Exception {
        int port = udpPort();
        var address = new InetSocketAddress(LOCAL, port);
        try (var target = datagram();
             var _ = open(rule("UDP", port, target.getLocalPort()));
             var tasks = Executors.newVirtualThreadPerTaskExecutor()) {
            var clients = new ArrayList<Future<Void>>();
            for (int i = 0; i < 12; i++) {
                byte[] request = new byte[4096 + i];
                new Random(i).nextBytes(request);
                clients.add(tasks.submit(() -> {
                    try (var client = datagram()) {
                        send(client, address, request);
                        DatagramPacket reply = receive(client);
                        assertEquals(address, reply.getSocketAddress());
                        assertArrayEquals(request, bytes(reply));
                    }
                    return null;
                }));
            }
            var packets = new ArrayList<DatagramPacket>();
            var sources = new HashSet<SocketAddress>();
            for (int i = 0; i < clients.size(); i++) {
                var packet = receive(target);
                packets.add(packet);
                assertTrue(sources.add(packet.getSocketAddress()));
            }
            // 故意逆序返回，确保回包不依赖最近发包的客户端。
            for (var packet : packets.reversed()) target.send(packet);
            for (var client : clients) client.get(5, TimeUnit.SECONDS);
        }
    }

    @Test void udpUpdateDropsLateRepliesAndIdleMappingsExpire() throws Exception {
        int port = udpPort();
        var address = new InetSocketAddress(LOCAL, port);
        try (var first = datagram(); var second = datagram(); var client = datagram();
             var proxy = open(rule("UDP", port, first.getLocalPort()))) {
            send(client, address, new byte[]{1});
            var oldPacket = receive(first);
            proxy.update(rule("UDP", port, second.getLocalPort()).put("timeout", 1));
            first.send(oldPacket);
            byte[] large = new byte[60_000];
            new Random(7).nextBytes(large);
            send(client, address, large);
            var current = receive(second);
            second.send(current);
            assertArrayEquals(large, bytes(receive(client)));

            // 等待超过空闲时间和一次回收周期。直接向旧端口发送，避免假定系统不会复用临时端口。
            Thread.sleep(1800);
            second.send(current);
            client.setSoTimeout(300);
            assertThrows(SocketTimeoutException.class, () -> receive(client));
            client.setSoTimeout(4000);
            send(client, address, new byte[]{3});
            second.send(receive(second));
            assertArrayEquals(new byte[]{3}, bytes(receive(client)));
        }
        try (var rebound = new DatagramSocket(address)) {
            assertEquals(port, rebound.getLocalPort());
        }
    }

    @Test void failedBindReportsChineseErrorAndCanBeRetried() throws Exception {
        JsonObject config;
        try (var occupied = datagram()) {
            config = rule("UDP", occupied.getLocalPort(), 1);
            var error = assertThrows(IllegalStateException.class, () -> open(config));
            assertTrue(error.getMessage().contains("端口"));
        }
        try (var proxy = open(config)) {
            assertNotNull(proxy);
        }
    }

    @Test void releasesListeningPortBeforeCloseReturns() throws Exception {
        int port = tcpPort();
        for (int i = 0; i < 50; i++) {
            // 不建立连接，只验证 close() 返回后端口已经真正释放，可以在同一端口立即重新监听。
            var forwarder = open(rule("TCP", port, port));
            forwarder.close();
            try (var probe = new ServerSocket()) {
                probe.setReuseAddress(true);
                probe.bind(new InetSocketAddress(LOCAL, port));
            }
        }
    }

    private static JsonObject rule(String protocol, int port, int targetPort) {
        return new JsonObject().put("id", "test").put("name", "转发测试").put("protocol", protocol)
                .put("bind", LOCAL.getHostAddress()).put("port", port).put("target", "127.0.0.1:" + targetPort);
    }

    private static PortForwarder open(JsonObject config) {
        return PortForwarder.open(vertx, config, ignored -> {});
    }

    private static int tcpPort() throws IOException {
        try (var socket = listen()) { return socket.getLocalPort(); }
    }

    private static int udpPort() throws IOException {
        try (var socket = datagram()) { return socket.getLocalPort(); }
    }

    private static ServerSocket listen() throws IOException {
        var socket = new ServerSocket(0, 16, LOCAL);
        socket.setSoTimeout(4000);
        return socket;
    }

    private static Socket connect(int port) throws IOException {
        var socket = new Socket(LOCAL, port);
        socket.setSoTimeout(4000);
        return socket;
    }

    private static Socket accept(ServerSocket server) throws IOException {
        Socket socket = server.accept();
        socket.setSoTimeout(4000);
        return socket;
    }

    private static DatagramSocket datagram() throws IOException {
        var socket = new DatagramSocket(0, LOCAL);
        socket.setSoTimeout(4000);
        return socket;
    }

    private static void send(DatagramSocket source, SocketAddress target, byte[] data) throws IOException {
        source.send(new DatagramPacket(data, data.length, target));
    }

    private static DatagramPacket receive(DatagramSocket socket) throws IOException {
        var packet = new DatagramPacket(new byte[65535], 65535);
        socket.receive(packet);
        return packet;
    }

    private static byte[] bytes(DatagramPacket packet) {
        return Arrays.copyOf(packet.getData(), packet.getLength());
    }
}

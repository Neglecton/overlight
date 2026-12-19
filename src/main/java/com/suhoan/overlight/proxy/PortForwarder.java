package com.suhoan.overlight.proxy;

import io.vertx.core.Vertx;
import io.vertx.core.json.JsonObject;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedSelectorException;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.UnsupportedAddressTypeException;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;

/** 一条转发规则独占一个监听端口。打开、更新和关闭都在调用方的虚拟线程上完成。 */
public final class PortForwarder implements AutoCloseable {
    private static final long SWEEP_MS = 500;
    private static final long DRAIN_NS = TimeUnit.SECONDS.toNanos(2);
    private static final int MAX_TCP_CONNECTIONS = 4096;
    private static final int MAX_UDP_CLIENTS = 1024;

    private final Consumer<String> log;
    private final AtomicLong nextLog = new AtomicLong(System.nanoTime());
    private final Listener listener;
    private volatile Route rule;
    private volatile boolean closed;

    private record Route(boolean udp, InetSocketAddress bind, InetSocketAddress target, long timeoutNs) {
        static Route parse(JsonObject input) {
            try {
                boolean udp = switch (input.getString("protocol")) {
                    case "TCP" -> false;
                    case "UDP" -> true;
                    default -> throw new IllegalArgumentException();
                };
                int seconds = input.getInteger("timeout", udp ? 120 : 60);
                int port = input.getInteger("port");
                var bind = new InetSocketAddress(InetAddress.ofLiteral(input.getString("bind")), port);
                String target = input.getString("target");
                int split = target.lastIndexOf(':');
                String host = target.substring(0, split);
                int targetPort = Integer.parseInt(target.substring(split + 1));
                if (seconds <= 0 || port <= 0 || targetPort <= 0 || host.isBlank()) {
                    throw new IllegalArgumentException();
                }
                // 先在调用线程解析完整目标，支持带方括号的 IPv6。失败时不改变正在使用的规则。
                var address = new InetSocketAddress(InetAddress.getByName(host), targetPort);
                return new Route(udp, bind, address, TimeUnit.SECONDS.toNanos(seconds));
            } catch (UnknownHostException failure) {
                throw new IllegalArgumentException("无法解析转发目标，请检查主机名和 DNS 设置。");
            } catch (RuntimeException failure) {
                throw new IllegalArgumentException("端口转发规则无效，请检查协议、监听地址、端口、目标和超时。");
            }
        }
    }

    private PortForwarder(Vertx vertx, Route rule, Consumer<String> log) {
        this.rule = rule;
        this.log = log;
        listener = rule.udp ? new Udp() : new Tcp(vertx);
    }

    public static PortForwarder open(Vertx vertx, JsonObject rule, Consumer<String> log) {
        var forwarder = new PortForwarder(vertx, Route.parse(rule), log);
        try {
            forwarder.listener.start();
            return forwarder;
        } catch (IOException | RuntimeException failure) {
            forwarder.close();
            throw new IllegalStateException("无法启动端口转发，请检查监听地址、端口占用和系统权限。", failure);
        }
    }

    public synchronized void update(JsonObject input) {
        if (closed) throw new IllegalStateException("端口转发已关闭。");
        Route next = Route.parse(input);
        if (rule.udp != next.udp || !rule.bind.equals(next.bind)) {
            throw new IllegalArgumentException("更改协议、监听地址或端口时需要重新打开转发。");
        }
        if (!rule.equals(next)) listener.update(next);
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        listener.stop();
    }

    private abstract class Listener {
        abstract void start() throws IOException;
        void update(Route next) { rule = next; }
        abstract void stop();
    }

    // 每条规则最多每五秒报告一次，不传递报文、地址、规则名称或底层异常文本。
    private void warn(String message) {
        long now = System.nanoTime();
        long next = nextLog.get();
        if (closed || log == null || now - next < 0 || !nextLog.compareAndSet(next, now + TimeUnit.SECONDS.toNanos(5))) return;
        Thread.startVirtualThread(() -> {
            try { log.accept(message); } catch (RuntimeException ignored) { /* 日志故障不影响转发 */ }
        });
    }

    private void release(Closeable resource) {
        if (resource == null) return;
        try { resource.close(); } catch (IOException failure) { warn("释放转发连接失败。"); }
    }

    private final class Tcp extends Listener {
        private final Vertx vertx;
        private final Set<Tunnel> tunnels = new HashSet<>();
        private final AtomicBoolean sweeping = new AtomicBoolean();
        private ServerSocket server;
        private Thread acceptor;
        private long timer = -1;

        Tcp(Vertx vertx) { this.vertx = vertx; }

        @Override void start() throws IOException {
            server = new ServerSocket();
            server.setReuseAddress(true);
            server.bind(rule.bind);
            // 事件循环只调度工作。大量连接同时过期时，下一轮不会重复排队。
            timer = vertx.setPeriodic(SWEEP_MS, ignored -> {
                if (!closed && sweeping.compareAndSet(false, true)) Thread.startVirtualThread(this::expire);
            });
            acceptor = Thread.ofVirtual().name("overlight-tcp").start(this::accept);
        }

        private void accept() {
            while (!closed) {
                try {
                    Socket client = server.accept();
                    synchronized (tunnels) {
                        // 尚在连接目标的会话也计入上限，超限时不创建上游套接字或转发线程。
                        if (closed || tunnels.size() >= MAX_TCP_CONNECTIONS) {
                            release(client);
                            if (closed) return;
                            warn("TCP 连接数量已达上限，已拒绝新连接。");
                            continue;
                        }
                        var tunnel = new Tunnel(client, rule);
                        tunnels.add(tunnel);
                        Thread.startVirtualThread(tunnel::run);
                    }
                } catch (IOException failure) {
                    if (closed) return;
                    warn("TCP 接收连接失败，稍后重试。");
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(100));
                }
            }
        }

        // 双向共用空闲时间。即使两边都阻塞在写入，也能从外部关闭套接字。
        private void expire() {
            try {
                Tunnel[] snapshot;
                synchronized (tunnels) {
                    if (tunnels.isEmpty()) return;
                    snapshot = tunnels.toArray(Tunnel[]::new);
                }
                long now = System.nanoTime();
                for (Tunnel tunnel : snapshot) {
                    if (now - tunnel.active >= tunnel.route.timeoutNs) tunnel.abort();
                }
            } finally {
                sweeping.set(false);
            }
        }

        @Override void stop() {
            release(server);
            // ServerSocket.close() 返回时套接字未必已关闭：有线程阻塞在 accept() 时，端口要等它退出才释放。
            // 等它退出，调用方随后在同一端口重新监听才不会误判为被占用。
            if (acceptor != null) {
                try {
                    acceptor.join(Duration.ofSeconds(2));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
            if (timer != -1) vertx.cancelTimer(timer);
            long deadline = System.nanoTime() + DRAIN_NS;
            synchronized (tunnels) {
                while (!tunnels.isEmpty()) {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) break;
                    try {
                        TimeUnit.NANOSECONDS.timedWait(tunnels, remaining);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                for (Tunnel tunnel : tunnels) tunnel.abort();
            }
        }

        private final class Tunnel {
            private final Socket client;
            private final Socket upstream = new Socket(Proxy.NO_PROXY);
            private final Route route;
            private volatile long active = System.nanoTime();

            Tunnel(Socket client, Route route) {
                this.client = client;
                this.route = route;
            }

            void run() {
                try {
                    client.setTcpNoDelay(true);
                    upstream.setTcpNoDelay(true);
                    upstream.connect(route.target, (int) Math.min(Integer.MAX_VALUE, TimeUnit.NANOSECONDS.toMillis(route.timeoutNs)));
                    active = System.nanoTime();
                    Thread upload = Thread.startVirtualThread(() -> copy(client, upstream));
                    copy(upstream, client);
                    upload.join();
                } catch (IOException failure) {
                    if (!client.isClosed()) warn("TCP 目标连接失败，请检查目标服务。");
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                } finally {
                    abort();
                    synchronized (tunnels) {
                        tunnels.remove(this);
                        if (tunnels.isEmpty()) tunnels.notifyAll();
                    }
                }
            }

            private void copy(Socket source, Socket destination) {
                try {
                    var in = source.getInputStream();
                    var out = destination.getOutputStream();
                    byte[] buffer = new byte[16 * 1024];
                    for (int size; (size = in.read(buffer)) != -1; ) {
                        active = System.nanoTime();
                        // 写完才继续读，每个方向只持有一个固定大小的缓冲区。
                        out.write(buffer, 0, size);
                        active = System.nanoTime();
                    }
                    // 只传递这个方向的 FIN，另一个方向可能还在等待响应。
                    destination.shutdownOutput();
                } catch (IOException failure) {
                    if (!client.isClosed() && !upstream.isClosed()) warn("TCP 转发连接异常中断。");
                    abort();
                }
            }

            void abort() {
                release(client);
                release(upstream);
            }
        }
    }

    private final class Udp extends Listener {
        private final Map<SocketAddress, Peer> peers = new HashMap<>();
        private Selector selector;
        private DatagramChannel server;

        private static final class Peer {
            final SocketAddress client;
            final DatagramChannel channel;
            long active;

            Peer(SocketAddress client, DatagramChannel channel) {
                this.client = client;
                this.channel = channel;
            }
        }

        @Override void start() throws IOException {
            selector = Selector.open();
            server = DatagramChannel.open();
            server.configureBlocking(false);
            server.bind(rule.bind);
            server.register(selector, SelectionKey.OP_READ);
            // 原生 select 在 Windows 上会占用载体线程。每个 UDP 监听器用一个守护线程和一个共享报文缓冲区。
            Thread.ofPlatform().daemon().name("overlight-udp").start(this::receive);
        }

        private void receive() {
            ByteBuffer buffer = ByteBuffer.allocateDirect(65535);
            long lastSweep = System.nanoTime();
            while (!closed) {
                try {
                    selector.select(SWEEP_MS);
                    synchronized (peers) {
                        if (closed) return;
                        long now = System.nanoTime();
                        if (now - lastSweep >= TimeUnit.MILLISECONDS.toNanos(SWEEP_MS)) {
                            peers.values().removeIf(peer -> {
                                if (now - peer.active < rule.timeoutNs) return false;
                                release(peer.channel);
                                return true;
                            });
                            lastSweep = now;
                        }
                        var keys = selector.selectedKeys().iterator();
                        while (keys.hasNext()) {
                            SelectionKey key = keys.next();
                            keys.remove();
                            if (key.isValid()) forward(key, buffer.clear());
                        }
                    }
                } catch (ClosedSelectorException stopped) {
                    return;
                } catch (IOException failure) {
                    warn("UDP 等待报文失败，稍后重试。");
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(100));
                }
            }
        }

        private void forward(SelectionKey key, ByteBuffer buffer) {
            Peer peer = (Peer) key.attachment();
            try {
                SocketAddress sender = ((DatagramChannel) key.channel()).receive(buffer);
                if (sender == null) return;
                buffer.flip();
                if (peer == null) {
                    peer = peers.get(sender);
                    if (peer == null) peer = createPeer(sender);
                    if (peer == null) return;
                    // 已连接通道的 write 会跳过零长度报文，使用 send 保留合法的空数据报。
                    peer.channel.send(buffer, rule.target);
                } else {
                    // 每个客户端独占上游端口，回包的源 IP 和端口必须同时匹配目标。
                    if (!rule.target.equals(sender)) return;
                    server.send(buffer, peer.client);
                }
                // 非阻塞发送遇到拥塞时丢弃该数据报，不在用户态堆积报文。
                if (buffer.hasRemaining()) warn("UDP 发送拥塞，已丢弃报文。");
                peer.active = System.nanoTime();
            } catch (IOException | UnsupportedAddressTypeException failure) {
                if (peer != null) {
                    peers.remove(peer.client);
                    release(peer.channel);
                }
                warn("UDP 报文转发失败，请检查目标服务和网络状态。");
            }
        }

        private Peer createPeer(SocketAddress client) throws IOException {
            if (peers.size() >= MAX_UDP_CLIENTS) {
                warn("UDP 客户端数量已达上限，暂时丢弃新客户端的报文。");
                return null;
            }
            DatagramChannel channel = DatagramChannel.open();
            try {
                channel.configureBlocking(false);
                channel.bind(null);
                Peer peer = new Peer(client, channel);
                channel.register(selector, SelectionKey.OP_READ, peer);
                peers.put(client, peer);
                return peer;
            } catch (IOException | RuntimeException failure) {
                release(channel);
                throw failure;
            }
        }

        @Override void update(Route next) {
            synchronized (peers) {
                // UDP 没有连接结束事件。切换时注销旧通道，避免旧目标的迟到回包送给新会话。
                clearPeers();
                rule = next;
                selector.wakeup();
            }
        }

        private void clearPeers() {
            for (Peer peer : peers.values()) release(peer.channel);
            peers.clear();
        }

        @Override void stop() {
            synchronized (peers) {
                clearPeers();
                release(server);
                release(selector);
            }
        }
    }
}

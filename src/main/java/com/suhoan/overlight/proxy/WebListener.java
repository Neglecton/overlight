package com.suhoan.overlight.proxy;

import io.vertx.core.Future;
import io.vertx.core.Handler;
import io.vertx.core.MultiMap;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.Http1ClientConfig;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientConfig;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerConfig;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.http.HttpVersion;
import io.vertx.core.http.PoolOptions;
import io.vertx.core.http.RequestOptions;
import io.vertx.core.net.ClientSSLOptions;
import io.vertx.core.net.KeyCertOptions;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.PemKeyCertOptions;
import io.vertx.core.net.ServerSSLOptions;
import io.vertx.httpproxy.HttpProxy;
import io.vertx.httpproxy.ProxyContext;
import io.vertx.httpproxy.ProxyInterceptor;
import io.vertx.httpproxy.ProxyOptions;
import com.suhoan.overlight.TlsMaterial;

import javax.net.ssl.KeyManagerFactory;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/** 每个监听地址只有一个服务器。管理线程构建并替换快照，请求线程不访问数据库。 */
final class WebListener {
    static final String CHALLENGE_PREFIX = "/.well-known/acme-challenge/";
    // 重定向不读取请求正文。超过这个长度的上传直接断开，不为它继续占用连接。
    private static final long DISCARD_LIMIT = 1024 * 1024;
    record Challenge(String host, String path) {}
    record Certificate(TlsMaterial material, KeyManagerFactory keys) {
        static Certificate load(Vertx vertx, TlsMaterial material) {
            try {
                if (!material.valid() || material.id() == null || material.id().isBlank()) throw new IllegalArgumentException();
                var pem = new PemKeyCertOptions().setKeyValue(Buffer.buffer(material.keyPem()))
                        .setCertValue(Buffer.buffer(material.chainPem()));
                return new Certificate(material, pem.getKeyManagerFactory(vertx));
            } catch (Exception invalid) {
                throw new IllegalArgumentException("无法加载 HTTPS 证书，请检查证书有效期、证书链和私钥。");
            }
        }
    }

    // 依据规则选择证书，避免两个证书的备用域名交叉时由密钥库的遍历次序决定。
    private record Keys(Map<String, KeyManagerFactory> names, KeyManagerFactory fallback) implements KeyCertOptions {
        @Override public KeyCertOptions copy() { return this; }
        @Override public KeyManagerFactory getKeyManagerFactory(Vertx vertx) { return fallback; }
        @Override public Function<String, KeyManagerFactory> keyManagerFactoryMapper(Vertx vertx) {
            return name -> {
                if (name == null) return fallback;
                String host = name.toLowerCase(Locale.ROOT);
                var exact = names.get(host);
                return exact != null ? exact : names.getOrDefault(wildcard(host), fallback);
            };
        }

        ServerSSLOptions options() {
            return new ServerSSLOptions().setSni(true).setKeyCertOptions(this);
        }
    }

    // 转发规则持有反向代理，重定向规则持有直接写回响应的处理器。
    private record Route(String path, Handler<HttpServerRequest> handler) {}
    record Table(Map<String, List<Route>> hosts, Map<Challenge, String> challenges, Keys keys) {
        private Handler<HttpServerRequest> match(String domain, String path) {
            var routes = hosts.get(domain);
            if (routes != null) {
                for (Route route : routes) {
                    if (path.startsWith(route.path)) return route.handler;
                }
            }
            return null;
        }

        Handler<HttpServerRequest> lookup(String host, String path) {
            Handler<HttpServerRequest> handler = match(host, path);
            if (handler == null) handler = match(wildcard(host), path);
            if (handler == null) handler = match("", path);
            return handler;
        }
    }

    private final HttpServer server;
    private volatile Table table;

    static HttpClient client(Vertx vertx) {
        var config = new HttpClientConfig().setConnectTimeout(Duration.ofSeconds(10))
                .setVersions(HttpVersion.HTTP_1_1).setVerifyHost(true).setFollowAlternativeServices(false);
        config.setHttp1Config(new Http1ClientConfig().setKeepAliveTimeout(Duration.ofSeconds(30)));
        var ssl = new ClientSSLOptions().setTrustAll(false).setHostnameVerificationAlgorithm("HTTPS");
        return vertx.createHttpClient(config, ssl, new PoolOptions().setHttp1MaxSize(64).setMaxWaitQueueSize(256));
    }

    static Table prepare(HttpClient client, List<Rule> rules, Map<String, Certificate> certificates,
                         Map<Challenge, String> challenges) {
        var hosts = new HashMap<String, List<Route>>();
        var keys = new HashMap<String, KeyManagerFactory>();
        KeyManagerFactory first = null;
        for (Rule rule : rules) {
            if (rule.binding().secure()) {
                var cert = certificates.get(rule.certId());
                keys.put(rule.domain(), cert.keys);
                if (first == null) first = cert.keys;
            }
            Handler<HttpServerRequest> handler;
            if (rule.redirecting()) {
                // 不连接上游。参数已在管理线程校验并规范化。
                handler = request -> redirect(request, rule.redirect());
            } else {
                var target = rule.target();
                long timeout = rule.timeout() * 1000L;
                HttpProxy proxy = HttpProxy.reverseProxy(new ProxyOptions().setSupportWebSocket(true), client)
                        .origin(context -> {
                            forwardHeaders(context);
                            var pending = client.request(new RequestOptions().setHost(target.host()).setPort(target.port())
                                    .setSsl(target.ssl()).setFollowRedirects(false).setConnectTimeout(Math.min(10000, timeout))
                                    .setIdleTimeout(timeout));
                            if (!context.isWebSocket()) return pending;
                            // 升级请求不会调用 end。握手失败由代理响应处理，升级后断连由双向管道处理。
                            return pending.map(request -> request.exceptionHandler(ignored -> {}));
                        }).addInterceptor(RESPONSE, true);
                handler = proxy::handle;
            }
            hosts.computeIfAbsent(rule.domain(), ignored -> new ArrayList<>()).add(new Route(rule.path(), handler));
        }
        hosts.replaceAll((host, routes) -> routes.stream().sorted(Comparator.comparingInt((Route r) -> r.path.length())
                .reversed()).toList());
        Keys selection = first == null ? null : new Keys(Map.copyOf(keys), keys.getOrDefault("", first));
        return new Table(Map.copyOf(hosts), Map.copyOf(challenges), selection);
    }

    // Vert.x 会共享实例内同地址的监听。试绑使用与实际监听一致的 SO_REUSEADDR，允许旧连接处于 TIME_WAIT。
    static void checkAvailable(Rule.Binding binding) {
        try (ServerSocket probe = new ServerSocket()) {
            probe.setReuseAddress(true);
            probe.bind(new InetSocketAddress(binding.bind(), binding.port()));
        } catch (IOException failure) {
            throw listenFailure(binding.port());
        }
    }

    WebListener(Vertx vertx, Rule.Binding binding, Table next) {
        var config = new HttpServerConfig().setVersions(HttpVersion.HTTP_1_1).setHandle100ContinueAutomatically(true)
                .setIdleTimeout(Duration.ofSeconds(120));
        config.getTcpConfig().setSsl(binding.secure());
        server = (binding.secure() ? vertx.createHttpServer(config, next.keys.options()) : vertx.createHttpServer(config))
                .requestHandler(this::handle);
        try {
            server.listen(binding.port(), binding.bind()).toCompletionStage().toCompletableFuture().join();
        } catch (RuntimeException failure) {
            server.close();
            throw listenFailure(binding.port());
        }
    }

    private static IllegalStateException listenFailure(int port) {
        return new IllegalStateException("无法监听端口 " + port + "，请检查端口占用、监听地址和系统权限。");
    }

    Table table() { return table; }

    void activate(Table next) { table = next; }

    boolean updateKeys(Table next) {
        if (next.keys == null || next.keys.equals(table.keys)) return false;
        switchKeys(next);
        return true;
    }

    void switchKeys(Table next) {
        try {
            server.updateSSLOptions(next.keys.options(), true).toCompletionStage().toCompletableFuture().join();
        } catch (RuntimeException failure) {
            throw new IllegalStateException("切换网站证书失败，请检查证书链和私钥。");
        }
    }

    Future<Void> shutdown(Duration drain) {
        table = null;
        return server.shutdown(drain);
    }

    static String wildcard(String host) {
        int dot = host.indexOf('.');
        return dot > 0 ? "*" + host.substring(dot) : "*";
    }

    private void handle(HttpServerRequest request) {
        Table snapshot = table;
        if (snapshot == null) {
            reject(request, 503);
            return;
        }
        if (request.method().name().equalsIgnoreCase("CONNECT")) {
            reject(request, 405);
            return;
        }
        String uri = request.uri();
        String upgrade = request.getHeader("upgrade");
        // 允许客户端提出 h2c 升级，但仅以 HTTP/1.1 处理，不把升级请求传给后端。
        if (!uri.startsWith("/") || uri.startsWith("//") || uri.indexOf('\\') >= 0 || uri.indexOf('#') >= 0
                || request.headers().getAll("host").size() != 1
                || upgrade != null && !upgrade.equalsIgnoreCase("h2c") && !request.canUpgradeToWebSocket()) {
            reject(request, 400);
            return;
        }
        String host;
        try {
            var authority = request.authority();
            if (authority == null || authority.port() == 0 || authority.port() > 65535) throw new IllegalArgumentException();
            String name = authority.host();
            if (name.startsWith("[") && name.endsWith("]")) name = name.substring(1, name.length() - 1);
            host = Rule.host(name);
        } catch (IllegalArgumentException invalid) {
            reject(request, 400);
            return;
        }
        String sni = request.connection().indicatedServerName();
        if (sni != null && !host.equalsIgnoreCase(sni)) {
            reject(request, 421);
            return;
        }
        String path = request.path();
        if (!snapshot.challenges.isEmpty() && request.method() == HttpMethod.GET && path.startsWith(CHALLENGE_PREFIX)) {
            String answer = snapshot.challenges.get(new Challenge(host, path));
            if (answer != null) {
                request.response().putHeader("Content-Type", "application/octet-stream").putHeader("Cache-Control", "no-store").end(answer);
                return;
            }
        }
        Handler<HttpServerRequest> handler = snapshot.lookup(host, path);
        if (handler == null) reject(request, 404);
        else handler.handle(request);
    }

    private static void reject(HttpServerRequest request, int status) {
        request.response().setStatusCode(status).putHeader("Connection", "close").end();
    }

    // Location 已规范化为纯 ASCII。事件循环只拼接请求路径并写回，不访问上游。
    private static void redirect(HttpServerRequest request, Rule.Redirect redirect) {
        String location = redirect.location();
        if (redirect.keepPath()) {
            String uri = request.uri();
            // 拼进响应头的请求目标只能是可打印的 ASCII，正常的客户端都已百分号编码。
            if (!uri.chars().allMatch(c -> c >= 0x21 && c < 0x7f)) {
                reject(request, 400);
                return;
            }
            location += uri;
        }
        var response = request.response().setStatusCode(redirect.status()).putHeader("Location", location);
        String length = request.getHeader("content-length");
        if (request.getHeader("transfer-encoding") != null || length != null && !length.strip().equals("0")) {
            // 没读完的请求体会被当作同一连接上的下一个请求，也不为它缓存整个正文。
            response.putHeader("Connection", "close");
            closeAfterBody(request, response.end());
            return;
        }
        response.end();
    }

    // Vert.x 只依据请求的 Connection 头决定是否关闭，响应里的 Connection: close 需要自行关闭连接。
    // 关闭前先丢弃剩余正文：对端仍在发送时直接关闭会触发 TCP 重置，访问者会丢失这条响应。
    private static void closeAfterBody(HttpServerRequest request, Future<Void> sent) {
        if (request.isEnded()) {
            sent.onComplete(ignored -> request.connection().close());
            return;
        }
        var discarded = new AtomicLong();
        request.handler(buffer -> {
            if (discarded.addAndGet(buffer.length()) > DISCARD_LIMIT) request.connection().close();
        });
        request.endHandler(ignored -> sent.onComplete(done -> request.connection().close()));
        request.resume();
    }

    private static void stripConnectionHeaders(MultiMap headers, boolean upgrade) {
        for (String value : headers.getAll("connection")) {
            for (String entry : value.split(",")) {
                String name = entry.strip().toLowerCase(Locale.ROOT);
                if (!name.isEmpty() && !name.equals("content-length") && !name.equals("transfer-encoding")
                        && !(upgrade && name.equals("upgrade"))) headers.remove(name);
            }
        }
        headers.remove("proxy-connection").remove("keep-alive").remove("proxy-authorization").remove("proxy-authenticate")
                .remove("te").remove("trailer");
        if (upgrade) headers.set("connection", "Upgrade");
        else headers.remove("connection").remove("upgrade");
    }

    private static void forwardHeaders(ProxyContext context) {
        var request = context.request().proxiedRequest();
        MultiMap headers = context.request().headers();
        stripConnectionHeaders(headers, context.isWebSocket());
        // 代理站点和管理页可能使用同一个主机名。不要把管理页的 Cookie 发给上游。
        if (headers.contains("cookie")) {
            var cookies = headers.getAll("cookie");
            headers.remove("cookie");
            for (String line : cookies) {
                String kept = java.util.Arrays.stream(line.split(";"))
                        .map(String::strip).filter(pair -> !pair.startsWith("overlight_session_"))
                        .collect(java.util.stream.Collectors.joining("; "));
                if (!kept.isEmpty()) headers.add("cookie", kept);
            }
        }
        // 入口不信任任何客户端声明的来源，HTTP 与 WebSocket 统一从实际连接重新生成。
        for (String name : headers.names()) {
            String lower = name.toLowerCase(Locale.ROOT).replace('_', '-');
            if (lower.startsWith("x-forwarded-") || lower.equals("forwarded") || lower.equals("x-real-ip")) headers.remove(name);
        }
        String remote = request.remoteAddress().hostAddress();
        headers.remove("expect").set("X-Forwarded-For", remote).set("X-Real-IP", remote)
                .set("X-Forwarded-Proto", request.isSSL() ? "https" : "http")
                .set("X-Forwarded-Host", request.getHeader("host"))
                .set("X-Forwarded-Port", Integer.toString(request.localAddress().port()));
    }

    private static final ProxyInterceptor RESPONSE = new ProxyInterceptor() {
        @Override public Future<Void> handleProxyResponse(ProxyContext context) {
            var response = context.response();
            boolean upgrade = context.isWebSocket() && response.getStatusCode() == 101;
            stripConnectionHeaders(response.headers(), upgrade);
            if (!context.isWebSocket()) return context.sendResponse();
            var request = context.request().proxiedRequest();
            if (!upgrade) {
                response.release();
                return request.response().setStatusCode(response.getStatusCode()).end();
            }
            // 代理库完成握手。升级后改用 pipeTo，任意一端写队列满时暂停另一端读取。
            NetSocket upstream = response.proxiedResponse().netSocket();
            request.response().setStatusCode(101).headers().addAll(response.headers());
            return request.toNetSocket().<Void>map(downstream -> {
                downstream.pipeTo(upstream).onComplete(done -> upstream.close());
                upstream.pipeTo(downstream).onComplete(done -> downstream.close());
                return null;
            }).onFailure(failure -> upstream.close());
        }
    };
}

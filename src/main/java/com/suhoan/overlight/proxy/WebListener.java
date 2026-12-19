package com.suhoan.overlight.proxy;

import io.vertx.core.Future;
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
import java.util.function.Function;

/** 每个监听地址只有一个服务器。管理线程构建并替换快照，请求线程不访问数据库。 */
final class WebListener {
    static final String CHALLENGE_PREFIX = "/.well-known/acme-challenge/";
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

    private record Route(String path, HttpProxy proxy) {}
    record Table(Map<String, List<Route>> hosts, Map<Challenge, String> challenges, Keys keys) {
        private HttpProxy match(String domain, String path) {
            var routes = hosts.get(domain);
            if (routes != null) {
                for (Route route : routes) {
                    if (path.startsWith(route.path)) return route.proxy;
                }
            }
            return null;
        }

        HttpProxy lookup(String host, String path) {
            HttpProxy proxy = match(host, path);
            if (proxy == null) proxy = match(wildcard(host), path);
            if (proxy == null) proxy = match("", path);
            return proxy;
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
            hosts.computeIfAbsent(rule.domain(), ignored -> new ArrayList<>()).add(new Route(rule.path(), proxy));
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

    private static String wildcard(String host) {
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
        HttpProxy proxy = snapshot.lookup(host, path);
        if (proxy == null) reject(request, 404);
        else proxy.handle(request);
    }

    private static void reject(HttpServerRequest request, int status) {
        request.response().setStatusCode(status).putHeader("Connection", "close").end();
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

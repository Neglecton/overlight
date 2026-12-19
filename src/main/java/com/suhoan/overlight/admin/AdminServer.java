package com.suhoan.overlight.admin;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.vertx.core.json.DecodeException;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.Endpoints;
import com.suhoan.overlight.Main;
import com.suhoan.overlight.store.Store;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Clock;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class AdminServer implements AutoCloseable {
    public interface Operations {
        JsonObject state();
        void execute(String path, JsonObject input);
    }

    private final Map<String, byte[]> staticCache = new ConcurrentHashMap<>();
    private final Semaphore requests = new Semaphore(48);
    private final Semaphore uploads = new Semaphore(2);
    private final long startedAt = System.currentTimeMillis();
    private final Store store;
    private final Auth auth;
    private final Events events;
    private final HttpServer server;
    private final String cookie;
    private final boolean networkAccess;
    private final boolean hostOverride;
    private final boolean portOverride;
    private volatile Settings settings;

    public AdminServer(Store store, Settings settings, String cliHost, Integer cliPort, Events events) throws IOException {
        hostOverride = cliHost != null;
        portOverride = cliPort != null;
        String host = hostOverride ? cliHost : settings.host();
        int port = portOverride ? cliPort : settings.port();
        this.store = store;
        this.events = events;
        this.settings = settings;
        this.auth = new Auth(store, Clock.systemUTC());
        HttpServer listener;
        try {
            listener = HttpServer.create(new InetSocketAddress(host, port), 64);
        } catch (BindException busy) {
            listener = HttpServer.create(new InetSocketAddress(host, 0), 64);
            events.accept("管理端口 " + port + " 被占用，本次自动改用 " + listener.getAddress().getPort() + "。");
        }
        server = listener;
        int actual = server.getAddress().getPort();
        Endpoints.adminPort(actual);
        cookie = "overlight_session_" + actual;
        networkAccess = server.getAddress().getAddress().isAnyLocalAddress();
    }

    public void start(Operations operations) {
        server.createContext("/", request -> handle(request, operations));
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        events.accept("管理服务已监听 " + listenAddress() + (networkAccess ? "，请限制访问来源。" : "，仅允许本机访问。"));
    }

    public String listenAddress() { return (networkAccess ? "0.0.0.0:" : "127.0.0.1:") + server.getAddress().getPort(); }
    public boolean networkAccess() { return networkAccess; }
    public String url() { return "http://127.0.0.1:" + server.getAddress().getPort() + "/"; }
    public String setupCode() { return auth.setupCode(); }

    private void handle(HttpExchange request, Operations operations) throws IOException {
        try (request) {
            var headers = request.getResponseHeaders();
            headers.set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
            headers.set("Referrer-Policy", "no-referrer");
            headers.set("X-Content-Type-Options", "nosniff");
            headers.set("Cache-Control", "no-store");
            if (!requests.tryAcquire()) {
                error(request, 503, "后台繁忙，请稍后重试。");
                return;
            }
            try {
                checkOrigin(request);
                String path = request.getRequestURI().getPath();
                if (path.startsWith("/api/")) {
                    JsonObject response = api(request, path, operations);
                    send(request, 200, "application/json", response.encode().getBytes(UTF_8));
                } else {
                    asset(request, path);
                }
            } catch (Problem problem) {
                error(request, problem.status, problem.getMessage());
            } catch (DecodeException | ClassCastException problem) {
                error(request, 400, "提交内容格式不正确，请检查输入后重试。");
            } catch (IllegalArgumentException | IllegalStateException problem) {
                String message = problem.getMessage();
                if (message == null || message.length() > 500 || message.chars().noneMatch(c -> c >= 0x4e00 && c <= 0x9fff)) {
                    message = "无法应用更改，请检查输入和端口占用情况。";
                }
                error(request, problem instanceof IllegalArgumentException ? 400 : 409, message);
            } catch (RuntimeException unexpected) {
                events.accept("管理请求失败（" + unexpected.getClass().getSimpleName() + "），请检查设置后重试。");
                error(request, 500, "管理服务处理失败，请查看事件记录。");
            } finally {
                requests.release();
            }
        }
    }

    // Docker 映射后的端口可以不同于监听端口。只解析字面量，不对请求中的名称做 DNS 查询。
    private static final Pattern AUTHORITY = Pattern.compile("([A-Za-z0-9.-]{1,254}|\\[[0-9a-fA-F:.]{2,45}])(?::([0-9]{1,5}))?");

    private boolean allowedHost(String host) {
        var match = AUTHORITY.matcher(host);
        if (!match.matches()) return false;
        if (match.group(2) != null) {
            int port = Integer.parseInt(match.group(2));
            if (port < 1 || port > 65535) return false;
        }
        String name = match.group(1).toLowerCase(Locale.ROOT);
        if (name.equals("localhost") || name.equals("127.0.0.1") || name.equals("[::1]")) return true;
        if (!networkAccess) return false;
        String domain = name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
        if (settings.allowedDomains().contains(domain)) return true;
        try {
            if (name.startsWith("[")) {
                if (!name.contains(":")) return false;
                InetAddress.ofLiteral(name.substring(1, name.length() - 1));
                return true;
            }
            return InetAddress.ofLiteral(name).getHostAddress().equals(name);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private void checkOrigin(HttpExchange request) {
        var headers = request.getRequestHeaders();
        String host = headers.getFirst("Host");
        if (host == null || headers.get("Host").size() != 1 || !allowedHost(host)) {
            throw new Problem(403, networkAccess ? "请使用服务器 IP 或在后台设置中允许的管理域名访问。" : "请使用本机地址访问管理页。");
        }
        String origin = headers.getFirst("Origin");
        if (origin != null && (headers.get("Origin").size() != 1 || !("http://" + host).equalsIgnoreCase(origin))) {
            throw new Problem(403, "请直接从管理页进行操作。");
        }
        if ("cross-site".equals(request.getRequestHeaders().getFirst("Sec-Fetch-Site"))
                && request.getRequestURI().getPath().startsWith("/api/")) {
            throw new Problem(403, "不允许跨站请求。");
        }
    }

    private JsonObject api(HttpExchange request, String path, Operations operations) throws IOException {
        String token = readCookie(request);
        String address = request.getRemoteAddress().getAddress().getHostAddress();
        String proof = request.getRequestHeaders().getFirst("X-CSRF-Token");
        if (request.getRequestMethod().equals("GET")) {
            if (path.equals("/api/session")) return auth.session(token, settings.sessionMinutes(), false, false, proof);
            auth.session(token, settings.sessionMinutes(), true, false, proof);
            if (!path.equals("/api/state")) throw new Problem(404, "未知管理接口。");
            return operations.state().put("settings", settings.json()).put("events", new JsonArray(events.recent()))
                    .put("startedAt", startedAt).put("version", Main.version())
                    .put("adminUrl", "http://" + request.getRequestHeaders().getFirst("Host") + "/")
                    .put("adminListen", listenAddress()).put("hostOverride", hostOverride).put("portOverride", portOverride);
        }
        if (!request.getRequestMethod().equals("POST")) throw new Problem(405, "此操作需要 POST 请求。");
        boolean login = path.equals("/api/setup") || path.equals("/api/login");
        if (!login) auth.session(token, settings.sessionMinutes(), true, true, proof);
        String type = request.getRequestHeaders().getFirst("Content-Type");
        if (type == null || !type.split(";", 2)[0].trim().equalsIgnoreCase("application/json")) {
            throw new Problem(415, "请使用 JSON 提交。");
        }
        boolean upload = path.equals("/api/certs/save");
        if (upload && !uploads.tryAcquire()) throw new Problem(429, "已有证书在处理中，请稍后重试。");
        try {
            int limit = upload ? 4 * 1024 * 1024 : 32 * 1024;
            byte[] body = request.getRequestBody().readNBytes(limit + 1);
            if (body.length > limit) throw new Problem(413, "提交的内容过大，请缩小后再试。");
            JsonObject input = new JsonObject(new String(body, UTF_8));
            if (login) {
                var result = auth.login(address, input, path.equals("/api/setup"));
                setCookie(request, result.token());
                events.accept(path.equals("/api/setup") ? "管理员初始化完成。" : "管理员已登录。");
                return result.response();
            }
            switch (path) {
                case "/api/logout" -> {
                    auth.logout(token);
                    setCookie(request, "");
                }
                case "/api/password" -> {
                    auth.changePassword(address, input);
                    setCookie(request, "");
                    events.accept("管理员密码已更改，原有会话已全部退出。");
                }
                case "/api/settings" -> saveSettings(input);
                default -> operations.execute(path, input);
            }
            return new JsonObject().put("ok", true);
        } finally {
            if (upload) uploads.release();
        }
    }

    private synchronized void saveSettings(JsonObject input) {
        Settings next = Settings.parse(input, settings.allowedDomains());
        boolean changed = !settings.host().equals(next.host()) || settings.port() != next.port();
        store.put("admin", "settings", next.json());
        settings = next;
        events.accept(changed ? "管理设置已保存，监听地址与端口将在下次启动时生效，启动参数优先。" : "管理设置已保存。");
    }

    private String readCookie(HttpExchange request) {
        String value = request.getRequestHeaders().getFirst("Cookie");
        if (value != null) {
            for (String part : value.split(";")) {
                String item = part.strip();
                if (item.startsWith(cookie + "=")) return item.substring(cookie.length() + 1);
            }
        }
        return "";
    }

    private void setCookie(HttpExchange request, String value) {
        request.getResponseHeaders().set("Set-Cookie", cookie + "=" + value + "; Path=/api/; HttpOnly; SameSite=Strict"
                + (value.isEmpty() ? "; Max-Age=0" : ""));
    }

    private void asset(HttpExchange request, String path) throws IOException {
        if (!request.getRequestMethod().equals("GET")) throw new Problem(405, "请使用 GET 请求。");
        String asset = path.equals("/") ? "/index.html" : path;
        if (!asset.matches("/[a-zA-Z0-9_/-][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)*") || asset.contains("..")) {
            throw new Problem(404, "未找到页面。");
        }
        String type = switch (asset.substring(asset.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT)) {
            case "html" -> "text/html";
            case "css" -> "text/css";
            case "js" -> "text/javascript";
            case "svg" -> "image/svg+xml";
            default -> throw new Problem(404, "未找到页面。");
        };
        byte[] bytes = staticCache.get(asset);
        if (bytes == null) {
            try (var input = AdminServer.class.getResourceAsStream("/web" + asset)) {
                if (input == null) throw new Problem(404, "未找到页面。");
                bytes = input.readAllBytes();
                staticCache.put(asset, bytes);
            }
        }
        send(request, 200, type, bytes);
    }

    private static void error(HttpExchange request, int code, String message) throws IOException {
        send(request, code, "application/json", new JsonObject().put("error", message).encode().getBytes(UTF_8));
    }

    private static void send(HttpExchange request, int status, String type, byte[] body) throws IOException {
        request.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        request.sendResponseHeaders(status, body.length);
        request.getResponseBody().write(body);
    }

    @Override public void close() {
        server.stop(0);
    }
}

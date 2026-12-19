package com.suhoan.overlight.proxy;

import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.CertificateHooks;
import com.suhoan.overlight.TlsMaterial;
import com.suhoan.overlight.proxy.Rule.Binding;
import com.suhoan.overlight.proxy.Rule.Target;
import com.suhoan.overlight.proxy.WebListener.Certificate;
import com.suhoan.overlight.proxy.WebListener.Challenge;
import com.suhoan.overlight.store.Store;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** 管理操作由虚拟线程串行提交。只有准备成功的监听器和路由才会进入运行快照。 */
public final class ProxyManager implements AutoCloseable, CertificateHooks {
    private static final String RULES = "rules";
    private static final Set<String> FIELDS = Set.of("id", "name", "protocol", "bind", "port", "domain", "path",
            "target", "certId", "enabled", "timeout", "action", "redirectStatus", "redirectKeepPath");
    private static final List<String> TARGET_KIND = List.of("action", "redirectStatus", "redirectKeepPath");
    // 监听关闭后，端口可能还要过几毫秒才真正释放。
    private static final long PORT_RETRY_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
    private static final long PORT_LIMIT_NANOS = TimeUnit.MILLISECONDS.toNanos(1000);
    private static final long RELEASED_KEEP_NANOS = TimeUnit.SECONDS.toNanos(10);
    private final Vertx vertx;
    private final Store store;
    private final Consumer<String> log;
    private final HttpClient client;
    private final Binding challengeEndpoint;
    private final Map<String, JsonObject> entries = new LinkedHashMap<>();
    private final Map<Binding, WebListener> websites = new HashMap<>();
    private final Map<Binding, CompletableFuture<Void>> draining = new ConcurrentHashMap<>();
    private final Map<Binding, Long> released = new HashMap<>();
    private final Map<Binding, PortForwarder> ports = new HashMap<>();
    private Map<String, Rule> active = new LinkedHashMap<>();
    private Map<String, Certificate> certificates = Map.of();
    private Map<Challenge, String> challenges = Map.of();
    private boolean closed;
    private Consumer<Binding> portProbe = WebListener::checkAvailable;

    public ProxyManager(Vertx vertx, Store store, Consumer<String> log) {
        this(vertx, store, log, new Binding("HTTP", "0.0.0.0", 80));
    }

    // 回环测试可避开系统占用的 80 端口，生产入口始终使用标准 HTTP-01 端口。
    ProxyManager(Vertx vertx, Store store, Consumer<String> log, Binding challengeEndpoint) {
        this.challengeEndpoint = challengeEndpoint;
        this.vertx = vertx;
        this.store = store;
        this.log = log;
        client = WebListener.client(vertx);
    }

    // 测试用：替换端口试绑，模拟端口延迟释放或一直被占用。
    void checkPortsWith(Consumer<Binding> probe) {
        portProbe = probe;
    }

    public synchronized void restore() {
        ensureOpen();
        for (JsonObject raw : store.list(RULES)) {
            if (!(raw.getValue("id") instanceof String id) || id.isBlank()) {
                warn("一条规则缺少编号，已跳过。请检查数据库备份。");
                continue;
            }
            if (!active.containsKey(id)) restoreOne(id, raw);
        }
    }

    private void restoreOne(String id, JsonObject raw) {
        try {
            Rule rule = Rule.parse(id, raw);
            if (rule.enabled()) changeRule(id, rule, () -> {});
            entries.put(id, status(rule.json(), rule.enabled(), ""));
        } catch (RuntimeException failure) {
            boolean disabled = Boolean.FALSE.equals(raw.getValue("enabled"));
            String message = failure instanceof IllegalArgumentException || failure instanceof IllegalStateException
                    ? failure.getMessage() : "配置格式错误，请修改或删除此规则。";
            // 仅回显规则字段，不把错误配置中的额外字段、网址凭据或异常链带到前台。
            JsonObject safe = new JsonObject();
            for (String key : FIELDS) {
                Object value = raw.getValue(key);
                if (value instanceof String text && (text.contains("-----BEGIN ") || key.equals("target") && text.contains("@"))) continue;
                if (value instanceof String || value instanceof Number || value instanceof Boolean) safe.put(key, value);
            }
            entries.put(id, status(safe, false, disabled ? "" : message));
            if (!disabled) warn("一条代理规则恢复失败。" + message);
        }
    }

    public synchronized List<JsonObject> list() {
        return entries.values().stream().map(JsonObject::copy).toList();
    }

    public synchronized JsonObject save(JsonObject json) {
        ensureOpen();
        String specified = Rule.text(json, "id", "");
        String id = specified.isEmpty() ? UUID.randomUUID().toString() : specified;
        JsonObject previous = entries.get(id);
        if (!specified.isEmpty() && previous == null) throw new IllegalArgumentException("规则不存在，请刷新后重试。");
        Rule rule;
        try {
            rule = Rule.parse(id, inherit(json, previous));
        } catch (IllegalArgumentException invalid) {
            // 损坏配置也可以直接停用，只更改已有记录的启用状态。
            if (previous == null || previous.getString("error").isEmpty() || !Boolean.FALSE.equals(json.getValue("enabled"))) throw invalid;
            var disabled = previous.copy().put("enabled", false);
            disabled.remove("running");
            disabled.remove("error");
            store.put(RULES, id, disabled);
            entries.put(id, status(disabled, false, ""));
            return entries.get(id).copy();
        }
        var saved = rule.json();
        changeRule(id, rule.enabled() ? rule : null, () -> store.put(RULES, id, saved));
        entries.put(id, status(saved, rule.enabled(), ""));
        return entries.get(id).copy();
    }

    public synchronized void delete(String id) {
        ensureOpen();
        if (!entries.containsKey(id)) throw new IllegalArgumentException("规则不存在，请刷新后重试。");
        changeRule(id, null, () -> store.delete(RULES, id));
        entries.remove(id);
    }

    // 旧版页面不携带目标类型的字段。请求里没有时沿用已保存的值，显式提交才会修改。
    private static JsonObject inherit(JsonObject json, JsonObject previous) {
        if (previous == null) return json;
        var merged = json.copy();
        for (String key : TARGET_KIND) {
            if (!merged.containsKey(key) && previous.containsKey(key)) merged.put(key, previous.getValue(key));
        }
        return merged;
    }

    private static JsonObject status(JsonObject json, boolean running, String error) {
        return json.put("running", running).put("error", error);
    }

    /** 测试不打开监听端口，也不要求目标已经能正确处理某个 HTTP 路径。 */
    public void test(JsonObject json) {
        String protocol = Rule.protocol(json);
        if (Rule.redirecting(json)) {
            // 重定向不由本机发起连接。只探测完整地址的主机，本站路径仅校验格式。
            Target origin = Rule.Redirect.parse(json).origin();
            if (origin != null) probe(origin, Math.min(10, Rule.timeout(json, protocol)) * 1000);
            return;
        }
        var target = Rule.Target.parse(protocol, Rule.text(json, "target", ""));
        if (protocol.equals("UDP")) {
            // UDP 没有握手，解析成功仅代表地址可用，界面单独说明验证范围。
            if (new InetSocketAddress(target.host(), target.port()).isUnresolved()) {
                throw new IllegalStateException("无法解析 UDP 目标，请检查主机名和 DNS 设置。");
            }
            return;
        }
        probe(target, Math.min(10, Rule.timeout(json, protocol)) * 1000);
    }

    private static void probe(Target target, int timeout) {
        try (var socket = new Socket(Proxy.NO_PROXY)) {
            socket.connect(new InetSocketAddress(target.host(), target.port()), timeout);
            if (target.ssl()) {
                var factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                try (var tls = (SSLSocket) factory.createSocket(socket, target.host(), target.port(), true)) {
                    var params = tls.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    tls.setSSLParameters(params);
                    tls.setSoTimeout(timeout);
                    tls.startHandshake();
                }
            }
        } catch (IOException failure) {
            throw new IllegalStateException(target.ssl() ? "无法建立安全连接，请检查目标地址、HTTPS 证书和域名。"
                    : "无法连接目标，请检查主机名、端口、服务状态及防火墙设置。");
        }
    }

    private void validate(Rule rule) {
        Binding binding = rule.binding();
        rule.checkListener(active.values());
        if (binding.secure()) {
            Certificate cert = certificates.get(rule.certId());
            if (cert == null || !cert.material().valid()) throw new IllegalArgumentException("请选择有效且未过期的 HTTPS 证书。");
            if (!cert.material().matches(rule.domain())) throw new IllegalArgumentException("证书与网站域名不匹配，请选择覆盖该域名的证书。");
        }
        for (Rule other : active.values()) {
            if (rule.id().equals(other.id()) || !binding.overlaps(other.binding())) continue;
            if (!binding.web() || !binding.equals(other.binding())) {
                throw new IllegalArgumentException("监听地址和端口与已有规则冲突，请更换端口或停用冲突规则。");
            }
            if (rule.domain().equals(other.domain())) {
                if (rule.path().equals(other.path())) throw new IllegalArgumentException("此监听端口已存在相同域名和路径的规则。");
                if (!rule.certId().equals(other.certId())) throw new IllegalArgumentException("同一监听端口和域名的不同路径须使用同一证书。");
            }
        }
        if (!challenges.isEmpty()) {
            for (Binding current : websites.keySet()) {
                if (current.httpOn(challengeEndpoint.port()) && current.overlaps(binding) && !current.equals(binding)) {
                    throw new IllegalArgumentException("80 端口正在进行证书验证，请在验证完成后再切换监听地址或协议。");
                }
            }
        }
    }

    private void changeRule(String id, Rule rule, Runnable commit) {
        var next = new LinkedHashMap<>(active);
        var touched = new LinkedHashSet<Binding>();
        Rule old = active.get(id);
        if (old != null) touched.add(old.binding());
        if (rule != null) {
            validate(rule);
            next.put(id, rule);
            touched.add(rule.binding());
        } else {
            next.remove(id);
        }
        apply(touched, next, certificates, challenges, commit);
    }

    @Override public synchronized void install(TlsMaterial material, Runnable commit) {
        ensureOpen();
        Certificate cert = Certificate.load(vertx, material);
        var touched = new LinkedHashSet<Binding>();
        for (Rule rule : active.values()) {
            if (!material.id().equals(rule.certId())) continue;
            if (!material.matches(rule.domain())) throw new IllegalArgumentException("新证书未覆盖所有正在使用它的网站域名，已保留原证书。");
            touched.add(rule.binding());
        }
        var next = new HashMap<>(certificates);
        next.put(material.id(), cert);
        apply(touched, active, next, challenges, commit);
        // 证书可能晚于规则恢复，也可能刚刚续期。只重试引用本证书的故障项。
        for (var entry : List.copyOf(entries.values())) {
            if (material.id().equals(entry.getValue("certId")) && !entry.getString("error").isEmpty()) {
                restoreOne(entry.getString("id"), entry);
            }
        }
    }

    @Override public synchronized void remove(String id, Runnable commit) {
        ensureOpen();
        if (id == null || id.isBlank()) throw new IllegalArgumentException("请选择要删除的证书。");
        // 包括已停用、恢复失败和尚未执行 restore 的规则。
        if (store.list(RULES).stream().anyMatch(row -> id.equals(row.getValue("certId")))) {
            throw new IllegalArgumentException("证书仍被代理规则引用，请先更换证书或删除相关规则。");
        }
        var next = new HashMap<>(certificates);
        next.remove(id);
        apply(Set.of(), active, next, challenges, commit);
    }

    @Override public synchronized AutoCloseable publish(String domain, String token, String response) {
        ensureOpen();
        String host = Rule.domain(domain == null ? "" : domain);
        if (host.isEmpty() || host.startsWith("*.") || token == null || !token.matches("[A-Za-z0-9_-]+")
                || response == null || response.isBlank()) throw new IllegalArgumentException("HTTP-01 验证域名或令牌无效。");
        Challenge challenge = new Challenge(host, WebListener.CHALLENGE_PREFIX + token);
        if (challenges.containsKey(challenge)) throw new IllegalStateException("此域名的验证令牌已在使用。");
        var next = new HashMap<>(challenges);
        next.put(challenge, response);
        var touched = challengeListeners();
        if (touched.isEmpty()) {
            if (active.values().stream().anyMatch(rule -> rule.binding().overlaps(challengeEndpoint))) {
                throw new IllegalStateException("80 端口被其他协议占用，请释放端口或使用 DNS 验证。");
            }
            touched.add(challengeEndpoint);
        }
        apply(touched, active, certificates, next, () -> {});
        return new AutoCloseable() {
            private boolean done;
            @Override public void close() {
                synchronized (ProxyManager.this) {
                    if (closed || done) return;
                    var remaining = new HashMap<>(challenges);
                    remaining.remove(challenge);
                    apply(challengeListeners(), active, certificates, remaining, () -> {});
                    done = true;
                }
            }
        };
    }

    private Set<Binding> challengeListeners() {
        var matches = new LinkedHashSet<Binding>();
        for (Binding binding : websites.keySet()) if (binding.httpOn(challengeEndpoint.port())) matches.add(binding);
        return matches;
    }

    /** 先准备受影响的资源。提交失败时反序撤销，未涉及的监听器和请求始终保留。 */
    private void apply(Set<Binding> touched, Map<String, Rule> next, Map<String, Certificate> certs,
                       Map<Challenge, String> tokens, Runnable commit) {
        var tables = new LinkedHashMap<Binding, WebListener.Table>();
        var forwards = new LinkedHashMap<Binding, Rule>();
        var retired = new LinkedHashSet<Binding>();
        for (Binding binding : touched) {
            var rules = next.values().stream().filter(rule -> binding.equals(rule.binding())).toList();
            var answers = binding.httpOn(challengeEndpoint.port()) ? tokens : Map.<Challenge, String>of();
            if (rules.isEmpty() && answers.isEmpty()) retired.add(binding);
            else if (binding.web()) tables.put(binding, WebListener.prepare(client, rules, certs, answers));
            else forwards.put(binding, rules.getFirst());
        }
        var undo = new ArrayDeque<Runnable>();
        try {
            // 只有同端口改协议或切换通配地址时才必须先让出旧监听。
            for (Binding old : retired) {
                if (tables.keySet().stream().noneMatch(old::overlaps) && forwards.keySet().stream().noneMatch(old::overlaps)) continue;
                var previous = old.web() ? websites.get(old).table() : null;
                stop(old, true);
                undo.push(() -> reopen(old, previous));
            }
            tables.forEach((binding, table) -> {
                WebListener listener = websites.get(binding);
                if (listener == null) {
                    checkAvailable(binding);
                    websites.put(binding, new WebListener(vertx, binding, table));
                    undo.push(() -> stop(binding, true));
                } else if (listener.updateKeys(table)) {
                    undo.push(() -> listener.switchKeys(listener.table()));
                }
            });
            forwards.forEach((binding, rule) -> {
                PortForwarder forwarder = ports.get(binding);
                if (forwarder == null) {
                    // 只有本程序刚关闭过同一端口时才需要等它释放，其余情况由转发器打开时自行报错。
                    if (!binding.udp() && releasing(binding)) checkAvailable(binding);
                    ports.put(binding, PortForwarder.open(vertx, rule.json(), log));
                    undo.push(() -> stop(binding, true));
                } else {
                    forwarder.update(rule.json());
                    undo.push(() -> forwarder.update(active.get(rule.id()).json()));
                }
            });
            try {
                commit.run();
            } catch (RuntimeException failure) {
                throw new IllegalStateException("未能保存配置，请检查数据目录和磁盘空间。");
            }
        } catch (RuntimeException failure) {
            while (!undo.isEmpty()) {
                try { undo.pop().run(); }
                catch (RuntimeException rollbackFailure) { warn("恢复原监听或证书失败，请检查端口和证书状态。"); }
            }
            if (failure instanceof IllegalArgumentException || failure instanceof IllegalStateException) throw failure;
            throw new IllegalStateException("切换代理失败，请检查监听端口、目标和证书。");
        }
        tables.forEach((binding, table) -> websites.get(binding).activate(table));
        active = next;
        certificates = certs;
        challenges = tokens;
        for (Binding binding : retired) stop(binding, false);
    }

    private void reopen(Binding binding, WebListener.Table table) {
        Rule rule = active.values().stream().filter(item -> binding.equals(item.binding())).findFirst().orElseThrow();
        try {
            // 旧监听刚让出端口，重新打开前同样要等它释放。
            if (!binding.udp()) checkAvailable(binding);
            if (binding.web()) {
                var restored = new WebListener(vertx, binding, table);
                restored.activate(table);
                websites.put(binding, restored);
            } else {
                ports.put(binding, PortForwarder.open(vertx, rule.json(), log));
            }
        } catch (RuntimeException unavailable) {
            active.remove(rule.id());
            entries.put(rule.id(), status(rule.json(), false, "原端口无法重新打开，请检查端口占用后再次启用。"));
            throw unavailable;
        }
    }

    private void checkAvailable(Binding binding) {
        // 先记下可能尚未释放的监听。若已能绑定，无须等旧连接全部排空。
        var pending = draining.entrySet().stream().filter(entry -> binding.overlaps(entry.getKey()))
                .map(Map.Entry::getValue).toList();
        try {
            portProbe.accept(binding);
        } catch (IllegalStateException busy) {
            // 被其他程序占用时立即报错，只为本程序刚关闭的监听等待。
            if (!releasing(binding)) throw busy;
            pending.forEach(CompletableFuture::join);
            // 关闭完成后端口仍可能晚几毫秒才释放：每次重试之间短暂等待，超过上限才判定为被占用。
            long deadline = System.nanoTime() + PORT_LIMIT_NANOS;
            while (true) {
                try {
                    portProbe.accept(binding);
                    return;
                } catch (IllegalStateException stillBusy) {
                    if (System.nanoTime() - deadline >= 0) throw stillBusy;
                }
                pause(PORT_RETRY_NANOS);
            }
        }
    }

    // 本程序仍在排空或最近关闭过的重叠监听，其端口可能尚未释放。
    private boolean releasing(Binding binding) {
        return draining.keySet().stream().anyMatch(binding::overlaps)
                || released.keySet().stream().anyMatch(binding::overlaps);
    }

    private static void pause(long nanos) {
        try {
            TimeUnit.NANOSECONDS.sleep(nanos);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("等待端口释放时被中断，请稍后重试。");
        }
    }

    private void stop(Binding binding, boolean immediate) {
        WebListener site = websites.remove(binding);
        if (site != null) {
            var stopped = site.shutdown(immediate ? Duration.ZERO : Duration.ofSeconds(15))
                    .toCompletionStage().toCompletableFuture();
            if (immediate) stopped.join();
            else {
                draining.put(binding, stopped);
                stopped.whenComplete((ignored, failure) -> draining.remove(binding, stopped));
            }
        }
        PortForwarder port = ports.remove(binding);
        if (port != null) port.close();
        if (site == null && port == null) return;
        long now = System.nanoTime();
        released.keySet().removeIf(key -> now - released.get(key) > RELEASED_KEEP_NANOS);
        released.put(binding, now);
    }

    private void ensureOpen() {
        if (closed) throw new IllegalStateException("代理管理器已关闭。");
    }

    private void warn(String message) {
        if (log == null) return;
        try { log.accept(message); } catch (RuntimeException ignored) { /* 日志故障不影响配置切换。 */ }
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        var bindings = new LinkedHashSet<>(websites.keySet());
        bindings.addAll(ports.keySet());
        for (Binding binding : bindings) {
            try { stop(binding, true); } catch (RuntimeException failure) { warn("关闭代理监听失败，请检查系统资源。"); }
        }
        client.close().toCompletionStage().toCompletableFuture().join();
        active.clear();
        entries.values().forEach(row -> row.put("running", false));
        certificates = Map.of();
        challenges = Map.of();
    }
}

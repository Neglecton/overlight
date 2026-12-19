package com.suhoan.overlight.cert;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.shredzone.acme4j.exception.AcmeRateLimitedException;
import com.suhoan.overlight.CertificateHooks;
import com.suhoan.overlight.store.Store;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** 管理操作与证书切换串行提交，ACME 和 DNS 的网络等待不占用管理锁。 */
public final class CertificateService implements AutoCloseable {
    private static final String KIND = "certificate";
    private static final List<String> MATERIAL = List.of("chainPem", "keyPem", "validFrom", "expiresAt");
    private static final List<String> ORDER_FIELDS = List.of("mode", "domains", "email", "staging");
    private static final List<String> PUBLIC = List.of("id", "name", "mode", "domains", "email", "staging", "provider", "zone");
    private final Store store;
    private final CertificateHooks hooks;
    private final Consumer<String> log;
    private final Clock clock;
    private final AcmeIssuer issuer;
    private final Set<String> installed = new HashSet<>();
    // 单个签发线程避免重复注册账号，以及多个验证同时修改同一条 TXT 记录。
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(
            Thread.ofVirtual().name("overlight-acme").factory());
    private boolean started;
    private boolean closed;
    private JsonObject running;

    public CertificateService(Store store, CertificateHooks hooks, Consumer<String> log) {
        this(store, hooks, log, Clock.systemUTC(), new AcmeIssuer(store, hooks));
    }

    CertificateService(Store store, CertificateHooks hooks, Consumer<String> log, Clock clock, AcmeIssuer issuer) {
        this.store = store;
        this.hooks = hooks;
        this.log = log;
        this.clock = clock;
        this.issuer = issuer;
    }

    public synchronized void restore() {
        ensureOpen();
        for (JsonObject row : store.list(KIND)) {
            String id = row.getString("id");
            if (!row.containsKey("chainPem") || installed.contains(id)) continue;
            try {
                var bundle = CertificateBundle.read(id, row, clock.instant());
                hooks.install(bundle.material(), () -> {});
                installed.add(id);
            } catch (RuntimeException invalid) {
                if ("ready".equals(row.getString("status"))) {
                    row.put("status", "error").put("error", "证书恢复失败，请检查证书有效期及代理配置。")
                            .put("nextAttempt", clock.millis());
                    store.put(KIND, id, row);
                }
                log.accept("证书 " + id + " 未能恢复，已跳过。");
            }
        }
    }

    public synchronized void start() {
        ensureOpen();
        if (started) return;
        started = true;
        worker.scheduleWithFixedDelay(this::runDue, 0, 1, TimeUnit.MINUTES);
    }

    public synchronized List<JsonObject> list() {
        ensureOpen();
        return store.list(KIND).stream().map(this::view).toList();
    }

    private JsonObject view(JsonObject row) {
        var result = new JsonObject();
        for (String field : PUBLIC) result.put(field, row.getValue(field));
        long now = clock.millis();
        long expires = row.getLong("expiresAt", 0L);
        boolean valid = row.getLong("validFrom", 0L) <= now && expires > now;
        boolean expired = !valid && "ready".equals(row.getString("status"));
        return result.put("expiresAt", expires).put("usable", valid && installed.contains(row.getString("id")))
                .put("status", expired ? "error" : row.getString("status"))
                .put("error", expired ? "证书已过期或尚未生效。" : row.getString("error", ""));
    }

    public synchronized JsonObject save(JsonObject input) {
        ensureOpen();
        if (input == null) throw new IllegalArgumentException("请填写证书配置。");
        try {
            String id = input.getString("id", "").strip();
            JsonObject previous = id.isEmpty() ? null : require(id);
            if (previous == null) id = UUID.randomUUID().toString();
            String name = input.getString("name", "").strip();
            if (name.isEmpty()) throw new IllegalArgumentException("请填写证书名称。");
            String mode = input.getString("mode", "");
            var row = new JsonObject().put("id", id).put("name", name).put("mode", mode)
                    .put("email", "").put("staging", false).put("provider", "").put("zone", "");
            if (mode.equals("upload")) {
                var bundle = CertificateBundle.read(id, input, clock.instant());
                row.put("domains", new JsonArray(bundle.domains()));
                install(previous, row, bundle);
            } else {
                configure(row, input, previous);
                prepareRequest(row, previous);
                store.put(KIND, id, row);
                if (due(row)) wake(id);
            }
            cancelPrevious(id);
            return view(row);
        } catch (ClassCastException | NullPointerException malformed) {
            throw new IllegalArgumentException("证书配置格式错误，请检查字段类型、域名列表和文件内容。");
        }
    }

    private void prepareRequest(JsonObject row, JsonObject previous) {
        long now = clock.millis();
        row.put("status", "pending").put("nextAttempt", now);
        if (previous == null) return;
        // 申请中的新配置和仍在服务的旧证书共存，只有成功安装才替换旧密钥。
        for (String key : MATERIAL) if (previous.containsKey(key)) row.put(key, previous.getValue(key));
        if (!ORDER_FIELDS.stream().allMatch(key -> row.getValue(key).equals(previous.getValue(key)))) return;
        if (previous.containsKey("order")) row.put("order", previous.getJsonObject("order"));
        // 改名或更换 DNS 凭据不重新签发有效证书，也不能跳过签发机构的限流窗口。
        if (("ready".equals(previous.getString("status")) && previous.getLong("expiresAt") > now)
                || previous.getLong("retryAfter", 0L) > now) {
            for (String key : List.of("status", "error", "nextAttempt", "retryAfter", "failures")) {
                if (previous.containsKey(key)) row.put(key, previous.getValue(key));
            }
        }
    }

    private static void configure(JsonObject row, JsonObject input, JsonObject previous) {
        boolean dns = row.getString("mode").equals("dns");
        if (!dns && !row.getString("mode").equals("http")) throw new IllegalArgumentException("请选择上传、HTTP 或 DNS 验证。");
        String email = input.getString("email", "").strip();
        if (email.length() > 254 || !email.matches("[^\\s@<>?#/]+@[^\\s@<>?#/]+\\.[^\\s@<>?#/]+")) {
            throw new IllegalArgumentException("请填写有效的 ACME 联系邮箱。");
        }
        var domains = new LinkedHashSet<String>();
        for (var item : input.getJsonArray("domains", new JsonArray())) {
            if (!(item instanceof String value)) throw new IllegalArgumentException("域名列表只能包含字符串。");
            String domain = CertificateBundle.dnsName(value.strip());
            if (domain.startsWith("*.") && !dns) throw new IllegalArgumentException("通配符证书需要 DNS 验证。");
            if (domain.lastIndexOf('.') <= (domain.startsWith("*.") ? 2 : 0)) throw new IllegalArgumentException("请填写完整域名。");
            domains.add(domain);
        }
        if (domains.isEmpty() || domains.size() > 100) throw new IllegalArgumentException("请填写 1 到 100 个域名。");
        row.put("domains", new JsonArray(List.copyOf(domains))).put("email", email).put("staging", input.getBoolean("staging", false));
        if (!dns) return;
        String provider = input.getString("provider", "");
        if (!Set.of("cloudflare", "aliyun", "dnspod").contains(provider)) throw new IllegalArgumentException("请选择 DNS 服务商。");
        String zone = CertificateBundle.dnsName(input.getString("zone", "").strip());
        if (zone.startsWith("*.") || !zone.contains(".") || domains.stream().anyMatch(d -> !d.equals(zone) && !d.endsWith("." + zone))) {
            throw new IllegalArgumentException("请确认所有域名属于同一个 DNS 托管根域名。");
        }
        row.put("zone", zone).put("provider", provider);
        for (String field : List.of("key", "secret")) {
            String value = input.getString(field, "").strip();
            // 更换服务商时不把旧凭据发送给新的服务商。
            if (value.isEmpty() && previous != null && provider.equals(previous.getString("provider"))) {
                value = previous.getString(field, "");
            }
            if (value.isEmpty() && !(field.equals("key") && provider.equals("cloudflare"))) {
                throw new IllegalArgumentException("请填写 DNS 服务商所需的密钥或 API Token。");
            }
            row.put(field, value);
        }
    }

    public synchronized void renew(String id) {
        ensureOpen();
        var row = require(id);
        if ("upload".equals(row.getString("mode"))) throw new IllegalArgumentException("手动上传的证书请重新上传更新。");
        if (row.getLong("retryAfter", 0L) > clock.millis()) throw new IllegalStateException("签发机构已限流，请稍后重试。");
        if (!"pending".equals(row.getString("status"))) {
            row.put("status", "pending").put("error", "").put("nextAttempt", clock.millis());
            store.put(KIND, id, row);
        }
        wake(id);
    }

    public synchronized void delete(String id) {
        ensureOpen();
        var previous = require(id);
        commit(id, previous, null, action -> hooks.remove(id, action));
        installed.remove(id);
        cancelPrevious(id);
    }

    private void install(JsonObject previous, JsonObject row, CertificateBundle bundle) {
        String id = bundle.material().id();
        row.put("chainPem", bundle.material().chainPem()).put("keyPem", bundle.material().keyPem())
                .put("validFrom", bundle.validFrom()).put("expiresAt", bundle.expiresAt()).put("status", "ready").put("error", "");
        for (String key : List.of("order", "failures", "retryAfter")) row.remove(key);
        if (!"upload".equals(row.getString("mode"))) {
            // 短期证书在最后三分之一之前续签，长期证书提前约 30 天，随机提前至多一天以错峰。
            long lead = Math.min(Duration.ofDays(30).toMillis(), (bundle.expiresAt() - bundle.validFrom()) / 3);
            long jitter = ThreadLocalRandom.current().nextLong(Math.min(Duration.ofDays(1).toMillis(), lead / 10) + 1);
            row.put("nextAttempt", Math.max(clock.millis() + 60_000, bundle.expiresAt() - lead - jitter));
        }
        commit(id, previous, row, action -> hooks.install(bundle.material(), action));
        installed.add(id);
    }

    // 持久化在代理锁内提交。若代理在提交后拒绝切换，也要还原原记录。
    private void commit(String id, JsonObject before, JsonObject after, Consumer<Runnable> operation) {
        boolean[] committed = {false};
        try {
            operation.accept(() -> {
                write(id, after);
                committed[0] = true;
            });
            if (!committed[0]) throw new IllegalStateException();
        } catch (RuntimeException rejected) {
            if (committed[0]) write(id, before);
            throw new IllegalStateException(after == null ? "无法删除证书，请检查是否仍有代理规则引用它。"
                    : "证书切换失败，请检查代理域名是否匹配及数据目录是否可写。");
        }
    }

    private void write(String id, JsonObject row) {
        if (row == null) store.delete(KIND, id);
        else store.put(KIND, id, row);
    }

    private JsonObject require(String id) {
        var row = id == null || id.isBlank() ? null : store.get(KIND, id);
        if (row == null) throw new IllegalArgumentException("证书不存在，请刷新列表。");
        return row;
    }

    private void cancelPrevious(String id) {
        if (running != null && id.equals(running.getString("id"))) running = null;
    }

    private void wake(String id) {
        if (started) worker.execute(() -> process(id));
    }

    private boolean due(JsonObject row) {
        return !"upload".equals(row.getString("mode")) && row.getLong("nextAttempt", 0L) <= clock.millis();
    }

    // 启动时立即扫描未完成或停机期间到期的任务。后续按持久化时间补偿，重启不重置退避。
    void runDue() {
        try {
            for (var row : store.list(KIND)) if (due(row)) process(row.getString("id"));
        } catch (RuntimeException unavailable) {
            log.accept("检查自动续签任务失败，请检查数据存储。");
        }
    }

    private void process(String id) {
        JsonObject request;
        synchronized (this) {
            if (closed || running != null) return;
            request = store.get(KIND, id);
            if (request == null || !due(request)) return;
            request.put("status", "pending").put("error", "");
            store.put(KIND, id, request);
            running = request;
        }
        try {
            var bundle = issuer.issue(request, clock, () -> checkpoint(request));
            synchronized (this) {
                if (running != request) return;
                try {
                    install(request, request.copy(), bundle);
                } catch (IllegalStateException rejected) {
                    throw new AcmeIssuer.Failure("新证书切换失败，请检查代理规则域名及存储权限。");
                }
            }
        } catch (Exception failure) {
            synchronized (this) {
                if (running == request) failed(request, failure);
            }
            return;
        } finally {
            synchronized (this) {
                if (running == request) running = null;
            }
        }
        log.accept("证书 " + id + " 已签发并安装。");
    }

    private synchronized void checkpoint(JsonObject request) {
        if (running != request) throw new CancellationException();
        store.put(KIND, request.getString("id"), request);
    }

    private void failed(JsonObject row, Exception failure) {
        int failures = Math.min(9, row.getInteger("failures", 0) + 1);
        long delay = Duration.ofMinutes(Math.min(720, 5L << (failures - 1))).toMillis();
        long next = clock.millis() + delay + ThreadLocalRandom.current().nextLong(delay / 4);
        String message = failure instanceof AcmeIssuer.Failure known ? known.getMessage()
                : "ACME 申请失败，请检查网络、账号及域名验证配置。";
        if (failure instanceof AcmeRateLimitedException limited) {
            message = "签发机构已限流，将在允许后重试。";
            next = Math.max(next, limited.getRetryAfter().map(Instant::toEpochMilli).orElse(0L));
            row.put("retryAfter", next);
        }
        row.put("status", "error").put("error", message).put("failures", failures).put("nextAttempt", next);
        store.put(KIND, row.getString("id"), row);
        log.accept("证书 " + row.getString("id") + " " + message);
    }

    private void ensureOpen() {
        if (closed) throw new IllegalStateException("证书服务已关闭。");
    }

    @Override public void close() {
        synchronized (this) {
            if (closed) return;
            closed = true;
            running = null;
            worker.shutdownNow();
        }
        try {
            if (!worker.awaitTermination(10, TimeUnit.SECONDS)) log.accept("自动签发任务仍在清理验证记录。");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}

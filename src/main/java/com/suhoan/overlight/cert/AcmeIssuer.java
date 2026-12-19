package com.suhoan.overlight.cert;

import io.vertx.core.json.JsonObject;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Identifier;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Challenge;
import org.shredzone.acme4j.challenge.Dns01Challenge;
import org.shredzone.acme4j.challenge.Http01Challenge;
import org.shredzone.acme4j.exception.AcmeServerException;
import com.suhoan.overlight.CertificateHooks;
import com.suhoan.overlight.cert.dns.DnsProvider;
import com.suhoan.overlight.store.Store;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/** 只在后台线程执行。每次申请独立建连，跨重启复用账号、未结束的订单及对应私钥。 */
final class AcmeIssuer {
    private static final String ACCOUNT = "acme-account";
    private static final Duration WAIT = Duration.ofMinutes(3);
    private final Store store;
    private final CertificateHooks hooks;
    private final Function<Boolean, URI> directory;
    private final DnsPresenter dns;

    @FunctionalInterface
    interface DnsPresenter {
        AutoCloseable present(JsonObject config, String name, String value) throws Exception;
    }

    /** 仅固定的本地错误可呈现给用户，禁止直接展示服务端响应或 DNS 异常。 */
    static final class Failure extends Exception {
        Failure(String message) { super(message); }
    }

    AcmeIssuer(Store store, CertificateHooks hooks) {
        this(store, hooks, staging -> URI.create(staging ? "https://acme-staging-v02.api.letsencrypt.org/directory"
                        : "https://acme-v02.api.letsencrypt.org/directory"),
                (config, name, value) -> DnsProvider.create(config.getString("provider"), config.getString("key"),
                        config.getString("secret"), config.getString("zone")).present(name, value));
    }

    AcmeIssuer(Store store, CertificateHooks hooks, Function<Boolean, URI> directory, DnsPresenter dns) {
        this.store = store;
        this.hooks = hooks;
        this.directory = directory;
        this.dns = dns;
    }

    CertificateBundle issue(JsonObject request, Clock clock, Runnable checkpoint) throws Exception {
        Session session = new Session(directory.apply(request.getBoolean("staging")));
        session.networkSettings().setTimeout(Duration.ofSeconds(30));
        try (var client = session.getHttpClient()) {
            var login = login(session, request.getString("email"));
            var domains = request.getJsonArray("domains").stream().map(String.class::cast).toList();
            Order order = resume(login, request, clock);
            if (order == null) {
                checkpoint.run();
                order = login.newOrder().domains(domains).create();
                request.put("order", newKeys().put("url", order.getLocation().toString()));
            }
            var state = request.getJsonObject("order");
            state.put("status", order.getStatus().name());
            order.getExpires().ifPresent(time -> state.put("expiresAt", time.toEpochMilli()));
            checkpoint.run();
            if (!order.getIdentifiers().stream().map(Identifier::getDomain).collect(Collectors.toSet()).equals(Set.copyOf(domains))) {
                throw discard(request, "ACME 订单域名与申请不符。");
            }
            if (order.getStatus() == Status.PENDING) {
                for (var auth : order.getAuthorizations()) authorize(auth, request, domains, checkpoint);
                order.waitUntilReady(WAIT);
            }
            KeyPair keys = keys(state);
            if (order.getStatus() == Status.READY) {
                state.put("status", "READY");
                checkpoint.run();
                order.execute(keys);
            }
            state.put("status", order.getStatus().name());
            checkpoint.run();
            if (order.waitForCompletion(WAIT) != Status.VALID) throw discard(request, "ACME 订单未通过验证。");
            // 即使此后下载或热切换失败，也能从已签发的订单继续，无须重复签发。
            state.put("status", "VALID");
            checkpoint.run();
            var issued = order.getCertificate();
            issued.download();
            CertificateBundle bundle;
            try {
                bundle = CertificateBundle.verify(request.getString("id"), issued.getCertificateChain(), keys.getPrivate(), clock.instant());
            } catch (IllegalArgumentException invalid) {
                throw discard(request, "签发的证书未通过证书链、有效期或私钥校验。");
            }
            if (!new HashSet<>(bundle.domains()).equals(Set.copyOf(domains))) {
                throw discard(request, "签发的证书域名与申请不符。");
            }
            return bundle;
        }
    }

    private Login login(Session session, String email) throws Exception {
        String identity = session.getServerUri() + "\n" + email;
        String id = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(identity.getBytes(StandardCharsets.UTF_8)));
        JsonObject account = store.get(ACCOUNT, id);
        if (account == null) {
            account = newKeys();
            // 在注册前保存密钥。上次响应丢失时，同一密钥仍可取回已注册的账户。
            store.put(ACCOUNT, id, account);
        }
        KeyPair keys = keys(account);
        if (account.containsKey("url")) return session.login(URI.create(account.getString("url")).toURL(), keys);
        var login = new AccountBuilder().addEmail(email).agreeToTermsOfService().useKeyPair(keys).createLogin(session);
        store.put(ACCOUNT, id, account.put("url", login.getAccount().getLocation().toString()));
        return login;
    }

    private Order resume(Login login, JsonObject request, Clock clock) throws Exception {
        JsonObject state = request.getJsonObject("order");
        if (state == null) return null;
        if (state.getLong("expiresAt", Long.MAX_VALUE) > clock.millis()) {
            var order = login.bindOrder(URI.create(state.getString("url")).toURL());
            try {
                order.fetch();
                if (order.getStatus() != Status.INVALID && order.getStatus() != Status.EXPIRED) return order;
            } catch (AcmeServerException error) {
                // 已由 CA 清理的订单不可再用。限流、网络故障等暂时性错误保留原订单。
                if (!error.getType().toString().endsWith(":malformed")) throw error;
            }
        }
        request.remove("order");
        return null;
    }

    private void authorize(Authorization auth, JsonObject request, List<String> domains, Runnable checkpoint) throws Exception {
        checkpoint.run();
        auth.fetch();
        if (auth.getStatus() == Status.VALID) return;
        String host = auth.getIdentifier().getDomain();
        if (auth.getStatus() != Status.PENDING || !domains.contains(auth.isWildcard() ? "*." + host : host)) {
            throw discard(request, "ACME 授权已失效或域名不符。");
        }
        boolean useDns = request.getString("mode").equals("dns");
        Challenge challenge = useDns ? auth.findChallenge(Dns01Challenge.class).orElse(null)
                : auth.findChallenge(Http01Challenge.class).orElse(null);
        if (challenge == null) throw discard(request, "该订单不支持所选域名验证方式。");
        if (challenge.getStatus() == Status.VALID) return;
        if (challenge.getStatus() == Status.INVALID) throw discard(request, "域名验证已失败，请检查验证配置。");
        AutoCloseable cleanup;
        try {
            if (challenge instanceof Dns01Challenge entry) {
                // acme4j 的 getRRName 带末尾根标记，服务商接口使用不带尾点的完整记录名。
                cleanup = dns.present(request, Dns01Challenge.RECORD_NAME_PREFIX + "." + host, entry.getDigest());
            } else {
                var http = (Http01Challenge) challenge;
                cleanup = hooks.publish(host, http.getToken(), http.getAuthorization());
            }
        } catch (Exception unavailable) {
            throw new Failure(useDns ? "无法发布或确认 DNS TXT 记录，请检查根域名和 DNS 凭据。"
                    : "无法发布 HTTP 验证，请检查域名和 80 端口配置。");
        }
        try (AutoCloseable published = () -> cleanupChallenge(cleanup, useDns)) {
            // DNS 传播可能耗时数分钟，等待期间删除、编辑或关闭的任务不得继续触发验证。
            checkpoint.run();
            if (challenge.getStatus() == Status.PENDING) challenge.trigger();
            if (challenge.waitForCompletion(WAIT) != Status.VALID) {
                throw discard(request, useDns ? "DNS 验证未通过，请检查 TXT 记录和域名解析。"
                        : "HTTP 验证未通过，请确认域名解析及公网 80 端口可达。");
            }
        }
    }

    private static void cleanupChallenge(AutoCloseable cleanup, boolean dns) throws Failure {
        // 关闭服务可能中断 ACME 轮询。先清掉中断标记，避免删除 TXT 的网络请求直接退出。
        boolean interrupted = Thread.interrupted();
        try {
            cleanup.close();
        } catch (Exception failure) {
            throw new Failure(dns ? "无法确认 DNS TXT 记录已清理，请检查 DNS 控制台。" : "清理 HTTP 验证失败，请检查代理状态。");
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static Failure discard(JsonObject request, String message) {
        request.remove("order");
        return new Failure(message);
    }

    private static JsonObject newKeys() throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var pair = generator.generateKeyPair();
        return new JsonObject().put("private", Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()))
                .put("public", Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
    }

    private static KeyPair keys(JsonObject state) throws GeneralSecurityException {
        var factory = KeyFactory.getInstance("EC");
        return new KeyPair(factory.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(state.getString("public")))),
                factory.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(state.getString("private")))));
    }
}

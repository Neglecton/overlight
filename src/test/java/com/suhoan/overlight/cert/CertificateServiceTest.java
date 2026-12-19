package com.suhoan.overlight.cert;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.util.io.pem.PemWriter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.suhoan.overlight.CertificateHooks;
import com.suhoan.overlight.TestCertificates;
import com.suhoan.overlight.TlsMaterial;
import com.suhoan.overlight.store.Store;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class CertificateServiceTest {
    private static final Set<String> FIELDS = Set.of("id", "name", "mode", "domains", "email", "staging", "provider", "zone",
            "expiresAt", "status", "error", "usable");
    @TempDir Path dir;
    private Store store;
    private FakeAcme ca;
    private CertificateService service;
    private final TestClock clock = new TestClock();
    private final Hooks hooks = new Hooks();
    private final List<String> logs = new CopyOnWriteArrayList<>();
    private boolean failDns;

    private static final class TestClock extends Clock {
        private volatile Instant time = Instant.now();
        void advance(Duration duration) { time = time.plus(duration); }
        @Override public Instant instant() { return time; }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(time, zone); }
    }

    private class Hooks implements CertificateHooks {
        private final Map<String, TlsMaterial> active = new ConcurrentHashMap<>();
        private final CountDownLatch switched = new CountDownLatch(1);
        private boolean reject, rejectAfterCommit;
        private Runnable onPublish = () -> {};

        @Override public AutoCloseable publish(String domain, String token, String response) {
            onPublish.run();
            return ca.publish(domain + "/" + token, response);
        }

        @Override public void install(TlsMaterial material, Runnable commit) {
            if (reject) throw new IllegalStateException("sensitive-hook-error");
            commit.run();
            if (rejectAfterCommit) throw new IllegalStateException("sensitive-hook-error");
            active.put(material.id(), material);
            switched.countDown();
        }

        @Override public void remove(String id, Runnable commit) {
            if (reject) throw new IllegalArgumentException("sensitive-hook-error");
            commit.run();
            active.remove(id);
        }
    }

    @BeforeEach void startLocal() throws Exception {
        ca = new FakeAcme(clock);
        open();
    }

    private void open() {
        store = new Store(dir);
        var issuer = new AcmeIssuer(store, hooks, staging -> ca.directory(), (config, name, value) -> {
            assertEquals("secret-token", config.getString("secret"));
            assertEquals("example.org", config.getString("zone"));
            if (failDns) throw new IllegalStateException("secret-token");
            return ca.publish(name, value);
        });
        service = new CertificateService(store, hooks, logs::add, clock, issuer);
    }

    private void restart() {
        service.close();
        store.close();
        hooks.active.clear();
        open();
        service.restore();
    }

    @AfterEach void shutdown() {
        try {
            service.close();
            store.close();
        } finally {
            ca.close();
        }
        assertTrue(ca.published.isEmpty(), "验证内容未清除");
        assertFalse(logs.toString().contains("secret-token"));
        assertFalse(logs.toString().contains("sensitive-"));
    }

    private static JsonObject upload(String... domains) throws Exception {
        var material = TestCertificates.create("test", domains);
        return new JsonObject().put("mode", "upload").put("name", "本地证书")
                .put("chainPem", material.chainPem()).put("keyPem", material.keyPem());
    }

    private static JsonObject http() {
        return new JsonObject().put("name", "HTTP 证书").put("mode", "http").put("email", "ops@example.org")
                .put("staging", true).put("domains", JsonArray.of("WWW.example.org", "www.example.org"));
    }

    private static JsonObject dns() {
        return http().put("mode", "dns").put("provider", "cloudflare").put("secret", "secret-token")
                .put("zone", "example.org").put("domains", JsonArray.of("*.example.org", "example.org"));
    }

    private JsonObject single() {
        var records = service.list();
        assertEquals(1, records.size());
        assertEquals(FIELDS, records.getFirst().fieldNames());
        return records.getFirst();
    }

    @Test void uploadValidatesBeforeSwitchingAndRollsBackRejectedChanges() throws Exception {
        var first = upload("www.example.org", "*.example.org", "127.0.0.1");
        var saved = service.save(first);
        String id = saved.getString("id");
        assertEquals(FIELDS, saved.fieldNames());
        assertEquals(JsonArray.of("www.example.org", "*.example.org", "127.0.0.1"), saved.getJsonArray("domains"));
        assertTrue(saved.getBoolean("usable"));
        assertTrue(hooks.active.get(id).matches("test.example.org"));
        assertThrows(IllegalArgumentException.class, () -> service.renew(id));
        var other = upload("new.example.org").put("id", id);
        var mismatch = first.copy().put("keyPem", other.getString("keyPem")).put("id", id);
        assertThrows(IllegalArgumentException.class, () -> service.save(mismatch));
        var broken = first.copy().put("chainPem", first.getString("chainPem") + other.getString("chainPem"));
        assertThrows(IllegalArgumentException.class, () -> service.save(broken));
        hooks.reject = true;
        var rejection = assertThrows(IllegalStateException.class, () -> service.save(other));
        assertFalse(rejection.getMessage().contains("sensitive-"));
        assertThrows(IllegalStateException.class, () -> service.delete(id));
        hooks.reject = false;
        hooks.rejectAfterCommit = true;
        assertThrows(IllegalStateException.class, () -> service.save(other));
        assertEquals(saved, single());
        hooks.rejectAfterCommit = false;
        restart();
        assertTrue(hooks.active.get(id).matches("www.example.org"));
        assertEquals(saved, single());
        service.save(other);
        assertFalse(hooks.active.get(id).matches("www.example.org"));
        service.delete(id);
        assertTrue(service.list().isEmpty());
        assertTrue(hooks.active.isEmpty());
        assertThrows(IllegalArgumentException.class, () -> service.save(other));
    }

    @Test void encryptedPemRequiresTheRightPasswordAndRestoresWithoutIt() throws Exception {
        var input = upload("secure.example.org");
        var out = new StringWriter();
        try (var parser = new PEMParser(new StringReader(input.getString("keyPem"))); var writer = new PemWriter(out)) {
            var key = new JcaPEMKeyConverter().getPrivateKey((PrivateKeyInfo) parser.readObject());
            var encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC)
                    .setProvider(new BouncyCastleProvider()).setPassword("secret-token".toCharArray()).build();
            writer.writeObject(new JcaPKCS8Generator(key, encryptor));
        }
        input.put("keyPem", out.toString());
        assertThrows(IllegalArgumentException.class, () -> service.save(input.put("password", "wrong")));
        var saved = service.save(input.put("password", "secret-token"));
        assertTrue(saved.getBoolean("usable"));
        restart();
        assertEquals(saved, single());
    }

    @Test void pkcs12IsConvertedAndPasswordIsNeverPersisted() throws Exception {
        var input = upload("localhost");
        var factory = CertificateFactory.getInstance("X.509");
        var cert = factory.generateCertificate(new ByteArrayInputStream(input.getString("chainPem").getBytes(US_ASCII)));
        char[] password = "secret-token".toCharArray();
        var p12 = KeyStore.getInstance("PKCS12");
        p12.load(null, password);
        try (var parser = new PEMParser(new StringReader(input.getString("keyPem")))) {
            var key = new JcaPEMKeyConverter().getPrivateKey((PrivateKeyInfo) parser.readObject());
            p12.setKeyEntry("test", key, password, new java.security.cert.Certificate[]{cert});
        }
        var output = new ByteArrayOutputStream();
        p12.store(output, password);
        var file = new JsonObject().put("mode", "upload").put("name", "P12").put("p12", Base64.getEncoder().encodeToString(output.toByteArray()));
        assertThrows(IllegalArgumentException.class, () -> service.save(file.put("password", "wrong")));
        var saved = service.save(file.put("password", new String(password)));
        assertEquals(FIELDS, saved.fieldNames());
        var record = store.get("certificate", saved.getString("id"));
        assertFalse(record.containsKey("p12"));
        assertFalse(record.containsKey("password"));
        restart();
        assertTrue(single().getBoolean("usable"));
    }

    @Test void expiredAndNotYetValidMaterialIsNeverRestoredOrAccepted() throws Exception {
        var input = upload("old.example.org");
        service.save(input);
        clock.advance(Duration.ofMinutes(-10));
        assertThrows(IllegalArgumentException.class, () -> service.save(input));
        clock.advance(Duration.ofDays(91));
        assertFalse(single().getBoolean("usable"));
        assertEquals("error", single().getString("status"));
        assertThrows(IllegalArgumentException.class, () -> service.save(input));
        restart();
        assertTrue(hooks.active.isEmpty());
        assertFalse(single().getBoolean("usable"));
        service.runDue();
        assertEquals(0, ca.orders);
    }

    @Test void rejectsInvalidIdentifiersAndCrossProviderCredentialReuse() {
        assertThrows(IllegalArgumentException.class, () -> service.save(http().put("domains", JsonArray.of("*.example.org"))));
        assertThrows(IllegalArgumentException.class, () -> service.save(http().put("domains", JsonArray.of("127.0.0.1"))));
        assertThrows(IllegalArgumentException.class, () -> service.save(http().put("domains", "example.org")));
        assertThrows(IllegalArgumentException.class, () -> service.save(http().put("email", "bad")));
        assertThrows(IllegalArgumentException.class, () -> service.save(dns().put("domains", JsonArray.of("other-example.org"))));
        assertThrows(IllegalArgumentException.class, () -> service.save(dns().put("provider", "aliyun")));
        var saved = service.save(dns());
        assertEquals(FIELDS, saved.fieldNames());
        assertEquals(0L, saved.getLong("expiresAt"));
        var changed = saved.copy().put("provider", "dnspod").put("key", "new-key").put("secret", "");
        assertThrows(IllegalArgumentException.class, () -> service.save(changed));
        assertEquals(saved, single());
    }

    @Test void backgroundHttpChallengeAndManualRenewalUseOneAccount() throws Exception {
        var saved = service.save(http());
        String id = saved.getString("id");
        assertEquals("pending", saved.getString("status"));
        assertFalse(saved.getBoolean("usable"));
        service.start();
        service.start();
        assertTrue(hooks.switched.await(10, TimeUnit.SECONDS), () -> single().encode());
        assertEquals("ready", single().getString("status"));
        assertTrue(hooks.active.get(id).matches("www.example.org"));
        assertEquals(1, ca.httpChecks);
        assertEquals(0, ca.dnsChecks);
        restart();
        var old = hooks.active.get(id);
        hooks.rejectAfterCommit = true;
        service.renew(id);
        service.runDue();
        assertEquals("error", single().getString("status"));
        assertTrue(single().getBoolean("usable"));
        assertSame(old, hooks.active.get(id));
        assertEquals(2, ca.orders);
        hooks.rejectAfterCommit = false;
        service.renew(id);
        service.runDue();
        assertEquals("ready", single().getString("status"));
        assertNotEquals(old.keyPem(), hooks.active.get(id).keyPem());
        assertEquals(2, ca.orders);
        assertEquals(1, ca.accounts);
        assertEquals(3, ca.downloads);
    }

    @Test void dnsRenewalAndRetryResumeTheIssuedOrderAfterRestart() {
        var saved = service.save(dns());
        String id = saved.getString("id");
        service.save(saved.copy().put("key", "").put("secret", ""));
        service.runDue();
        assertEquals("ready", single().getString("status"), () -> single().encode());
        assertEquals(2, ca.dnsChecks);
        assertEquals(0, ca.httpChecks);
        assertTrue(ca.published.isEmpty());
        var original = hooks.active.get(id);
        clock.advance(Duration.ofDays(58));
        service.runDue();
        assertEquals(1, ca.orders);
        clock.advance(Duration.ofDays(3));
        ca.offline = true;
        restart();
        service.runDue();
        assertEquals(2, ca.orders);
        assertEquals(4, ca.dnsChecks);
        assertEquals(2, ca.downloads);
        assertEquals("error", single().getString("status"));
        assertTrue(single().getBoolean("usable"));
        assertFalse(single().encode().contains("sensitive-"));
        assertEquals(original, hooks.active.get(id));
        restart();
        service.runDue();
        assertEquals(2, ca.downloads);
        clock.advance(Duration.ofMinutes(7));
        service.runDue();
        assertEquals(3, ca.downloads);
        ca.offline = false;
        clock.advance(Duration.ofMinutes(8));
        service.runDue();
        assertEquals(3, ca.downloads);
        clock.advance(Duration.ofMinutes(5));
        service.runDue();
        assertEquals("ready", single().getString("status"));
        assertNotEquals(original.keyPem(), hooks.active.get(id).keyPem());
        assertEquals(4, ca.downloads);
        assertEquals(2, ca.orders);
        assertEquals(1, ca.accounts);
        assertEquals(4, ca.dnsChecks);
    }

    @Test void failedDnsAndInvalidAuthorizationCleanUpAndHideCredentials() {
        String id = service.save(dns()).getString("id");
        failDns = true;
        service.runDue();
        assertEquals("error", single().getString("status"));
        assertFalse(single().encode().contains("secret-token"));
        failDns = false;
        ca.reject = true;
        service.renew(id);
        service.runDue();
        assertEquals(1, ca.orders);
        assertEquals(1, ca.dnsChecks);
        assertTrue(ca.published.isEmpty());
        assertFalse(single().getBoolean("usable"));
        ca.reject = false;
        ca.wrongDomain = true;
        service.renew(id);
        service.runDue();
        assertEquals(2, ca.orders);
        assertEquals("error", single().getString("status"));
        assertTrue(single().getString("error").contains("域名"));
        assertTrue(hooks.active.isEmpty());
    }

    @Test void rateLimitSurvivesRestartAndManualRenewal() {
        ca.limited = true;
        String id = service.save(http()).getString("id");
        service.runDue();
        assertTrue(single().getString("error").contains("限流"));
        ca.limited = false;
        clock.advance(Duration.ofMinutes(30));
        restart();
        var renamed = service.save(single().copy().put("name", "已改名"));
        assertEquals("error", renamed.getString("status"));
        service.runDue();
        assertThrows(IllegalStateException.class, () -> service.renew(id));
        assertEquals(0, ca.orders);
        clock.advance(Duration.ofMinutes(31));
        service.runDue();
        assertTrue(single().getBoolean("usable"));
    }

    @Test void closingDuringDnsPublicationAllowsCleanupToAcquireTheLockWithoutAnInterrupt() throws Exception {
        service.close();
        var published = new CountDownLatch(1);
        var cleaned = new CountDownLatch(1);
        var issuer = new AcmeIssuer(store, hooks, staging -> ca.directory(), (config, name, value) -> {
            var removal = ca.publish(name, value);
            published.countDown();
            try {
                new CountDownLatch(1).await(10, TimeUnit.SECONDS);
            } catch (InterruptedException shutdown) {
                Thread.currentThread().interrupt();
            }
            return () -> {
                synchronized (service) {
                    if (Thread.currentThread().isVirtual() && !Thread.currentThread().isInterrupted()) {
                        removal.close();
                        cleaned.countDown();
                    }
                }
            };
        });
        service = new CertificateService(store, hooks, logs::add, clock, issuer);
        service.save(dns());
        service.start();
        assertTrue(published.await(5, TimeUnit.SECONDS));
        service.close();
        assertEquals(0, cleaned.getCount());
        assertTrue(ca.published.isEmpty());
        assertEquals(0, ca.dnsChecks);
        restart();
        service.runDue();
        assertTrue(single().getBoolean("usable"));
        assertEquals(1, ca.orders);
    }

    @Test void deletingAnActiveRequestCannotBringItBackAtTheNextCheckpoint() {
        String id = service.save(http()).getString("id");
        hooks.onPublish = () -> service.delete(id);
        service.runDue();
        assertTrue(service.list().isEmpty());
        assertTrue(hooks.active.isEmpty());
        assertEquals(0, ca.downloads);
        assertTrue(ca.published.isEmpty());
    }
}

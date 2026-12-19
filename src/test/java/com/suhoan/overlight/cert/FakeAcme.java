package com.suhoan.overlight.cert;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** 仅监听回环地址。按 ACME 请求解析公钥指纹、校验挑战内容，并用 CSR 中的公钥签发测试链。 */
final class FakeAcme implements AutoCloseable {
    private final HttpServer server;
    private final Clock clock;
    private final String base;
    private String thumbprint;
    private JsonArray identifiers;
    private final Set<Integer> valid = new HashSet<>();
    private String chain;
    private volatile Throwable failure;
    final Map<String, String> published = new ConcurrentHashMap<>();
    volatile int accounts, orders, downloads, httpChecks, dnsChecks;
    volatile boolean reject, offline, wrongDomain, limited;

    FakeAcme(Clock clock) throws IOException {
        this.clock = clock;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        base = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/", exchange -> {
            try (exchange) {
                try {
                    handle(exchange);
                } catch (Throwable error) {
                    failure = error;
                    exchange.sendResponseHeaders(500, -1);
                }
            }
        });
        server.start();
    }

    URI directory() { return URI.create(base + "/directory"); }

    AutoCloseable publish(String key, String value) {
        assertNull(published.putIfAbsent(key, value));
        return () -> assertTrue(published.remove(key, value));
    }

    private void handle(HttpExchange e) throws Exception {
        String path = e.getRequestURI().getPath();
        e.getResponseHeaders().set("Replay-Nonce", UUID.randomUUID().toString());
        if (path.equals("/directory")) {
            json(e, 200, new JsonObject().put("newNonce", base + "/nonce").put("newAccount", base + "/account")
                    .put("newOrder", base + "/new-order").put("meta", new JsonObject()));
            return;
        }
        if (path.equals("/nonce")) {
            e.sendResponseHeaders(200, -1);
            return;
        }
        assertEquals("POST", e.getRequestMethod());
        var envelope = new JsonObject(new String(e.getRequestBody().readAllBytes(), UTF_8));
        var header = new JsonObject(decode(envelope.getString("protected")));
        String payload = decode(envelope.getString("payload"));
        assertEquals(base + path, header.getString("url"));
        assertNotNull(header.getString("nonce"));
        if (path.equals("/account")) {
            accounts++;
            var jwk = header.getJsonObject("jwk");
            var canon = new JsonObject();
            for (String field : new String[]{"crv", "kty", "x", "y"}) canon.put(field, jwk.getString(field));
            thumbprint = digest(canon.encode());
            assertTrue(new JsonObject(payload).getBoolean("termsOfServiceAgreed"));
            e.getResponseHeaders().set("Location", base + "/account/1");
            json(e, 201, new JsonObject().put("status", "valid").put("orders", base + "/orders"));
            return;
        }
        assertEquals(base + "/account/1", header.getString("kid"));
        if (path.equals("/new-order")) {
            if (limited) {
                e.getResponseHeaders().set("Retry-After", "3600");
                problem(e, 429, "rateLimited");
                return;
            }
            orders++;
            identifiers = new JsonObject(payload).getJsonArray("identifiers");
            valid.clear();
            chain = null;
            e.getResponseHeaders().set("Location", base + "/order/" + orders);
            json(e, 201, order("pending"));
        } else if (path.startsWith("/auth/")) {
            int index = Integer.parseInt(path.substring(6));
            String value = domain(index);
            var host = new JsonObject().put("type", "dns").put("value", value.replaceFirst("^\\*\\.", ""));
            var challenges = new JsonArray().add(challenge("http", index, "pending")).add(challenge("dns", index, "pending"));
            json(e, 200, new JsonObject().put("identifier", host).put("wildcard", value.startsWith("*."))
                    .put("status", valid.contains(index) ? "valid" : "pending").put("challenges", challenges));
        } else if (path.startsWith("/challenge/")) {
            String type = path.split("/")[2];
            int index = Integer.parseInt(path.split("/")[3]);
            String host = domain(index).replaceFirst("^\\*\\.", "");
            String token = token(index);
            String authorization = token + "." + thumbprint;
            if (type.equals("http")) assertEquals(authorization, published.get(host + "/" + token));
            else assertEquals(digest(authorization), published.get("_acme-challenge." + host));
            if (!payload.isEmpty()) {
                assertEquals("{}", payload);
                json(e, 200, challenge(type, index, "processing"));
            } else {
                if (type.equals("http")) httpChecks++; else dnsChecks++;
                if (!reject) valid.add(index);
                json(e, 200, challenge(type, index, reject ? "invalid" : "valid"));
            }
        } else if (path.equals("/order/" + orders)) {
            json(e, 200, order(chain != null ? "valid" : valid.size() == identifiers.size() ? "ready" : "pending"));
        } else if (path.equals("/finalize")) {
            assertEquals(identifiers.size(), valid.size());
            chain = sign(new JsonObject(payload).getString("csr"));
            json(e, 200, order("processing"));
        } else if (path.equals("/certificate")) {
            downloads++;
            if (offline) problem(e, 503, "serverInternal");
            else respond(e, 200, "application/pem-certificate-chain", chain);
        } else {
            fail("不支持的 ACME 测试路径 " + path);
        }
    }

    private JsonObject order(String status) {
        var auth = new JsonArray();
        for (int i = 0; i < identifiers.size(); i++) auth.add(base + "/auth/" + i);
        var result = new JsonObject().put("status", status).put("identifiers", identifiers).put("authorizations", auth)
                .put("finalize", base + "/finalize").put("expires", clock.instant().plus(Duration.ofDays(7)).toString());
        if (status.equals("valid")) result.put("certificate", base + "/certificate");
        return result;
    }

    private JsonObject challenge(String type, int index, String status) {
        return new JsonObject().put("type", type + "-01").put("url", base + "/challenge/" + type + "/" + index)
                .put("status", status).put("token", token(index));
    }

    private String token(int index) { return "test_challenge_token_" + orders + "_" + index; }
    private String domain(int index) { return identifiers.getJsonObject(index).getString("value"); }

    private String sign(String csr) throws Exception {
        var request = new JcaPKCS10CertificationRequest(Base64.getUrlDecoder().decode(csr));
        var publicKey = request.getPublicKey();
        assertTrue(request.isSignatureValid(new JcaContentVerifierProviderBuilder().build(publicKey)));
        var san = request.getRequestedExtensions().getExtension(Extension.subjectAlternativeName);
        var names = GeneralNames.getInstance(san.getParsedValue()).getNames();
        assertEquals(identifiers.size(), names.length);
        for (int i = 0; i < names.length; i++) assertEquals(domain(i), names[i].getName().toString());
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        var ca = generator.generateKeyPair();
        var issuer = new X500Name("CN=Test Root");
        var signer = new JcaContentSignerBuilder("SHA256withECDSA").build(ca.getPrivate());
        Date from = Date.from(clock.instant().minusSeconds(60));
        Date until = Date.from(clock.instant().plus(Duration.ofDays(90)));
        var root = new JcaX509v3CertificateBuilder(issuer, BigInteger.ONE, from, until, issuer, ca.getPublic());
        root.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        var leaf = new JcaX509v3CertificateBuilder(issuer, BigInteger.TWO, from, until, new X500Name("CN=Test"), publicKey);
        if (wrongDomain) leaf.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "wrong.example.org")));
        else leaf.addExtension(san);
        return pem(leaf.build(signer).getEncoded()) + pem(root.build(signer).getEncoded());
    }

    private static String pem(byte[] cert) {
        return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert)
                + "\n-----END CERTIFICATE-----\n";
    }

    private static String digest(String value) throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8)));
    }

    private static String decode(String value) { return new String(Base64.getUrlDecoder().decode(value), UTF_8); }

    private static void problem(HttpExchange e, int status, String type) throws IOException {
        var error = new JsonObject().put("type", "urn:ietf:params:acme:error:" + type).put("detail", "sensitive-server-error");
        respond(e, status, "application/problem+json", error.encode());
    }

    private static void json(HttpExchange e, int status, JsonObject json) throws IOException {
        respond(e, status, "application/json", json.encode());
    }

    private static void respond(HttpExchange e, int status, String type, String body) throws IOException {
        e.getResponseHeaders().set("Content-Type", type);
        byte[] bytes = body.getBytes(UTF_8);
        e.sendResponseHeaders(status, bytes.length);
        e.getResponseBody().write(bytes);
    }

    @Override public void close() {
        server.stop(0);
        if (failure != null) throw new AssertionError("本地 ACME 协议校验失败", failure);
    }
}

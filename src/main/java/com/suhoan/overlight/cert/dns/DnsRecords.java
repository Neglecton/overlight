package com.suhoan.overlight.cert.dns;

import io.vertx.core.json.JsonObject;

import java.io.IOException;
import java.net.IDN;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;

final class DnsRecords implements DnsProvider {
    private static final String CLOUDFLARE = "https://api.cloudflare.com/client/v4/zones";
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private static final HttpResponse.BodyHandler<String> BODY = HttpResponse.BodyHandlers.limiting(
            HttpResponse.BodyHandlers.ofString(UTF_8), 1024 * 1024);

    @FunctionalInterface
    interface Transport {
        HttpResponse<String> send(HttpRequest request) throws Exception;
    }

    private final String provider;
    private final String key;
    private final String secret;
    private final String zone;
    private final Transport transport;
    private final TxtPropagation propagation;

    DnsRecords(String provider, String key, String secret, String zone) {
        // 等待有超时限制的写请求返回 ID，避免调用线程中断时丢失清理依据。
        this(provider, key, secret, zone, request -> HTTP.sendAsync(request, BODY).join(), TxtPropagation.SYSTEM);
    }

    DnsRecords(String provider, String key, String secret, String zone, Transport transport, TxtPropagation propagation) {
        if (secret == null || secret.isBlank()) throw new IllegalArgumentException("请设置 DNS 服务密钥。");
        switch (provider) {
            case "cloudflare" -> {
                if (!secret.matches("[!-~]+")) throw new IllegalArgumentException("Cloudflare 令牌格式不正确。");
            }
            case "aliyun", "dnspod" -> {
                if (key == null || !key.matches("[A-Za-z0-9_-]+")) throw new IllegalArgumentException("DNS 密钥 ID 不正确。");
            }
            case null, default -> throw new IllegalArgumentException("不支持该 DNS 服务商。");
        }
        this.provider = provider;
        this.key = key;
        this.secret = secret;
        this.zone = domain(zone);
        this.transport = transport;
        this.propagation = propagation;
    }

    @Override
    public AutoCloseable present(String fqdn, String value) throws Exception {
        String name = domain(fqdn);
        if (!name.equals(zone) && !name.endsWith("." + zone)) {
            throw new IllegalArgumentException("验证记录不属于指定的托管域名。");
        }
        if (value == null || value.isBlank() || !value.matches("[ -~]{1,255}")) {
            throw new IllegalArgumentException("DNS TXT 验证值格式不正确。");
        }
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        String rr = name.equals(zone) ? "@" : name.substring(0, name.length() - zone.length() - 1);
        CreatedRecord record;
        try {
            record = new CreatedRecord(switch (provider) {
                case "cloudflare" -> addCloudflare(name, value);
                case "aliyun" -> addAliyun(rr, value);
                case "dnspod" -> addDnsPod(rr, value);
                default -> throw new IllegalStateException();
            });
        } catch (Exception ignored) {
            // 请求头、网络异常、响应正文和解析异常都可能包含凭据，不保留原始异常链。
            throw new IOException("无法创建 DNS TXT 记录或确认其记录 ID。");
        }
        try {
            propagation.await(name, value);
            return record;
        } catch (Exception | Error failure) {
            try {
                record.close();
            } catch (IOException cleanup) {
                failure.addSuppressed(cleanup);
            }
            if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
            throw failure;
        }
    }

    private AutoCloseable addCloudflare(String name, String value) throws Exception {
        var zones = cloudflare(HttpRequest.newBuilder(URI.create(CLOUDFLARE + "?name=" + zone + "&status=active")))
                .getJsonArray("result");
        require(zones.size() == 1);
        var match = zones.getJsonObject(0);
        require(zone.equalsIgnoreCase(match.getString("name")) && "active".equals(match.getString("status", "active")));
        String records = CLOUDFLARE + "/" + id(match.getValue("id")) + "/dns_records";
        // Cloudflare 要求 TXT 内容使用 RFC 1035 的带引号字符串。
        String quoted = "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
        var body = new JsonObject().put("type", "TXT").put("name", name).put("content", quoted).put("ttl", 60);
        var created = cloudflare(HttpRequest.newBuilder(URI.create(records)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.encode(), UTF_8)));
        String recordId = id(created.getJsonObject("result").getValue("id"));
        return () -> {
            var deleted = cloudflare(HttpRequest.newBuilder(URI.create(records + "/" + recordId)).DELETE());
            require(recordId.equals(deleted.getJsonObject("result").getValue("id")));
        };
    }

    private JsonObject cloudflare(HttpRequest.Builder builder) throws Exception {
        var response = request(builder.header("Authorization", "Bearer " + secret));
        require(Boolean.TRUE.equals(response.getValue("success")));
        return response;
    }

    private AutoCloseable addAliyun(String rr, String value) throws Exception {
        String recordId = aliyun("AddDomainRecord", Map.of("DomainName", zone, "RR", rr, "Type", "TXT", "Value", value));
        return () -> require(recordId.equals(aliyun("DeleteDomainRecord", Map.of("RecordId", recordId))));
    }

    private String aliyun(String action, Map<String, String> params) throws Exception {
        var result = request(SignedRequests.aliyun(key, secret, action, params, Instant.now(), UUID.randomUUID().toString()));
        require(!result.containsKey("Code"));
        return id(result.getValue("RecordId"));
    }

    private AutoCloseable addDnsPod(String rr, String value) throws Exception {
        var params = new JsonObject().put("Domain", zone).put("SubDomain", rr).put("RecordType", "TXT")
                .put("RecordLine", "默认").put("Value", value);
        Object recordId = dnsPod("CreateRecord", params).getValue("RecordId");
        // 不允许小数或溢出后截断的数字变成另一条记录的 ID。
        require((recordId instanceof Long || recordId instanceof Integer) && ((Number) recordId).longValue() > 0);
        return () -> dnsPod("DeleteRecord", new JsonObject().put("Domain", zone).put("RecordId", recordId));
    }

    private JsonObject dnsPod(String action, JsonObject params) throws Exception {
        var result = request(SignedRequests.dnspod(key, secret, action, params, Instant.now())).getJsonObject("Response");
        require(!result.containsKey("Error") && !result.getString("RequestId").isBlank());
        return result;
    }

    private JsonObject request(HttpRequest.Builder builder) throws Exception {
        var request = builder.timeout(Duration.ofSeconds(20)).header("Accept", "application/json").build();
        var response = transport.send(request);
        require(response.statusCode() >= 200 && response.statusCode() < 300);
        return new JsonObject(response.body());
    }

    private static String domain(String input) {
        if (input != null && !input.isBlank()) {
            try {
                String name = IDN.toASCII(input.strip()).toLowerCase(Locale.ROOT);
                if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
                if (name.length() <= 253 && name.matches("[a-z0-9_-]{1,63}(\\.[a-z0-9_-]{1,63})*")) return name;
            } catch (IllegalArgumentException ignored) {
                // 不回显原始输入。
            }
        }
        throw new IllegalArgumentException("DNS 域名格式不正确。");
    }

    private static String id(Object value) {
        if (value instanceof String id && id.matches("[a-zA-Z0-9_-]{1,64}")) return id;
        throw new IllegalStateException();
    }

    private static void require(boolean success) {
        if (!success) throw new IllegalStateException();
    }

    // 每个句柄只持有创建时的记录 ID。重复调用或并发关闭都不能影响同名记录。
    private static final class CreatedRecord implements AutoCloseable {
        private AutoCloseable delete;

        CreatedRecord(AutoCloseable delete) {
            this.delete = delete;
        }

        @Override
        public synchronized void close() throws IOException {
            if (delete == null) return;
            try {
                delete.close();
                delete = null;
            } catch (Exception ignored) {
                throw new IOException("无法确认 DNS TXT 记录已清理。");
            }
        }
    }
}

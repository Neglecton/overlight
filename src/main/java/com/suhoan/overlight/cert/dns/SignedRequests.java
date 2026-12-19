package com.suhoan.overlight.cert.dns;

import io.vertx.core.json.JsonObject;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;

/** 按阿里云 ACS3 和腾讯云 TC3 规范签名。主机名由固定端点决定，Host 由 HttpClient 发送。 */
final class SignedRequests {
    private static final String ALIDNS = "alidns.aliyuncs.com";
    private static final String DNSPOD = "dnspod.tencentcloudapi.com";
    private static final String JSON = "application/json; charset=utf-8";
    private static final HexFormat HEX = HexFormat.of();

    private SignedRequests() {}

    static HttpRequest.Builder aliyun(String key, String secret, String action, Map<String, String> parameters,
                                      Instant now, String nonce) throws GeneralSecurityException {
        // 这两个 RPC 即使用 POST，也要求业务参数位于查询串，正文为空。
        String query = new TreeMap<>(parameters).entrySet().stream()
                .map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue()))
                .collect(Collectors.joining("&"));
        String hash = sha256("");
        var headers = new TreeMap<String, String>();
        headers.put("host", ALIDNS);
        headers.put("x-acs-action", action);
        headers.put("x-acs-content-sha256", hash);
        headers.put("x-acs-date", now.truncatedTo(ChronoUnit.SECONDS).toString());
        headers.put("x-acs-signature-nonce", nonce);
        headers.put("x-acs-version", "2015-01-09");
        String signed = String.join(";", headers.keySet());
        StringBuilder canonical = new StringBuilder("POST\n/\n").append(query).append('\n');
        headers.forEach((name, value) -> canonical.append(name).append(':').append(value).append('\n'));
        canonical.append('\n').append(signed).append('\n').append(hash);
        String toSign = "ACS3-HMAC-SHA256\n" + sha256(canonical.toString());
        String signature = HEX.formatHex(hmac(secret.getBytes(UTF_8), toSign));
        var request = HttpRequest.newBuilder(URI.create("https://" + ALIDNS + "/?" + query))
                .POST(HttpRequest.BodyPublishers.noBody())
                .header("Authorization", "ACS3-HMAC-SHA256 Credential=" + key + ",SignedHeaders=" + signed
                        + ",Signature=" + signature);
        headers.remove("host");
        headers.forEach(request::header);
        return request;
    }

    static HttpRequest.Builder dnspod(String key, String secret, String action, JsonObject parameters, Instant now)
            throws GeneralSecurityException {
        String body = parameters.encode();
        String signed = "content-type;host;x-tc-action";
        String canonical = "POST\n/\n\ncontent-type:" + JSON + "\nhost:" + DNSPOD + "\nx-tc-action:"
                + action.toLowerCase(Locale.ROOT) + "\n\n" + signed + "\n" + sha256(body);
        String timestamp = Long.toString(now.getEpochSecond());
        String date = now.atZone(ZoneOffset.UTC).toLocalDate().toString();
        String scope = date + "/dnspod/tc3_request";
        String toSign = "TC3-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + sha256(canonical);
        byte[] dateKey = hmac(("TC3" + secret).getBytes(UTF_8), date);
        byte[] serviceKey = hmac(dateKey, "dnspod");
        String signature = HEX.formatHex(hmac(hmac(serviceKey, "tc3_request"), toSign));
        return HttpRequest.newBuilder(URI.create("https://" + DNSPOD + "/"))
                .POST(HttpRequest.BodyPublishers.ofString(body, UTF_8))
                .header("Content-Type", JSON)
                .header("X-TC-Action", action)
                .header("X-TC-Version", "2021-03-23")
                .header("X-TC-Timestamp", timestamp)
                .header("Authorization", "TC3-HMAC-SHA256 Credential=" + key + "/" + scope
                        + ", SignedHeaders=" + signed + ", Signature=" + signature);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, UTF_8).replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
    }

    private static String sha256(String input) throws GeneralSecurityException {
        return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(input.getBytes(UTF_8)));
    }

    private static byte[] hmac(byte[] key, String input) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(input.getBytes(UTF_8));
    }
}

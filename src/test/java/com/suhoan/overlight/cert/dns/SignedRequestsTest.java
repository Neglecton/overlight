package com.suhoan.overlight.cert.dns;

import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;

import java.net.http.HttpRequest;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SignedRequestsTest {
    // 仅为离线样本。预期签名由独立的 Python hashlib、hmac 按官方规范计算。
    private static final Instant TIME = Instant.parse("2025-03-04T23:58:59.987Z");
    private static final String NONCE = "12345678-1234-1234-1234-123456789012";

    @Test
    void acs3SignsSortedRfc3986QueryAndEmptyPayload() throws Exception {
        var add = SignedRequests.aliyun("sample-id", "sample-secret", "AddDomainRecord",
                Map.of("DomainName", "example.org", "RR", "_acme-challenge.foo", "Type", "TXT", "Value", "A +*/=~"),
                TIME, NONCE).build();
        assertEquals("DomainName=example.org&RR=_acme-challenge.foo&Type=TXT&Value=A%20%2B%2A%2F%3D~",
                add.uri().getRawQuery());
        assertEquals("2025-03-04T23:58:59Z", header(add, "x-acs-date"));
        assertEquals(NONCE, header(add, "x-acs-signature-nonce"));
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", header(add, "x-acs-content-sha256"));
        var delete = SignedRequests.aliyun("sample-id", "sample-secret", "DeleteDomainRecord",
                Map.of("RecordId", "7654321"), TIME, NONCE).build();
        String prefix = "ACS3-HMAC-SHA256 Credential=sample-id,SignedHeaders=host;x-acs-action;x-acs-content-sha256;"
                + "x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=";
        assertTrue(header(add, "Authorization").equals(prefix + "da7f726fcb3f6525ac6e9d0d0a9148d7c814300478f907b81d14a5dbeb07393e"));
        assertTrue(header(delete, "Authorization").equals(prefix + "fe08f038c1ae1c0b9b69c6729d30e7155c0f155f1f18075b33fcffda84b1b8cf"));
    }

    @Test
    void tc3SignsUtf8BodyAndUsesUtcDate() throws Exception {
        var add = SignedRequests.dnspod("sample-id", "sample-secret", "CreateRecord",
                new JsonObject().put("Domain", "example.org").put("SubDomain", "_acme-challenge.foo")
                        .put("RecordType", "TXT").put("RecordLine", "默认").put("Value", "a-B_C"), TIME).build();
        var delete = SignedRequests.dnspod("sample-id", "sample-secret", "DeleteRecord",
                new JsonObject().put("Domain", "example.org").put("RecordId", 5_623_456_789L), TIME).build();
        assertEquals("1741132739", header(add, "X-TC-Timestamp"));
        String prefix = "TC3-HMAC-SHA256 Credential=sample-id/2025-03-04/dnspod/tc3_request, "
                + "SignedHeaders=content-type;host;x-tc-action, Signature=";
        assertTrue(header(add, "Authorization").equals(prefix + "decbbeedac87ffbec2a969130b56f187d93d51ccd4e2a0a395d9783910c7b33f"));
        assertTrue(header(delete, "Authorization").equals(prefix + "04e6c1410e0c0e8a9b2875fda25833280f114469c11c7597f0cb4a86c1218892"));
    }

    private static String header(HttpRequest request, String name) {
        return request.headers().firstValue(name).orElseThrow();
    }
}

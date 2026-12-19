package com.suhoan.overlight.cert.dns;

import com.sun.net.httpserver.HttpServer;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.naming.NameNotFoundException;
import javax.naming.directory.BasicAttribute;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(10)
class DnsProviderTest {
    private static final String NAME = "_acme-challenge.foo.example.org";
    private static final String KEY = "test-only-key";
    private static final String SECRET = "test-only-secret";
    private static final String ZONES = "https://api.cloudflare.com/client/v4/zones";
    private static final String RECORDS = ZONES + "/zone-id/dns_records";
    private static final String ZONE_REPLY = """
            {"success":true,"result":[{"name":"example.org","status":"active","id":"zone-id"}]}
            """;
    private static final long FIRST = 5_623_456_789L;
    private static final long SECOND = 5_623_456_790L;
    private final Queue<Reply> replies = new ConcurrentLinkedQueue<>();
    private final Queue<String> bodies = new ConcurrentLinkedQueue<>();
    private final List<Call> calls = new ArrayList<>();
    private HttpServer server;
    private HttpClient client;

    private record Reply(int status, String body) {}
    private record Call(HttpRequest request, String body) {
        String header(String name) { return request.headers().firstValue(name).orElseThrow(); }
    }

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), UTF_8));
                Reply reply = replies.poll();
                if (reply == null) reply = new Reply(500, "unexpected request");
                byte[] response = reply.body().getBytes(UTF_8);
                exchange.sendResponseHeaders(reply.status(), response.length);
                exchange.getResponseBody().write(response);
            }
        });
        server.start();
        client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();
    }

    @AfterEach
    void tearDown() {
        client.close();
        server.stop(0);
    }

    // 仅测试中将构建好的请求转到回环服务器，不解析也不连接生产主机。
    private HttpResponse<String> send(HttpRequest request) {
        assertEquals("https", request.uri().getScheme());
        assertTrue(request.timeout().isPresent());
        assertFalse(request.uri().toString().contains(SECRET));
        assertFalse(request.uri().toString().contains(KEY));
        var local = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + request.uri().getRawPath()
                + (request.uri().getRawQuery() == null ? "" : "?" + request.uri().getRawQuery()));
        var copy = HttpRequest.newBuilder(request, (name, value) -> true).uri(local).build();
        var response = client.sendAsync(copy, HttpResponse.BodyHandlers.ofString(UTF_8)).join();
        calls.add(new Call(request, bodies.remove()));
        return response;
    }

    private DnsProvider provider(String provider, TxtPropagation.Lookup lookup, Duration timeout) {
        return new DnsRecords(provider, provider.equals("cloudflare") ? null : KEY, SECRET, "Example.ORG.",
                this::send, new TxtPropagation(lookup, timeout, Duration.ofMillis(5)));
    }

    private void reply(String json) {
        replies.add(new Reply(200, json));
    }

    private void created(String provider, long id) {
        if (provider.equals("cloudflare")) reply(ZONE_REPLY);
        reply(switch (provider) {
            case "cloudflare" -> "{\"success\":true,\"result\":{\"id\":\"" + id + "\"}}";
            case "aliyun" -> "{\"RequestId\":\"added\",\"RecordId\":\"" + id + "\"}";
            case "dnspod" -> "{\"Response\":{\"RequestId\":\"added\",\"RecordId\":" + id + "}}";
            default -> throw new AssertionError();
        });
    }

    private void deleted(String provider, long id) {
        reply(switch (provider) {
            case "cloudflare" -> "{\"success\":true,\"result\":{\"id\":\"" + id + "\"}}";
            case "aliyun" -> "{\"RequestId\":\"deleted\",\"RecordId\":\"" + id + "\"}";
            case "dnspod" -> "{\"Response\":{\"RequestId\":\"deleted\"}}";
            default -> throw new AssertionError();
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"cloudflare", "aliyun", "dnspod"})
    void twoChallengesCoexistAndEachClosesOnlyItsOwnId(String provider) throws Exception {
        created(provider, FIRST);
        created(provider, SECOND);
        deleted(provider, FIRST);
        deleted(provider, SECOND);
        var queries = new AtomicInteger();
        var dns = provider(provider, name -> {
            assertEquals(NAME, name);
            return switch (queries.incrementAndGet()) {
                case 1 -> throw new NameNotFoundException();
                case 2 -> txt("existing", "first-extra", "fi", "rst");
                case 3 -> txt("existing", "\"fi\" \"rst\"");
                default -> txt("existing", "first", "second");
            };
        }, Duration.ofSeconds(2));
        var first = dns.present("_ACME-Challenge.foo.Example.ORG.", "first");
        assertEquals(3, queries.get());
        var second = dns.present(NAME, "second");
        assertEquals(4, queries.get());
        first.close();
        first.close();
        second.close();
        assertTrue(replies.isEmpty());
        assertEquals(provider.equals("cloudflare") ? 6 : 4, calls.size());
        var writes = calls.stream().filter(call -> !call.request.method().equals("GET")).toList();
        assertEquals(4, writes.size());
        assertCreate(provider, writes.get(0), "first");
        assertCreate(provider, writes.get(1), "second");
        assertDelete(provider, writes.get(2), FIRST);
        assertDelete(provider, writes.get(3), SECOND);
        if (provider.equals("cloudflare")) {
            for (var call : calls) {
                if (call.request.method().equals("GET")) {
                    assertEquals(ZONES + "?name=example.org&status=active", call.request.uri().toString());
                }
                assertTrue(call.header("Authorization").equals("Bearer " + SECRET));
            }
        } else if (provider.equals("aliyun")) {
            assertEquals(4, calls.stream().map(call -> call.header("x-acs-signature-nonce")).distinct().count());
        }
    }

    private static void assertCreate(String provider, Call call, String value) {
        assertEquals("POST", call.request.method());
        switch (provider) {
            case "cloudflare" -> {
                assertEquals(RECORDS, call.request.uri().toString());
                assertEquals(new JsonObject().put("type", "TXT").put("name", NAME).put("content", "\"" + value + "\"")
                        .put("ttl", 60), new JsonObject(call.body));
            }
            case "aliyun" -> {
                assertEquals("https://alidns.aliyuncs.com/?DomainName=example.org&RR=_acme-challenge.foo&Type=TXT&Value=" + value,
                        call.request.uri().toString());
                assertEquals("AddDomainRecord", call.header("x-acs-action"));
                assertEquals("2015-01-09", call.header("x-acs-version"));
                assertTrue(call.header("Authorization").startsWith("ACS3-HMAC-SHA256 Credential=" + KEY + ","));
                assertEquals("", call.body);
            }
            case "dnspod" -> {
                assertEquals("https://dnspod.tencentcloudapi.com/", call.request.uri().toString());
                assertEquals("CreateRecord", call.header("X-TC-Action"));
                assertEquals("2021-03-23", call.header("X-TC-Version"));
                assertEquals("application/json; charset=utf-8", call.header("Content-Type"));
                assertTrue(call.header("Authorization").startsWith("TC3-HMAC-SHA256 Credential=" + KEY + "/"));
                assertEquals(new JsonObject().put("Domain", "example.org").put("SubDomain", "_acme-challenge.foo")
                        .put("RecordType", "TXT").put("RecordLine", "默认").put("Value", value), new JsonObject(call.body));
            }
        }
    }

    private static void assertDelete(String provider, Call call, long id) {
        switch (provider) {
            case "cloudflare" -> {
                assertEquals("DELETE", call.request.method());
                assertEquals(RECORDS + "/" + id, call.request.uri().toString());
            }
            case "aliyun" -> {
                assertEquals("POST", call.request.method());
                assertEquals("DeleteDomainRecord", call.header("x-acs-action"));
                assertEquals("https://alidns.aliyuncs.com/?RecordId=" + id, call.request.uri().toString());
            }
            case "dnspod" -> {
                assertEquals("POST", call.request.method());
                assertEquals("DeleteRecord", call.header("X-TC-Action"));
                assertEquals("https://dnspod.tencentcloudapi.com/", call.request.uri().toString());
                assertEquals(new JsonObject().put("Domain", "example.org").put("RecordId", id), new JsonObject(call.body));
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"cloudflare", "aliyun", "dnspod"})
    void propagationTimeoutRemovesJustTheNewId(String provider) {
        created(provider, FIRST);
        deleted(provider, FIRST);
        var dns = provider(provider, name -> txt("unchanged", "first-suffix"), Duration.ofMillis(100));
        var failure = assertThrows(IOException.class, () -> dns.present(NAME, "first"));
        assertTrue(failure.getMessage().contains("超时"));
        assertEquals(0, failure.getSuppressed().length);
        assertEquals(provider.equals("cloudflare") ? 3 : 2, calls.size());
        assertDelete(provider, calls.getLast(), FIRST);
    }

    @ParameterizedTest
    @ValueSource(strings = {"cloudflare", "aliyun", "dnspod"})
    void duplicateErrorNeverOwnsAnExistingId(String provider) {
        if (provider.equals("cloudflare")) reply(ZONE_REPLY);
        reply(switch (provider) {
            case "cloudflare" -> "{\"success\":false,\"result\":{\"id\":\"old\"},\"errors\":[{\"message\":\"" + SECRET + "\"}]}";
            case "aliyun" -> "{\"Code\":\"DomainRecordDuplicate\",\"RecordId\":\"123\",\"Message\":\"" + KEY + "\"}";
            case "dnspod" -> """
                    {"Response":{"RequestId":"error","Error":{"Code":"InvalidParameter.DomainRecordExist"},"RecordId":123}}
                    """;
            default -> throw new AssertionError();
        });
        var dns = provider(provider, name -> fail("创建失败后不应等待 DNS"), Duration.ofSeconds(1));
        assertRedacted(assertThrows(IOException.class, () -> dns.present(NAME, "existing")));
        assertEquals(provider.equals("cloudflare") ? 2 : 1, calls.size());
    }

    @Test
    void invalidIdsAndHttpErrorsNeverTriggerDelete() {
        var dns = provider("dnspod", name -> fail(), Duration.ofSeconds(1));
        reply("{\"Response\":{\"RequestId\":\"id\",\"RecordId\":123.5}}");
        reply("{\"Response\":{\"RequestId\":\"id\"}}");
        replies.add(new Reply(403, SECRET));
        reply("malformed " + SECRET);
        for (int i = 0; i < 4; i++) {
            assertRedacted(assertThrows(IOException.class, () -> dns.present(NAME, "first")));
        }
        assertEquals(4, calls.size());
        for (Call call : calls) assertEquals("CreateRecord", call.header("X-TC-Action"));
    }

    @Test
    void cleanupFailureIsRedactedAndDoesNotHideWaitFailure() {
        created("aliyun", FIRST);
        replies.add(new Reply(502, SECRET));
        var dns = provider("aliyun", name -> { throw new IllegalStateException("Authorization " + KEY + SECRET); },
                Duration.ofSeconds(1));
        var failure = assertThrows(IOException.class, () -> dns.present(NAME, "first"));
        assertEquals(1, failure.getSuppressed().length);
        assertRedacted(failure);
        assertDelete("aliyun", calls.getLast(), FIRST);
    }

    @Test
    void stalledLookupCannotHoldUpCleanup() throws Exception {
        created("aliyun", FIRST);
        deleted("aliyun", FIRST);
        var stopped = new CountDownLatch(1);
        var dns = provider("aliyun", name -> {
            try {
                Thread.sleep(Duration.ofSeconds(30));
            } catch (InterruptedException interrupted) {
                stopped.countDown();
                Thread.currentThread().interrupt();
            }
            return null;
        }, Duration.ofMillis(250));
        var failure = assertThrows(IOException.class, () -> dns.present(NAME, "first"));
        assertTrue(failure.getMessage().contains("超时"));
        assertTrue(stopped.await(2, TimeUnit.SECONDS));
        assertDelete("aliyun", calls.getLast(), FIRST);
    }

    @Test
    void retryAfterFailedCloseUsesTheSameId() throws Exception {
        created("cloudflare", FIRST);
        replies.add(new Reply(503, SECRET));
        deleted("cloudflare", FIRST);
        var dns = provider("cloudflare", name -> txt("first"), Duration.ofSeconds(1));
        var handle = dns.present(NAME, "first");
        assertRedacted(assertThrows(IOException.class, handle::close));
        handle.close();
        handle.close();
        assertEquals(4, calls.size());
        assertDelete("cloudflare", calls.get(2), FIRST);
        assertDelete("cloudflare", calls.get(3), FIRST);
    }

    @Test
    void interruptedWaitStillCleansUpAndPreservesInterrupt() throws Exception {
        created("dnspod", FIRST);
        deleted("dnspod", FIRST);
        var waiting = new CountDownLatch(1);
        var dns = provider("dnspod", name -> {
            waiting.countDown();
            return null;
        }, Duration.ofSeconds(30));
        var caught = new AtomicReference<Exception>();
        var worker = Thread.startVirtualThread(() -> {
            try {
                dns.present(NAME, "first");
            } catch (Exception failure) {
                if (Thread.currentThread().isInterrupted()) caught.set(failure);
            }
        });
        assertTrue(waiting.await(3, TimeUnit.SECONDS));
        worker.interrupt();
        assertTrue(worker.join(Duration.ofSeconds(3)));
        assertInstanceOf(InterruptedException.class, caught.get());
        assertEquals(0, caught.get().getSuppressed().length);
        assertDelete("dnspod", calls.getLast(), FIRST);
    }

    @Test
    void badInputsAndTransportExceptionsDoNotExposeCredentials() {
        assertRedacted(assertThrows(IllegalArgumentException.class,
                () -> DnsProvider.create("cloudflare", null, SECRET + "\r\nAuthorization", "example.org")));
        assertThrows(IllegalArgumentException.class, () -> DnsProvider.create("aliyun", null, SECRET, "example.org"));
        assertThrows(IllegalArgumentException.class, () -> DnsProvider.create("https://invalid.test", KEY, SECRET, "example.org"));
        assertThrows(IllegalArgumentException.class, () -> DnsProvider.create("dnspod", KEY, SECRET, "example.org?host=x"));
        var dns = provider("cloudflare", name -> fail(), Duration.ofSeconds(1));
        assertThrows(IllegalArgumentException.class, () -> dns.present("_acme-challenge.notexample.org", "first"));
        assertThrows(IllegalArgumentException.class, () -> dns.present("dns://other.example.org", "first"));
        assertThrows(IllegalArgumentException.class, () -> dns.present(NAME, "bad\nvalue"));
        assertTrue(calls.isEmpty());
        var broken = new DnsRecords("aliyun", KEY, SECRET, "example.org", request -> {
            throw new IOException("Authorization " + request.headers() + SECRET);
        }, new TxtPropagation(name -> fail(), Duration.ofSeconds(1), Duration.ZERO));
        assertRedacted(assertThrows(IOException.class, () -> broken.present(NAME, "first")));
    }

    private static BasicAttribute txt(String... values) {
        var answer = new BasicAttribute("TXT");
        for (String value : values) answer.add(value);
        return answer;
    }

    private static void assertRedacted(Throwable failure) {
        var output = new StringWriter();
        failure.printStackTrace(new PrintWriter(output));
        for (String sensitive : List.of(KEY, SECRET, "Authorization", "Signature=", "Bearer ")) {
            assertFalse(output.toString().contains(sensitive));
        }
    }
}

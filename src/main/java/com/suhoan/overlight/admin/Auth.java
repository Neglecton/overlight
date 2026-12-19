package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.store.Store;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;

final class Auth {
    private static final int ITERATIONS = 600_000;
    private static final long WINDOW = 60_000L;
    private final Store store;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Integer> failures = new HashMap<>();
    private final Map<String, Session> sessions = new LinkedHashMap<>();
    private JsonObject credentials;
    private String setupCode;
    private long windowStart;
    private int attempts;

    private record Session(String csrf, long lastSeen) {}
    record Login(String token, JsonObject response) {}

    Auth(Store store, Clock clock) {
        this.store = store;
        this.clock = clock;
        credentials = store.get("admin", "credentials");
        if (credentials == null) {
            String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            var code = new StringBuilder(12);
            for (int i = 0; i < 12; i++) code.append(alphabet.charAt(random.nextInt(alphabet.length())));
            setupCode = code.toString();
        }
    }

    synchronized String setupCode() {
        return setupCode;
    }

    synchronized Login login(String address, JsonObject input, boolean setup) {
        if (setup != (credentials == null)) {
            throw new Problem(409, setup ? "管理员已经设置，请刷新后登录。" : "请先设置管理员密码。");
        }
        limit(address);
        String password = password(input, "password");
        if (setup) {
            String supplied = input.getString("code", "").trim().toUpperCase(Locale.ROOT);
            if (!equal(setupCode, supplied)) throw new Problem(401, "初始化码不正确，请检查当前启动窗口中的码。");
            update(password);
            setupCode = null;
        } else if (!verify(password)) {
            throw new Problem(401, "密码不正确，请重试。");
        }
        failures.remove(address);
        attempts--;
        String token = token();
        var session = new Session(token(), clock.millis());
        if (sessions.size() >= 32) sessions.remove(sessions.keySet().iterator().next());
        sessions.put(token, session);
        return new Login(token, json(session));
    }

    private void limit(String address) {
        long now = clock.millis();
        if (now - windowStart >= WINDOW) {
            failures.clear();
            attempts = 0;
            windowStart = now;
        }
        if (attempts >= 40 || failures.getOrDefault(address, 0) >= 6) {
            throw new Problem(429, "尝试次数过多，请在一分钟后再试。");
        }
        failures.merge(address, 1, Integer::sum);
        attempts++;
    }

    synchronized void changePassword(String address, JsonObject input) {
        limit(address);
        if (!verify(password(input, "currentPassword"))) throw new Problem(400, "当前密码不正确。");
        update(password(input, "password"));
        sessions.clear();
        failures.remove(address);
        attempts--;
    }

    private void update(String password) {
        if (password.length() < 10 || password.isBlank()) throw new Problem(400, "请设置至少 10 位、不能全为空格的密码。");
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        var encoder = Base64.getEncoder();
        JsonObject value = new JsonObject().put("salt", encoder.encodeToString(salt)).put("iterations", ITERATIONS)
                .put("hash", encoder.encodeToString(hash(password, salt, ITERATIONS)));
        store.put("admin", "credentials", value);
        credentials = value;
    }

    private static String password(JsonObject input, String key) {
        String password = input.getString(key, "");
        if (password.isEmpty() || password.length() > 128) throw new Problem(400, "请填写密码，最多允许 128 位。");
        return password;
    }

    private boolean verify(String password) {
        var decoder = Base64.getDecoder();
        byte[] salt = decoder.decode(credentials.getString("salt"));
        byte[] actual = hash(password, salt, credentials.getInteger("iterations"));
        return MessageDigest.isEqual(decoder.decode(credentials.getString("hash")), actual);
    }

    private static byte[] hash(String password, byte[] salt, int iterations) {
        var spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("无法使用密码散列算法。", e);
        } finally {
            spec.clearPassword();
        }
    }

    synchronized JsonObject session(String token, int minutes, boolean required, boolean write, String csrf) {
        long now = clock.millis();
        sessions.values().removeIf(session -> now - session.lastSeen() >= minutes * 60_000L);
        Session session = sessions.get(token);
        if (session == null) {
            if (required) throw new Problem(401, "登录已过期，请重新登录。");
        } else if (!equal(session.csrf(), csrf)) {
            // Cookie 不隔离同一主机的不同端口。单凭 Cookie 不得读取配置或取回校验值。
            if (required) throw new Problem(403, "页面已过期，请重新登录。");
            return json(null);
        } else if (write) {
            // 仪表盘轮询不能让无人使用的页面永久续期。
            sessions.put(token, new Session(session.csrf(), now));
        }
        return json(session);
    }

    synchronized void logout(String token) {
        sessions.remove(token);
    }

    private JsonObject json(Session session) {
        return new JsonObject().put("initialized", credentials != null).put("authenticated", session != null)
                .put("csrf", session == null ? "" : session.csrf());
    }

    private String token() {
        byte[] data = new byte[32];
        random.nextBytes(data);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private static boolean equal(String a, String b) {
        return b != null && MessageDigest.isEqual(a.getBytes(UTF_8), b.getBytes(UTF_8));
    }
}

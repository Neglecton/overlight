package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.store.Store;

public record Settings(String host, int port, int sessionMinutes) {
    public Settings {
        if (!"127.0.0.1".equals(host) && !"0.0.0.0".equals(host)) {
            throw new IllegalArgumentException("请选择仅本机或所有网卡。");
        }
        if (port < 1 || port > 65535) throw new IllegalArgumentException("管理端口应为 1 到 65535。");
        if (sessionMinutes < 5 || sessionMinutes > 10080) throw new IllegalArgumentException("会话时长应为 5 到 10080 分钟。");
    }

    public static Settings load(Store store) {
        JsonObject value = store.get("admin", "settings");
        return value == null ? new Settings("127.0.0.1", 8088, 120) : parse(value);
    }

    static Settings parse(JsonObject value) {
        if (!(value.getValue("port") instanceof Integer port) || !(value.getValue("sessionMinutes") instanceof Integer minutes)) {
            throw new IllegalArgumentException("请填写整数端口和会话时长。");
        }
        return new Settings(value.getString("host"), port, minutes);
    }

    JsonObject json() {
        return new JsonObject().put("host", host).put("port", port).put("sessionMinutes", sessionMinutes);
    }
}

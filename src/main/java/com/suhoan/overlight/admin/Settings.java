package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.store.Store;

import java.net.IDN;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

public record Settings(String host, int port, int sessionMinutes, List<String> allowedDomains) {
    public Settings {
        if (!"127.0.0.1".equals(host) && !"0.0.0.0".equals(host)) {
            throw new IllegalArgumentException("请选择仅本机或所有网卡。");
        }
        if (port < 1 || port > 65535) throw new IllegalArgumentException("管理端口应为 1 到 65535。");
        if (sessionMinutes < 5 || sessionMinutes > 10080) throw new IllegalArgumentException("会话时长应为 5 到 10080 分钟。");
        allowedDomains = List.copyOf(allowedDomains);
    }

    public static Settings load(Store store) {
        JsonObject value = store.get("admin", "settings");
        return value == null ? new Settings("127.0.0.1", 8088, 120, List.of()) : parse(value, List.of());
    }

    static Settings parse(JsonObject value, List<String> previousDomains) {
        if (!(value.getValue("port") instanceof Integer port) || !(value.getValue("sessionMinutes") instanceof Integer minutes)) {
            throw new IllegalArgumentException("请填写整数端口和会话时长。");
        }
        // 旧版设置没有域名字段。只有显式提交空数组才清空已保存的名单。
        var domains = value.containsKey("allowedDomains") ? domains(value.getValue("allowedDomains")) : previousDomains;
        return new Settings(value.getString("host"), port, minutes, domains);
    }

    private static List<String> domains(Object input) {
        if (!(input instanceof JsonArray values) || values.size() > 32) {
            throw new IllegalArgumentException("请填写管理域名列表，最多允许 32 个域名。");
        }
        var names = new LinkedHashSet<String>();
        for (Object item : values) {
            if (!(item instanceof String name)) throw new IllegalArgumentException("管理域名应为文本。");
            try {
                String ascii = IDN.toASCII(name.strip(), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
                if (ascii.endsWith(".")) ascii = ascii.substring(0, ascii.length() - 1);
                // 浏览器会尝试把末段为十进制或十六进制数字的名称解析为 IPv4 地址。
                String last = ascii.substring(ascii.lastIndexOf('.') + 1);
                if (ascii.isEmpty() || ascii.length() > 253 || ascii.equals("localhost") || last.matches("[0-9]+|0x[0-9a-f]*")) {
                    throw new IllegalArgumentException();
                }
                names.add(ascii);
            } catch (IllegalArgumentException invalid) {
                throw new IllegalArgumentException("请填写管理域名，不要填写 IP、协议、端口或通配符。");
            }
        }
        return List.copyOf(names);
    }

    JsonObject json() {
        return new JsonObject().put("host", host).put("port", port).put("sessionMinutes", sessionMinutes)
                .put("allowedDomains", new JsonArray(allowedDomains));
    }
}

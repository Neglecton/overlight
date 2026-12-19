package com.suhoan.overlight.proxy;

import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.Endpoints;

import java.net.IDN;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.HashSet;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

/** 只在管理线程解析外部配置，转发时直接使用规范化后的值。 */
record Rule(String id, String name, Binding binding, String domain, String path, Target target,
            String certId, boolean enabled, int timeout) {
    private static final Pattern DIGITS = Pattern.compile("[0-9]+");
    private static final Pattern IP_NUMBER = Pattern.compile("[0-9.]+");

    record Binding(String protocol, String bind, int port) {
        boolean web() {
            return protocol.equals("HTTP") || protocol.equals("HTTPS");
        }

        boolean secure() {
            return protocol.equals("HTTPS");
        }

        boolean udp() {
            return protocol.equals("UDP");
        }

        boolean any() {
            return bind.equals("0.0.0.0") || bind.equals("0:0:0:0:0:0:0:0");
        }

        boolean overlaps(Binding other) {
            return port == other.port && udp() == other.udp() && (bind.equals(other.bind) || any() || other.any());
        }

        boolean httpOn(int number) {
            return protocol.equals("HTTP") && port == number;
        }
    }

    record Target(String host, int port, boolean ssl, String text) {
        static Target parse(String protocol, String text) {
            boolean website = protocol.equals("HTTP") || protocol.equals("HTTPS");
            String message = website ? "网站目标应为 http://主机 或 https://主机:端口，不能包含路径、参数或账号。"
                    : "转发目标应为 主机:端口，IPv6 地址请写成 [地址]:端口。";
            String address = text;
            String scheme = "";
            if (website) {
                int index = text.indexOf("://");
                if (index < 0) throw new IllegalArgumentException(message);
                scheme = text.substring(0, index).toLowerCase(Locale.ROOT);
                if (!scheme.equals("http") && !scheme.equals("https")) throw new IllegalArgumentException(message);
                address = text.substring(index + 3);
            }
            boolean ssl = scheme.equals("https");
            int colon = address.indexOf(':', address.startsWith("[") ? address.indexOf(']') + 1 : 0);
            String hostname = colon < 0 ? address : address.substring(0, colon);
            int port = ssl ? 443 : 80;
            if (colon >= 0) {
                String value = address.substring(colon + 1);
                if (value.length() > 5 || !DIGITS.matcher(value).matches()) throw new IllegalArgumentException(message);
                port = Integer.parseInt(value);
                if (port < 1 || port > 65535) throw new IllegalArgumentException("目标端口应在 1 到 65535 之间。");
            } else if (!website) {
                throw new IllegalArgumentException(message);
            }
            String host;
            try {
                if (hostname.startsWith("[") && hostname.endsWith("]") && hostname.contains(":")) {
                    host = literal(hostname.substring(1, hostname.length() - 1)).getHostAddress();
                } else {
                    if (hostname.contains(":")) throw new IllegalArgumentException();
                    host = Rule.host(hostname);
                }
            } catch (IllegalArgumentException invalid) {
                throw new IllegalArgumentException(message);
            }
            if (!protocol.equals("UDP")) Endpoints.checkTarget(host, port);
            String authority = host.contains(":") ? "[" + host + "]" : host;
            return new Target(host, port, ssl, (website ? scheme + "://" : "") + authority + (colon < 0 ? "" : ":" + port));
        }
    }

    static Rule parse(String id, JsonObject json) {
        try {
            if (!UUID.fromString(id).toString().equalsIgnoreCase(id)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("规则编号无效，请重新选择规则。");
        }
        String protocol = protocol(json);
        String name = text(json, "name", "");
        if (name.isEmpty() || name.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("请填写有效的规则名称。");
        }
        InetAddress ip;
        try {
            ip = literal(text(json, "bind", "0.0.0.0"));
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("监听地址应为本机 IP 或 0.0.0.0。");
        }
        Binding binding = new Binding(protocol, ip.getHostAddress(), number(json, "port", 0, 65535, "监听端口"));
        String domain = binding.web() ? domain(text(json, "domain", "")) : "";
        String path = binding.web() ? text(json, "path", "/") : "/";
        if (!path.startsWith("/") || path.startsWith("//") || path.contains("?") || path.contains("#")
                || path.contains("\\") || path.chars().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c))) {
            throw new IllegalArgumentException("路径前缀应以 / 开头，不能包含空格、查询参数或片段。");
        }
        Object enabled = json.getValue("enabled", true);
        if (!(enabled instanceof Boolean flag)) throw new IllegalArgumentException("请选择是否启用此规则。");
        String certId = binding.secure() ? text(json, "certId", "") : "";
        Target target = Target.parse(protocol, text(json, "target", ""));
        return new Rule(id, name, binding, domain, path, target, certId, flag, timeout(json, protocol));
    }

    static String protocol(JsonObject json) {
        return switch (text(json, "protocol", "")) {
            case "HTTP", "HTTPS", "TCP", "UDP" -> json.getString("protocol").strip();
            default -> throw new IllegalArgumentException("协议应为 HTTP、HTTPS、TCP 或 UDP。");
        };
    }

    static int timeout(JsonObject json, String protocol) {
        return number(json, "timeout", protocol.equals("UDP") ? 120 : 60, 86400, "超时秒数");
    }

    static String text(JsonObject json, String key, String fallback) {
        Object value = json == null ? null : json.getValue(key);
        if (value == null) return fallback;
        if (value instanceof String string) return string.strip();
        throw new IllegalArgumentException("规则字段格式不正确，请检查输入内容。");
    }

    private static int number(JsonObject json, String key, int fallback, int max, String label) {
        Object value = json.getValue(key, fallback);
        if (value instanceof Number n && n.doubleValue() == n.intValue() && n.intValue() > 0 && n.intValue() <= max) {
            return n.intValue();
        }
        throw new IllegalArgumentException(label + "应为 1 到 " + max + " 之间的整数。");
    }

    private static InetAddress literal(String value) {
        if (value.contains("%") || value.startsWith("[")) throw new IllegalArgumentException();
        return InetAddress.ofLiteral(value);
    }

    static String host(String name) {
        if (name.contains(":")) return literal(name).getHostAddress();
        String ascii = IDN.toASCII(name, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        if (ascii.endsWith(".")) ascii = ascii.substring(0, ascii.length() - 1);
        if (ascii.isEmpty() || ascii.length() > 253) throw new IllegalArgumentException();
        return IP_NUMBER.matcher(ascii).matches() ? literal(ascii).getHostAddress() : ascii;
    }

    static String domain(String name) {
        if (name.isEmpty()) return "";
        try {
            if (!name.startsWith("*.")) return host(name);
            String suffix = host(name.substring(2));
            if (suffix.contains(".") && !IP_NUMBER.matcher(suffix).matches() && suffix.length() <= 251) {
                return "*." + suffix;
            }
        } catch (IllegalArgumentException ignored) {
            // 统一报告域名格式错误，避免暴露底层解析信息。
        }
        throw new IllegalArgumentException("请填写单个域名或 *.example.com 形式的通配域名，匹配全部时请留空。");
    }

    static boolean local(InetAddress ip) {
        try {
            return ip.isAnyLocalAddress() || ip.isLoopbackAddress() || NetworkInterface.getByInetAddress(ip) != null;
        } catch (SocketException failure) {
            throw new IllegalStateException("读取本机网络地址失败，请检查网卡状态。");
        }
    }

    void checkListener(Collection<Rule> active) {
        if (!local(literal(binding.bind))) throw new IllegalArgumentException("监听地址不属于本机，请选择本机 IP。");
        // 只跟踪能命中本机监听端口的目标。检查多条规则互相转发时排除被本次替换的旧版本。
        var pending = new ArrayDeque<Rule>();
        var visited = new HashSet<String>();
        pending.add(this);
        while (!pending.isEmpty()) {
            Rule from = pending.removeFirst();
            if (!visited.add(from.id)) continue;
            int port = from.target.port;
            if (port != binding.port && active.stream().noneMatch(r -> r.binding.port == port)) continue;
            try {
                for (InetAddress address : InetAddress.getAllByName(from.target.host)) {
                    if (!local(address)) continue;
                    if (receives(from, address)) throw new IllegalArgumentException("目标会造成循环转发，请更换目标地址或端口。");
                    for (Rule rule : active) {
                        if (!rule.id.equals(id) && rule.receives(from, address)) pending.add(rule);
                    }
                }
            } catch (java.net.UnknownHostException ignored) {
                // 配置时目标可能尚未上线，连通性由“测试连接”单独检查。
            }
        }
    }

    private boolean receives(Rule from, InetAddress address) {
        if (binding.port != from.target.port || binding.udp() != from.binding.udp()) return false;
        if (!address.isAnyLocalAddress() && !binding.any() && !address.getHostAddress().equals(binding.bind)) return false;
        if (this == from || !binding.web() || !from.binding.web()) return true;
        if (binding.secure() != from.target.ssl || !(path.startsWith(from.path) || from.path.startsWith(path))) return false;
        String host = from.target.host;
        int dot = host.indexOf('.');
        return domain.isEmpty() || domain.equals(host) || dot > 0 && domain.equals("*" + host.substring(dot));
    }

    JsonObject json() {
        return new JsonObject().put("id", id).put("name", name).put("protocol", binding.protocol)
                .put("bind", binding.bind).put("port", binding.port).put("domain", domain).put("path", path)
                .put("target", target.text).put("certId", certId).put("enabled", enabled).put("timeout", timeout);
    }
}

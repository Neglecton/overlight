package com.suhoan.overlight.proxy;

import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.Endpoints;

import java.net.IDN;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

/** 只在管理线程解析外部配置，转发时直接使用规范化后的值。 */
record Rule(String id, String name, Binding binding, String domain, String path, Target target,
            String certId, boolean enabled, int timeout, Redirect redirect) {
    private static final Pattern DIGITS = Pattern.compile("[0-9]+");
    private static final Pattern IP_NUMBER = Pattern.compile("[0-9.]+");

    /** 重定向规则没有上游，target 与 redirect 必有一个为空。 */
    boolean redirecting() { return redirect != null; }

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
            Target target = address(protocol, text, message);
            if (!protocol.equals("UDP")) Endpoints.checkTarget(target.host, target.port);
            return target;
        }

        /** 规范化协议、主机和端口，不检查管理端口。 */
        private static Target address(String protocol, String text, String message) {
            boolean website = protocol.equals("HTTP") || protocol.equals("HTTPS");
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
            String authority = host.contains(":") ? "[" + host + "]" : host;
            return new Target(host, port, ssl, (website ? scheme + "://" : "") + authority + (colon < 0 ? "" : ":" + port));
        }
    }

    /** location 在管理线程规范化为纯 ASCII，事件循环只拼接请求路径并写回响应。 */
    record Redirect(int status, String location, boolean keepPath, Target origin) {
        private static final int LIMIT = 2048;
        // 响应头只接受 ASCII。字母、数字和这些字符原样保留，其余按 UTF-8 百分号编码。
        private static final String SAFE = "-._~!$&'()*+,;=:@/?#";
        private static final String HEX = "0123456789ABCDEF";

        static Redirect parse(JsonObject json) {
            Object status = json.getValue("redirectStatus", 301);
            if (!(status instanceof Number n) || n.doubleValue() != n.intValue()
                    || n.intValue() != 301 && n.intValue() != 302) {
                throw new IllegalArgumentException("重定向状态码应为 301 或 302。");
            }
            if (!(json.getValue("redirectKeepPath", false) instanceof Boolean keepPath)) {
                throw new IllegalArgumentException("请选择是否保留请求路径和查询参数。");
            }
            String text = Rule.text(json, "target", "");
            String message = "重定向地址应为完整的 http:// 或 https:// 地址，或以 / 开头的本站路径，不能包含空格或账号。";
            if (text.isEmpty() || text.length() > LIMIT || text.chars().anyMatch(
                    c -> Character.isWhitespace(c) || Character.isISOControl(c) || c == '\\')) {
                throw new IllegalArgumentException(message);
            }
            Target origin = null;
            String rest;
            int scheme = text.indexOf("://");
            if (scheme >= 0) {
                // 权限部分到第一个路径、查询或片段分隔符为止，其中不允许出现账号。
                int end = text.length();
                for (char stop : new char[]{'/', '?', '#'}) {
                    int index = text.indexOf(stop, scheme + 3);
                    if (index >= 0 && index < end) end = index;
                }
                if (text.substring(scheme + 3, end).contains("@")) throw new IllegalArgumentException(message);
                origin = Target.address("HTTPS", text.substring(0, end), message);
                rest = text.substring(end);
            } else if (text.startsWith("/") && !text.startsWith("//")) {
                rest = text;
            } else {
                throw new IllegalArgumentException(message);
            }
            if (keepPath && (origin == null || !rest.isEmpty() && !rest.equals("/"))) {
                throw new IllegalArgumentException("保留请求路径时，重定向地址只填协议、主机和可选端口，不能带路径。");
            }
            boolean bare = rest.isEmpty() || rest.equals("/");
            String location = origin == null ? encode(rest) : origin.text() + (bare ? "" : encode(rest));
            if (location.length() > LIMIT) throw new IllegalArgumentException(message);
            return new Redirect(n.intValue(), location, keepPath, origin);
        }

        private static String encode(String text) {
            StringBuilder result = new StringBuilder(text.length());
            for (int i = 0; i < text.length(); ) {
                int point = text.codePointAt(i);
                // 已编码的 %XX 保持不变，避免重复编码。
                boolean hex = point == '%' && i + 2 < text.length()
                        && Character.digit(text.charAt(i + 1), 16) >= 0 && Character.digit(text.charAt(i + 2), 16) >= 0;
                int width = hex ? 3 : Character.charCount(point);
                if (point < 0x80 && (hex || Character.isLetterOrDigit(point) || SAFE.indexOf(point) >= 0)) {
                    result.append(text, i, i + width);
                } else {
                    for (byte b : new String(Character.toChars(point)).getBytes(StandardCharsets.UTF_8)) {
                        int value = b & 0xff;
                        result.append('%').append(HEX.charAt(value >>> 4)).append(HEX.charAt(value & 15));
                    }
                }
                i += width;
            }
            return result.toString();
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
        // TCP、UDP 只能转发。
        String action = binding.web() ? text(json, "action", "forward") : "forward";
        Target target = action.equals("forward") ? Target.parse(protocol, text(json, "target", "")) : null;
        Redirect redirect = action.equals("redirect") ? Redirect.parse(json) : null;
        if (target == null && redirect == null) throw new IllegalArgumentException("目标类型应为转发或重定向。");
        return new Rule(id, name, binding, domain, path, target, certId, flag, timeout(json, protocol), redirect);
    }

    /** 测试连接只凭请求判断动作。TCP、UDP 不能重定向。 */
    static boolean redirecting(JsonObject json) {
        String protocol = protocol(json);
        return (protocol.equals("HTTP") || protocol.equals("HTTPS")) && text(json, "action", "forward").equals("redirect");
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
        // 重定向不从本机发起连接，不参与转发环路。但跳回自身入口会让客户端无限跳转。
        if (redirect != null) {
            checkRedirect(active);
            return;
        }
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
        // 重定向规则没有上游，不会成为转发的下一跳。
        if (redirect != null) return false;
        if (binding.port != from.target.port || binding.udp() != from.binding.udp()) return false;
        if (!address.isAnyLocalAddress() && !binding.any() && !address.getHostAddress().equals(binding.bind)) return false;
        if (this == from || !binding.web() || !from.binding.web()) return true;
        if (binding.secure() != from.target.ssl || !(path.startsWith(from.path) || from.path.startsWith(path))) return false;
        String host = from.target.host;
        int dot = host.indexOf('.');
        return domain.isEmpty() || domain.equals(host) || dot > 0 && domain.equals("*" + host.substring(dot));
    }

    // 只比较规则自己的域名和监听 IP。通配与留空的域名无法穷举客户端使用的主机名，
    // 前面有 CDN 回源或端口映射时，这里的判断也不成立。
    private void checkRedirect(Collection<Rule> active) {
        String host;
        Target to = redirect.origin;
        if (to == null) {
            host = domain.startsWith("*.") ? "wildcard" + domain.substring(1) : domain;
        } else {
            boolean name = domain.startsWith("*.") ? WebListener.wildcard(to.host).equals(domain)
                    : !domain.isEmpty() && domain.equals(to.host)
                    || domain.isEmpty() && !binding.any() && to.host.equals(binding.bind);
            if (!name || to.ssl != binding.secure() || to.port != binding.port) return;
            host = domain.startsWith("*.") ? to.host : domain;
        }
        // 固定地址：跳转后的路径仍由本规则响应即成环。保留路径时请求路径不变，同一主机上必然再次
        // 命中本规则；只有通配域名可能被目标主机上的精确域名规则接管。
        // 绝对地址以 origin 开头，其后才是路径；本站路径本身就是路径。
        String target = to == null ? redirect.location : redirect.location.substring(to.text.length());
        boolean loop = redirect.keepPath ? to == null || !domain.startsWith("*.") || route(active, to.host, path) == this
                : route(active, host, target.isEmpty() ? "/" : target.split("[?#]", 2)[0]) == this;
        if (loop) {
            throw new IllegalArgumentException("重定向地址与本规则入口相同，会造成循环重定向，请更换地址、协议或端口。");
        }
    }

    /** 与 WebListener.Table.lookup 的次序一致：精确域名、一级通配、默认域名，再取最长路径前缀。 */
    private Rule route(Collection<Rule> active, String host, String path) {
        for (String name : List.of(host, WebListener.wildcard(host), "")) {
            Rule best = domain.equals(name) && path.startsWith(this.path) ? this : null;
            for (Rule rule : active) {
                // 同一编号的旧版本由本次提交的新规则取代。
                if (rule.id.equals(id) || !rule.binding.equals(binding) || !rule.domain.equals(name) || !path.startsWith(rule.path)) continue;
                if (best == null || rule.path.length() > best.path.length()) best = rule;
            }
            if (best != null) return best;
        }
        return null;
    }

    JsonObject json() {
        // 始终输出目标类型的三个字段，旧记录和旧版页面的缺省值由此确定。
        return new JsonObject().put("id", id).put("name", name).put("protocol", binding.protocol)
                .put("bind", binding.bind).put("port", binding.port).put("domain", domain).put("path", path)
                .put("target", redirect == null ? target.text : redirect.location).put("certId", certId)
                .put("enabled", enabled).put("timeout", timeout).put("action", redirect == null ? "forward" : "redirect")
                .put("redirectStatus", redirect == null ? 301 : redirect.status).put("redirectKeepPath", redirect != null && redirect.keepPath);
    }
}

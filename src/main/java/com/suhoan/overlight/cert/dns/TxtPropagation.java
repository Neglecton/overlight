package com.suhoan.overlight.cert.dns;

import javax.naming.Context;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.InitialDirContext;
import java.io.IOException;
import java.time.Duration;
import java.util.Hashtable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

record TxtPropagation(Lookup lookup, Duration timeout, Duration interval) {
    // 同名验证可能命中上一次的缓存。阿里云等服务默认 TTL 为 600 秒。
    static final TxtPropagation SYSTEM = new TxtPropagation(TxtPropagation::query,
            Duration.ofMinutes(12), Duration.ofSeconds(5));

    @FunctionalInterface
    interface Lookup {
        Attribute txt(String fqdn) throws NamingException;
    }

    void await(String fqdn, String value) throws IOException, InterruptedException {
        // JNDI 的超时按服务器和重试次数累计，单独给整个等待过程设置上限。
        var task = new FutureTask<>(() -> {
            long start = System.nanoTime();
            while (System.nanoTime() - start < timeout.toNanos()) {
                try {
                    Attribute records = lookup.txt(fqdn);
                    if (records != null) {
                        for (int i = 0; i < records.size(); i++) {
                            if (records.get(i) instanceof String txt && value.equals(join(txt))) return true;
                        }
                    }
                } catch (NamingException ignored) {
                    // 新记录传播期间可能暂时不存在，或解析器暂时不可用。
                }
                Thread.sleep(interval);
            }
            return false;
        });
        Thread.startVirtualThread(task);
        try {
            if (task.get(timeout.toNanos(), TimeUnit.NANOSECONDS)) return;
        } catch (TimeoutException ignored) {
            // 统一报告超时，不输出解析器的响应。
        } catch (ExecutionException ignored) {
            throw new IOException("无法查询 DNS TXT 记录。");
        } finally {
            task.cancel(true);
        }
        throw new IOException("等待 DNS TXT 记录生效超时。");
    }

    private static Attribute query(String fqdn) throws NamingException {
        var env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
        env.put(Context.PROVIDER_URL, "dns:");
        env.put("com.sun.jndi.dns.timeout.initial", "2000");
        env.put("com.sun.jndi.dns.timeout.retries", "1");
        var context = new InitialDirContext(env);
        try {
            return context.getAttributes(fqdn + ".", new String[]{"TXT"}).get("TXT");
        } finally {
            context.close();
        }
    }

    // JNDI 用空格分隔一条 TXT 的多个字符串，含空格或转义符的字符串会加引号。
    private static String join(String txt) {
        var value = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < txt.length(); i++) {
            char ch = txt.charAt(i);
            if (ch == '"') quoted = !quoted;
            else if (ch == '\\' && i + 1 < txt.length()) value.append(txt.charAt(++i));
            else if (ch != ' ' || quoted) value.append(ch);
        }
        return value.toString();
    }
}

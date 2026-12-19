package com.suhoan.overlight.cert.dns;

/** 为 DNS-01 验证临时发布一条 TXT 记录。 */
public interface DnsProvider {
    static DnsProvider create(String provider, String key, String secret, String zone) {
        return new DnsRecords(provider, key, secret, zone);
    }

    /** 等待指定的值可见。验证结束后，调用方须关闭返回的句柄。 */
    AutoCloseable present(String fqdn, String value) throws Exception;
}

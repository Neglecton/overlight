package com.suhoan.overlight;

/** 在路由管理器的变更锁内校验引用并提交证书，避免两个模块各自维护端口或引用表。 */
public interface CertificateHooks {
    AutoCloseable publish(String domain, String token, String response);
    void install(TlsMaterial material, Runnable commit);
    void remove(String id, Runnable commit);
}

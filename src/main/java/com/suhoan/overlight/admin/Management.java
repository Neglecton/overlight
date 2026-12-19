package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import com.suhoan.overlight.cert.CertificateService;
import com.suhoan.overlight.proxy.ProxyManager;

public record Management(ProxyManager proxy, CertificateService certificates, Events events) implements AdminServer.Operations {
    @Override public JsonObject state() {
        return new JsonObject().put("rules", new JsonArray(proxy.list())).put("certificates", new JsonArray(certificates.list()));
    }

    @Override public void execute(String path, JsonObject input) {
        switch (path) {
            case "/api/rules/save" -> {
                JsonObject rule = proxy.save(input);
                events.accept("已保存规则“" + rule.getString("name") + "”。");
            }
            case "/api/rules/delete" -> {
                proxy.delete(id(input));
                events.accept("已删除代理规则。");
            }
            case "/api/rules/test" -> proxy.test(input);
            case "/api/certs/save" -> {
                if (!"upload".equals(input.getString("mode")) && !Boolean.TRUE.equals(input.getValue("agree"))) {
                    throw new Problem(400, "自动申请前，请阅读并同意 Let's Encrypt 服务条款。");
                }
                certificates.save(input);
                events.accept("已保存证书设置。");
            }
            case "/api/certs/renew" -> certificates.renew(id(input));
            case "/api/certs/delete" -> {
                certificates.delete(id(input));
                events.accept("已删除证书。");
            }
            default -> throw new Problem(404, "未知管理接口。");
        }
    }

    private static String id(JsonObject input) {
        String id = input.getString("id", "");
        if (id.isBlank()) throw new Problem(400, "请先选择要操作的项目。");
        return id;
    }
}

package com.suhoan.overlight.admin;

import io.vertx.core.json.JsonObject;

import java.util.ArrayDeque;
import java.util.List;
import java.util.function.Consumer;

/** 只保留本次运行最近的管理与故障事件，避免把请求和敏感字段写入访问日志。 */
public final class Events implements Consumer<String> {
    private final ArrayDeque<JsonObject> events = new ArrayDeque<>();

    @Override public synchronized void accept(String event) {
        String message = event.substring(0, Math.min(event.length(), 400)).replaceAll("[\\p{Cntrl}]", " ");
        if (events.size() == 200) events.removeLast();
        events.addFirst(new JsonObject().put("time", System.currentTimeMillis()).put("message", message));
    }

    synchronized List<JsonObject> recent() {
        return List.copyOf(events);
    }
}

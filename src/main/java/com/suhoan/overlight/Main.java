package com.suhoan.overlight;

import io.vertx.core.Vertx;
import com.suhoan.overlight.admin.AdminServer;
import com.suhoan.overlight.admin.Events;
import com.suhoan.overlight.admin.Management;
import com.suhoan.overlight.admin.Settings;
import com.suhoan.overlight.cert.CertificateService;
import com.suhoan.overlight.proxy.ProxyManager;
import com.suhoan.overlight.store.Store;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public final class Main {
    private Main() {}

    public static String version() {
        String version = Main.class.getPackage().getImplementationVersion();
        return version == null ? "dev" : version;
    }

    public static void main(String[] args) {
        try {
            Options options = Options.parse(args);
            run(options);
        } catch (IllegalArgumentException invalid) {
            System.err.println(invalid.getMessage());
            System.exit(64);
        } catch (Exception failure) {
            System.err.println("启动失败。" + failure.getMessage());
            if (failure.getCause() != null) System.err.println("原因类型为 " + failure.getCause().getClass().getSimpleName());
            System.exit(78);
        }
    }

    private static void run(Options options) throws Exception {
        System.setProperty("sun.net.httpserver.maxReqTime", "45");
        System.setProperty("sun.net.httpserver.maxRspTime", "60");
        System.setProperty("jdk.httpserver.maxConnections", "128");
        CountDownLatch stop = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            stop.countDown();
            try {
                finished.await(14, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "overlight-stop"));
        if (Boolean.getBoolean("overlight.supervised")) {
            Thread.startVirtualThread(() -> {
                try {
                    System.in.read();
                } catch (IOException ignored) {
                    // 管道被关闭时，父进程已退出或正在停止服务。
                } finally {
                    stop.countDown();
                }
            });
        }
        var events = new Events();
        try (Store store = new Store(options.directory())) {
            Settings settings = Settings.load(store);
            Vertx vertx = Vertx.vertx();
            try (ProxyManager proxy = new ProxyManager(vertx, store, events);
                 CertificateService certificates = new CertificateService(store, proxy, events);
                 AdminServer admin = new AdminServer(store, settings, options.host(), options.port(), events)) {
                certificates.restore();
                proxy.restore();
                certificates.start();
                admin.start(new Management(proxy, certificates, events));
                System.out.println("Overlight " + version() + "  管理服务监听  " + admin.listenAddress());
                System.out.println("数据目录  " + options.directory());
                if (admin.networkAccess()) {
                    System.out.println("管理页请使用服务器 IP 和对外端口访问，Docker 部署请使用宿主机映射的端口。");
                    System.err.println("管理页正通过明文 HTTP 监听全部网卡，请仅允许可信设备访问。");
                } else {
                    System.out.println("本机管理页  " + admin.url());
                }
                if (admin.setupCode() != null) System.out.println("首次设置管理员密码，请输入一次性初始化码  " + admin.setupCode());
                System.out.println("按 Ctrl+C 正常停止。");
                if (options.open()) browse(admin.url());
                stop.await();
            } finally {
                vertx.close().toCompletionStage().toCompletableFuture().get(8, TimeUnit.SECONDS);
            }
        } finally {
            finished.countDown();
        }
    }

    private static void browse(String url) {
        try {
            if (Desktop.isDesktopSupported()) Desktop.getDesktop().browse(URI.create(url));
        } catch (IOException | RuntimeException ignored) {
            System.out.println("请在浏览器中打开 " + url);
        }
    }
}

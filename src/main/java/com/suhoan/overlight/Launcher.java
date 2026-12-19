package com.suhoan.overlight;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** 父进程不持有数据库或业务端口，工作 JVM 崩溃后可以重新启动。 */
public final class Launcher {
    private volatile boolean stopping;
    private volatile Process worker;

    public static void main(String[] args) throws Exception {
        var arguments = Arrays.asList(args);
        if (arguments.contains("-h") || arguments.contains("--help")) {
            System.out.print("""
                    Overlight 反向代理工具（Java 27）

                    从源码构建    mvn clean verify  （在含 pom.xml 的目录中运行，生成 target/overlight.jar）
                    启动          java -jar overlight.jar [选项]
                    示例          java -jar overlight.jar --port 0 --open

                    首次启动后，在浏览器打开控制台显示的地址，输入一次性初始化码设置管理员密码。
                    管理页默认地址为 http://127.0.0.1:8088/ 。按 Ctrl+C 停止。

                      --data <目录>     数据目录，默认使用当前工作目录下的 data
                      --host <地址>     管理监听地址，可选 127.0.0.1 或 0.0.0.0（所有网卡，明文 HTTP）
                                       监听所有网卡时可用服务器 IP 访问，域名须先在后台设置中添加。
                                       仅向可信设备开放管理端口。命令行地址和端口优先于保存的设置。
                      --port <端口>     管理端口为 1 到 65535，填 0 自动分配
                      --open            启动后打开浏览器
                      --no-open         不打开浏览器（默认）
                      --no-watch        关闭内置进程监护，供外部服务管理器使用
                      -h, --help        显示帮助并退出

                    Linux 系统服务（systemd）
                      java -jar overlight.jar service install --dry-run    预览服务配置，不写入文件
                      sudo java -jar overlight.jar service install          安装、启动并设置开机自启
                      sudo java -jar overlight.jar service uninstall        停止并卸载，保留服务数据
                      sudo journalctl -u overlight -n 25 --no-pager         查看管理地址和初始化码
                    服务数据保存在 /var/lib/overlight，独立于手动启动时的 data 目录。
                    """);
            return;
        }
        if (!arguments.isEmpty() && arguments.getFirst().equals("service")) {
            try {
                SystemdService.execute(arguments.subList(1, arguments.size()));
            } catch (IllegalArgumentException invalid) {
                System.err.println(invalid.getMessage());
                System.exit(64);
            } catch (IOException failure) {
                System.err.println("系统服务操作失败。" + failure.getMessage());
                System.exit(78);
            }
            return;
        }
        if (arguments.contains("--no-watch")) {
            Main.main(args);
        } else {
            int result = new Launcher().supervise(args);
            if (result != 0) System.exit(result);
        }
    }

    private int supervise(String[] args) throws IOException, InterruptedException {
        Runtime.getRuntime().addShutdownHook(new Thread(this::shutdown, "overlight-supervisor-stop"));
        int failures = 0;
        boolean restart = false;
        while (!stopping) {
            long started = System.nanoTime();
            Process child = start(args, restart);
            if (child == null) break;
            System.out.println("Overlight worker PID=" + child.pid());
            int status = child.waitFor();
            if (stopping || status == 0 || status == 64 || status == 78) return status;
            if (System.nanoTime() - started > TimeUnit.MINUTES.toNanos(2)) failures = 0;
            int seconds = Math.min(60, 1 << Math.min(6, failures++));
            System.err.println("工作进程异常退出（" + status + "），将在 " + seconds + " 秒后重启。请检查可用内存和 JVM 错误日志。");
            restart = true;
            Thread.sleep(seconds * 1000L);
        }
        return 0;
    }

    private synchronized Process start(String[] args, boolean restart) throws IOException {
        if (stopping) return null;
        var command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "--enable-native-access=ALL-UNNAMED", "-XX:+ExitOnOutOfMemoryError", "-Doverlight.supervised=true"));
        String classPath = System.getProperty("java.class.path");
        if (!classPath.contains(File.pathSeparator) && Files.isRegularFile(Path.of(classPath))) {
            // 单包启动要再次经过嵌套 JAR 加载器，子进程不再创建监护进程。
            command.addAll(List.of("-jar", classPath, "--no-watch"));
        } else {
            command.addAll(List.of("-cp", classPath, Main.class.getName()));
        }
        command.addAll(Arrays.asList(args));
        if (restart) command.add("--no-open");
        worker = new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.INHERIT)
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        return worker;
    }

    private synchronized void shutdown() {
        stopping = true;
        if (worker == null || !worker.isAlive()) return;
        try {
            // 关闭管道让工作进程有机会停掉监听器并刷盘，Windows 上直接 destroy 不会执行关闭钩子。
            worker.getOutputStream().close();
            if (!worker.waitFor(15, TimeUnit.SECONDS)) worker.destroyForcibly();
        } catch (IOException | InterruptedException e) {
            worker.destroy();
        }
    }
}

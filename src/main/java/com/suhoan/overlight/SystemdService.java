package com.suhoan.overlight;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** 只有显式的 service 命令会操作系统服务。 */
final class SystemdService {
    private static final String NAME = "overlight.service";
    private static final String MARKER = "# Managed by Overlight";
    private static final String JAR = "/usr/local/lib/overlight.jar";
    private final Path jar;
    private final Path unit;
    private final Systemctl systemctl;

    interface Systemctl {
        void run(String... args) throws IOException, InterruptedException;
    }

    SystemdService(Path root, Systemctl systemctl) {
        this.jar = root.resolve(JAR.substring(1));
        this.unit = root.resolve("etc/systemd/system").resolve(NAME);
        this.systemctl = systemctl;
    }

    static void execute(List<String> args) throws IOException, InterruptedException {
        boolean linux = System.getProperty("os.name").equals("Linux");
        String java = linux ? Path.of(System.getProperty("java.home"), "bin", "java").toString() : "java";
        if (args.equals(List.of("install", "--dry-run"))) {
            System.out.print(configuration(java));
            return;
        }
        if (!args.equals(List.of("install")) && !args.equals(List.of("uninstall"))) {
            throw new IllegalArgumentException("请使用 service install 或 service uninstall，运行 java -jar overlight.jar -h 查看帮助。");
        }
        if (!linux || !Files.isDirectory(Path.of("/run/systemd/system"))) {
            throw new IOException("需要运行 systemd 的 Linux 系统。可用 service install --dry-run 预览配置。");
        }
        if (!Files.getAttribute(Path.of("/proc/self"), "unix:uid").equals(0)) {
            throw new IOException("需要管理员权限，请使用 sudo 运行此命令。");
        }
        Path ctl = Files.isExecutable(Path.of("/usr/bin/systemctl")) ? Path.of("/usr/bin/systemctl") : Path.of("/bin/systemctl");
        if (!Files.isExecutable(ctl)) throw new IOException("找不到 systemctl，请检查 systemd 安装。");
        var service = new SystemdService(Path.of("/"), command -> {
            var builder = new ProcessBuilder(ctl.toString());
            builder.command().addAll(List.of(command));
            int status = builder.inheritIO().start().waitFor();
            if (status != 0) throw new IOException("systemctl " + String.join(" ", command) + " 执行失败，退出码为 " + status + "。");
        });
        if (args.getFirst().equals("install")) {
            Path source = Path.of(System.getProperty("java.class.path"));
            if (!Files.isRegularFile(source)) throw new IOException("请用 java -jar overlight.jar service install 安装。");
            service.install(source, java);
            System.out.println("已安装并启用 overlight.service，数据目录为 /var/lib/overlight。");
            System.out.println("运行 sudo journalctl -u overlight -n 25 --no-pager 查看管理地址和首次初始化码。");
        } else {
            service.uninstall();
            System.out.println("已卸载 overlight.service，保留 /var/lib/overlight 下的数据。");
        }
    }

    private static String configuration(String java) {
        if (java.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException("Java 路径不能包含控制字符。");
        String executable = java.replace("\\", "\\\\").replace("\"", "\\\"").replace("%", "%%");
        return """
                %s
                [Unit]
                Description=Overlight
                After=network-online.target
                Wants=network-online.target
                StartLimitIntervalSec=300
                StartLimitBurst=10

                [Service]
                Type=exec
                DynamicUser=yes
                User=overlight
                StateDirectory=overlight
                StateDirectoryMode=0700
                WorkingDirectory=/var/lib/overlight
                ExecStart="%s" -XX:+ExitOnOutOfMemoryError -jar %s --no-watch --data /var/lib/overlight
                Restart=on-failure
                RestartPreventExitStatus=64 78
                RestartSec=5
                AmbientCapabilities=CAP_NET_BIND_SERVICE
                CapabilityBoundingSet=CAP_NET_BIND_SERVICE
                NoNewPrivileges=yes
                PrivateTmp=yes
                UMask=0077

                [Install]
                WantedBy=multi-user.target
                """.formatted(MARKER, executable, JAR);
    }

    void install(Path source, String java) throws IOException, InterruptedException {
        String config = configuration(java);
        if (Files.exists(unit, NOFOLLOW_LINKS) || Files.exists(jar, NOFOLLOW_LINKS)) {
            throw new IOException("服务文件或程序已存在，未覆盖。升级前请先备份数据并卸载原服务。");
        }
        Files.createDirectories(jar.getParent());
        try (var input = Files.newInputStream(source)) {
            installFile(jar, input);
        }
        try {
            installFile(unit, new ByteArrayInputStream(config.getBytes(UTF_8)));
        } catch (IOException failure) {
            Files.deleteIfExists(jar);
            throw failure;
        }
        boolean loaded = false;
        try {
            systemctl.run("daemon-reload");
            loaded = true;
            systemctl.run("enable", "--now", NAME);
        } catch (IOException | InterruptedException failure) {
            try {
                if (loaded) systemctl.run("disable", "--now", NAME);
                removeFiles();
            } catch (IOException | InterruptedException cleanup) {
                failure.addSuppressed(cleanup);
                System.err.println("自动清理未完成，请检查 overlight.service 的状态。");
            }
            throw failure;
        }
    }

    private static void installFile(Path target, InputStream content) throws IOException {
        // 在目标目录写完后再移动。服务用户只需读取权限，不继承下载文件的权限。
        Path temp = Files.createTempFile(target.getParent(), ".overlight-", ".tmp");
        try {
            try (var output = Files.newOutputStream(temp)) {
                content.transferTo(output);
            }
            if (target.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-r--r--"));
            }
            Files.move(temp, target);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    void uninstall() throws IOException, InterruptedException {
        if (!Files.isRegularFile(unit, NOFOLLOW_LINKS) || !Files.readString(unit).startsWith(MARKER + "\n")) {
            throw new IOException("未找到由 Overlight 安装的系统服务，未删除任何文件。");
        }
        systemctl.run("disable", "--now", NAME);
        removeFiles();
    }

    private void removeFiles() throws IOException, InterruptedException {
        Files.deleteIfExists(jar);
        Files.delete(unit);
        systemctl.run("daemon-reload");
    }
}

package com.suhoan.overlight;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SystemdServiceTest {
    @TempDir Path root;
    private final List<String> commands = new ArrayList<>();
    private SystemdService service;
    private Path source, jar, unit;

    @BeforeEach void prepare() throws Exception {
        source = Files.writeString(root.resolve("下载 文件.jar"), "application");
        jar = root.resolve("usr/local/lib/overlight.jar");
        unit = root.resolve("etc/systemd/system/overlight.service");
        Files.createDirectories(unit.getParent());
        service = new SystemdService(root, args -> commands.add(String.join(" ", args)));
    }

    @Test void installsAndUninstallsWithoutTouchingDataOrSource() throws Exception {
        Path data = Files.createDirectories(root.resolve("var/lib/overlight")).resolve("state");
        Files.writeString(data, "keep");
        service.install(source, "/opt/java 100%/bin/java");
        assertEquals(-1, Files.mismatch(source, jar));
        String config = Files.readString(unit);
        assertTrue(config.contains("ExecStart=\"/opt/java 100%%/bin/java\" -XX:+ExitOnOutOfMemoryError -jar "
                + "/usr/local/lib/overlight.jar --no-watch --data /var/lib/overlight"));
        for (String setting : List.of("DynamicUser=yes", "User=overlight", "StateDirectoryMode=0700", "Restart=on-failure",
                "RestartPreventExitStatus=64 78", "AmbientCapabilities=CAP_NET_BIND_SERVICE")) assertTrue(config.contains(setting));
        assertThrows(IOException.class, () -> service.install(source, "java"));
        service.uninstall();
        assertEquals(List.of("daemon-reload", "enable --now overlight.service", "disable --now overlight.service", "daemon-reload"), commands);
        assertFalse(Files.exists(unit));
        assertFalse(Files.exists(jar));
        assertEquals("keep", Files.readString(data));
        assertEquals("application", Files.readString(source));
    }

    @Test void leavesUnmanagedFilesAlone() throws Exception {
        Files.writeString(unit, "manually configured");
        assertThrows(IOException.class, () -> service.install(source, "java"));
        assertThrows(IOException.class, service::uninstall);
        assertEquals("manually configured", Files.readString(unit));
        assertFalse(Files.exists(jar));
        Files.delete(unit);
        Files.createDirectories(jar.getParent());
        Files.writeString(jar, "existing");
        assertThrows(IOException.class, () -> service.install(source, "java"));
        assertEquals("existing", Files.readString(jar));
        assertTrue(commands.isEmpty());
    }

    @Test void removesNewFilesWhenEnablingFails() {
        var failing = new SystemdService(root, args -> {
            commands.add(args[0]);
            if (args[0].equals("enable")) throw new IOException("启动失败");
        });
        assertThrows(IOException.class, () -> failing.install(source, "java"));
        assertEquals(List.of("daemon-reload", "enable", "disable", "daemon-reload"), commands);
        assertFalse(Files.exists(unit));
        assertFalse(Files.exists(jar));
        assertTrue(Files.exists(source));
    }

    @Test void preservesInstallationWhenStoppingFails() throws Exception {
        service.install(source, "java");
        var failing = new SystemdService(root, args -> { throw new IOException("停止失败"); });
        assertThrows(IOException.class, failing::uninstall);
        assertTrue(Files.exists(unit));
        assertTrue(Files.exists(jar));
    }
}

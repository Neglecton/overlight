package com.suhoan.overlight;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class DistributionIT {
    private static Path copyJar(Path directory) throws IOException {
        return Files.copy(Path.of(System.getProperty("overlight.jar")), directory.resolve("单包 启动.jar"));
    }

    @Test @Timeout(75) void standaloneJarRestoresRulesAfterWorkerExit(@TempDir Path directory) throws Exception {
        Path jar = copyJar(directory);
        var launcher = new ProcessBuilder(RecoveryTest.javaExecutable(), "-jar", jar.getFileName().toString());
        new RecoveryTest().verifyRecovery(directory, launcher.directory(directory.toFile()));
    }

    @Test @Timeout(60) void helpAndServiceCommandsDoNotStartTheProxy(@TempDir Path directory) throws Exception {
        Path jar = copyJar(directory);
        String help = invoke(jar, 0, "-h");
        assertEquals(help, invoke(jar, 0, "--help"));
        for (String item : List.of("mvn clean verify", "java -jar overlight.jar", "--data", "--host", "--port",
                "--open", "--no-open", "--no-watch", "service install", "service uninstall")) assertTrue(help.contains(item), item);
        assertEquals(help, invoke(jar, 0, "service", "install", "-h"));
        String preview = invoke(jar, 0, "service", "install", "--dry-run");
        assertTrue(preview.contains("[Service]") && preview.contains("--no-watch --data /var/lib/overlight"));
        assertTrue(invoke(jar, 64, "service", "install", "--unknown").contains("-h"));
        assertFalse(Files.exists(directory.resolve("data")));
    }

    private static String invoke(Path jar, int status, String... args) throws Exception {
        var command = new ProcessBuilder(RecoveryTest.javaExecutable(), "-jar", jar.getFileName().toString());
        command.command().addAll(List.of(args));
        var process = command.directory(jar.getParent().toFile()).redirectErrorStream(true).start();
        try {
            assertTrue(process.waitFor(10, TimeUnit.SECONDS));
            String output = new String(process.getInputStream().readAllBytes(), Charset.forName(System.getProperty("native.encoding", "UTF-8")));
            assertEquals(status, process.exitValue(), output);
            assertFalse(output.contains("worker PID="));
            return output;
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}

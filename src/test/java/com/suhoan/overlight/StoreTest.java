package com.suhoan.overlight;

import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.suhoan.overlight.store.Store;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class StoreTest {
    @Test void persistsEncryptedValuesAndDoesNotReplaceMissingKey(@TempDir Path directory) throws Exception {
        String secret = "local-temporary-test-value";
        var value = new JsonObject().put("key", secret).put("label", "主站");
        try (Store store = new Store(directory)) {
            store.put("sites", "one", value);
            store.put("sites", "two", new JsonObject());
            assertEquals(2, store.list("sites").size());
            store.delete("sites", "two");
        }
        var data = Files.readAllBytes(directory.resolve("overlight.mv.db"));
        assertFalse(new String(data, StandardCharsets.ISO_8859_1).contains(secret));
        try (Store store = new Store(directory)) {
            assertEquals(value, store.get("sites", "one"));
            assertNull(store.get("sites", "two"));
            assertEquals(1, store.list("sites").size());
        }
        Path key = directory.resolve("master.key");
        Files.move(key, directory.resolve("backup.key"));
        assertThrows(IllegalStateException.class, () -> new Store(directory));
        assertFalse(Files.exists(key));
    }

    @Test void matchesOnlyCertificateNames() throws Exception {
        var material = TestCertificates.create("test", "*.example.org", "localhost", "127.0.0.1");
        assertTrue(material.valid());
        assertTrue(material.matches("a.example.org"));
        assertTrue(material.matches("*.example.org"));
        assertFalse(material.matches("example.org"));
        assertFalse(material.matches("a.b.example.org"));
        assertTrue(material.matches("127.0.0.1"));
        assertFalse(material.matches("127.0.0.2"));
        assertFalse(material.toString().contains("PRIVATE KEY"));
    }
}

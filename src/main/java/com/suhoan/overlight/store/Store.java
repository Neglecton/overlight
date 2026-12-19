package com.suhoan.overlight.store;

import io.vertx.core.json.JsonObject;
import org.h2.tools.RunScript;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

import static java.nio.charset.StandardCharsets.UTF_8;

/** 所有写操作都在管理线程完成。每次替换一条完整配置，由 H2 的单语句事务提交。 */
public final class Store implements AutoCloseable {
    private static final int SCHEMA = 1;
    private static final int IV_LENGTH = 12;
    private final SecureRandom random = new SecureRandom();
    private final SecretKeySpec key;
    private final Connection connection;

    public Store(Path directory) {
        try {
            Path dir = Files.createDirectories(directory).toRealPath();
            if (dir.toString().contains(";")) throw new IllegalArgumentException("数据目录名不能包含分号。");
            byte[] secret = masterKey(dir);
            key = new SecretKeySpec(secret, "AES");
            String password = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(secret));
            Arrays.fill(secret, (byte) 0);
            String url = "jdbc:h2:file:" + dir.resolve("overlight") + ";DB_CLOSE_ON_EXIT=FALSE;WRITE_DELAY=0;TRACE_LEVEL_FILE=0";
            connection = DriverManager.getConnection(url, "overlight", password);
            try {
                migrate();
            } catch (Exception e) {
                connection.close();
                throw e;
            }
        } catch (AccessDeniedException e) {
            throw new IllegalStateException("无法访问数据目录 " + directory + "。请检查目录和已有文件的读写权限，确认挂载可写。", e);
        } catch (IOException | GeneralSecurityException | SQLException e) {
            throw new IllegalStateException("无法打开 H2 数据库。请确认目录可写、未被占用，且 master.key 与数据库来自同一份备份。", e);
        }
    }

    private byte[] masterKey(Path dir) throws IOException {
        Path file = dir.resolve("master.key");
        if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.exists(dir.resolve("overlight.mv.db"))) {
                throw new IllegalStateException("已有数据库缺少 master.key，请从备份恢复原密钥。");
            }
            Path tmp = Files.createTempFile(dir, ".master-", ".tmp");
            try {
                var acl = Files.getFileAttributeView(tmp, AclFileAttributeView.class);
                if (acl != null) {
                    var user = dir.getFileSystem().getUserPrincipalLookupService()
                            .lookupPrincipalByName(System.getProperty("user.name"));
                    acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(user)
                            .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build()));
                } else {
                    Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
                }
                byte[] data = new byte[32];
                random.nextBytes(data);
                try (var channel = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
                    var buffer = ByteBuffer.wrap(data);
                    while (buffer.hasRemaining()) channel.write(buffer);
                    channel.force(true);
                } finally {
                    Arrays.fill(data, (byte) 0);
                }
                Files.move(tmp, file);
            } finally {
                Files.deleteIfExists(tmp);
            }
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) != 32) {
            throw new IllegalStateException("master.key 无效，请恢复原密钥。");
        }
        return Files.readAllBytes(file);
    }

    private void migrate() throws SQLException, IOException {
        try (var statement = connection.createStatement()) {
            statement.execute("CREATE TABLE IF NOT EXISTS schema_history (revision INT PRIMARY KEY)");
            int current;
            try (var row = statement.executeQuery("SELECT COALESCE(MAX(revision), 0) FROM schema_history")) {
                row.next();
                current = row.getInt(1);
            }
            if (current > SCHEMA) throw new IllegalStateException("数据库来自更新版本，请使用对应版本的 Overlight。");
            for (int version = current + 1; version <= SCHEMA; version++) {
                String path = String.format(java.util.Locale.ROOT, "/db/%03d.sql", version);
                try (var input = Objects.requireNonNull(Store.class.getResourceAsStream(path));
                     var reader = new InputStreamReader(input, UTF_8)) {
                    try (var result = RunScript.execute(connection, reader)) {
                        // 仅执行 DDL 时 H2 返回 null。
                    }
                }
                statement.executeUpdate("INSERT INTO schema_history VALUES (" + version + ")");
            }
        }
    }

    public synchronized void put(String kind, String id, JsonObject value) {
        try (var sql = connection.prepareStatement("MERGE INTO entries (kind, entry_id, payload) KEY(kind, entry_id) VALUES (?, ?, ?)")) {
            sql.setString(1, kind);
            sql.setString(2, id);
            sql.setBytes(3, encrypt(kind, id, value));
            sql.executeUpdate();
        } catch (SQLException | GeneralSecurityException e) {
            throw new IllegalStateException("未能保存配置，请检查磁盘空间和数据目录权限。", e);
        }
    }

    public synchronized JsonObject get(String kind, String id) {
        try (var sql = connection.prepareStatement("SELECT payload FROM entries WHERE kind = ? AND entry_id = ?")) {
            sql.setString(1, kind);
            sql.setString(2, id);
            try (var row = sql.executeQuery()) {
                return row.next() ? decrypt(kind, id, row.getBytes(1)) : null;
            }
        } catch (SQLException | GeneralSecurityException e) {
            throw new IllegalStateException("读取配置失败，请检查数据库与主密钥。", e);
        }
    }

    public synchronized List<JsonObject> list(String kind) {
        try (var sql = connection.prepareStatement("SELECT entry_id, payload FROM entries WHERE kind = ? ORDER BY entry_id")) {
            sql.setString(1, kind);
            List<JsonObject> result = new ArrayList<>();
            try (var rows = sql.executeQuery()) {
                while (rows.next()) result.add(decrypt(kind, rows.getString(1), rows.getBytes(2)));
            }
            return result;
        } catch (SQLException | GeneralSecurityException e) {
            throw new IllegalStateException("读取配置列表失败，请检查数据库与主密钥。", e);
        }
    }

    public synchronized void delete(String kind, String id) {
        try (var sql = connection.prepareStatement("DELETE FROM entries WHERE kind = ? AND entry_id = ?")) {
            sql.setString(1, kind);
            sql.setString(2, id);
            sql.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("无法删除配置，请检查数据目录。", e);
        }
    }

    private Cipher cipher(int mode, String kind, String id, byte[] iv) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD((kind + '\0' + id).getBytes(UTF_8));
        return cipher;
    }

    private byte[] encrypt(String kind, String id, JsonObject value) throws GeneralSecurityException {
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);
        byte[] payload = cipher(Cipher.ENCRYPT_MODE, kind, id, iv).doFinal(value.encode().getBytes(UTF_8));
        return ByteBuffer.allocate(iv.length + payload.length).put(iv).put(payload).array();
    }

    private JsonObject decrypt(String kind, String id, byte[] data) throws GeneralSecurityException {
        if (data.length < IV_LENGTH + 16) throw new GeneralSecurityException("配置长度无效");
        Cipher cipher = cipher(Cipher.DECRYPT_MODE, kind, id, Arrays.copyOf(data, IV_LENGTH));
        return new JsonObject(new String(cipher.doFinal(data, IV_LENGTH, data.length - IV_LENGTH), UTF_8));
    }

    @Override public synchronized void close() {
        try {
            connection.close();
        } catch (SQLException e) {
            throw new IllegalStateException("关闭数据库失败。", e);
        }
    }
}

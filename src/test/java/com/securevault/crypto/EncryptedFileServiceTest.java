package com.securevault.crypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.AEADBadTagException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

class EncryptedFileServiceTest {

    private final EncryptedFileService service = new EncryptedFileService();
    private final byte[] content = new byte[150_000];

    @TempDir
    Path dir;
    private Path source;
    private Path encrypted;
    private Path restoredDir;

    @BeforeEach
    void encryptSample() throws Exception {
        new Random(1).nextBytes(content);
        source = Files.write(dir.resolve("photo.jpg"), content);
        encrypted = dir.resolve("photo.jpg.enc");
        restoredDir = Files.createDirectory(dir.resolve("restored"));
        service.encryptFile(source, encrypted, "key".toCharArray());
    }

    @Test
    void roundTripRestoresNameAndContent() throws Exception {
        Path restored = service.decryptFile(encrypted, restoredDir, "key".toCharArray());
        assertEquals(restoredDir.resolve("photo.jpg"), restored);
        assertArrayEquals(content, Files.readAllBytes(restored));
    }

    @Test
    void wrongPassphraseLeavesNothingBehind() throws Exception {
        assertThrows(AEADBadTagException.class,
                () -> service.decryptFile(encrypted, restoredDir, "nope".toCharArray()));
        try (var files = Files.list(restoredDir)) {
            assertEquals(0, files.count());
        }
    }

    @Test
    void rejectsOtherFilesAndNeverOverwritesTheSource() throws Exception {
        assertThrows(IOException.class, () -> service.decryptFile(source, restoredDir, "key".toCharArray()));
        assertThrows(IOException.class, () -> service.encryptFile(source, source, "key".toCharArray()));
        assertArrayEquals(content, Files.readAllBytes(source));
    }
}

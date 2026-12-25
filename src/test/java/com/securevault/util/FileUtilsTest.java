package com.securevault.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

class FileUtilsTest {

    @TempDir
    Path dir;

    @Test
    void sanitizeFileNamePreventsPathTraversal() {
        assertEquals("passwd", FileUtils.sanitizeFileName("../../etc/passwd"));
        assertEquals("win.ini", FileUtils.sanitizeFileName("..\\..\\Windows\\win.ini"));
        assertEquals("report_v1.pdf", FileUtils.sanitizeFileName("report:v1.pdf"));
        assertEquals("received_file.bin", FileUtils.sanitizeFileName(".."));
    }

    @Test
    void sanitizeFileNameHandlesNamesWindowsCannotStore() {
        assertEquals("_NUL", FileUtils.sanitizeFileName("NUL"));
        assertEquals("_con.txt", FileUtils.sanitizeFileName("con.txt"));
        assertEquals("notes.txt", FileUtils.sanitizeFileName("notes.txt. ."));
        assertEquals("invoice_fdp.exe", FileUtils.sanitizeFileName("invoice\u202Efdp.exe"));

        String shortened = FileUtils.sanitizeFileName("x".repeat(400) + ".pdf");
        assertEquals(255, shortened.length());
        assertTrue(shortened.endsWith(".pdf"));
    }

    @Test
    void sanitizeFileNameIsIdempotent() {
        // Both sides sanitize, and the name is authenticated, so a second pass must change nothing
        for (String name : List.of("NUL", " a b .txt ", ". .x. .", "x".repeat(254) + ". y", "a".repeat(300) + "." + "b".repeat(20))) {
            String once = FileUtils.sanitizeFileName(name);
            assertEquals(once, FileUtils.sanitizeFileName(once));
        }
    }

    @Test
    void concurrentSavesOfTheSameNameKeepEveryFile() throws Exception {
        int count = 16;
        ExecutorService pool = Executors.newFixedThreadPool(count);
        CyclicBarrier barrier = new CyclicBarrier(count);
        List<Future<Path>> saves = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            Path temp = Files.writeString(FileUtils.createTempPartFile(dir), "" + i);
            saves.add(pool.submit(() -> {
                barrier.await();
                return FileUtils.promoteTempFile(temp, dir, "same.txt");
            }));
        }
        for (Future<Path> save : saves) {
            assertTrue(Files.exists(save.get()));
        }
        pool.shutdown();
        try (var files = Files.list(dir)) {
            assertEquals(count, files.count());
        }
    }
}

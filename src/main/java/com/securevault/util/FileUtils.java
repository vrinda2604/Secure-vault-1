package com.securevault.util;

import com.securevault.config.AppConfig;

import javax.crypto.AEADBadTagException;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.UUID;

/**
 * File system utilities for safe filename sanitization, atomic staging, cleanup, and formatting.
 */
public final class FileUtils {

    private static final int MAX_EXTENSION_LENGTH = 20;

    private FileUtils() {
    }

    /**
     * Strips directory paths and unsafe characters to prevent path traversal and OS filename issues.
     */
    public static String sanitizeFileName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            throw new IllegalArgumentException("Filename cannot be empty");
        }
        // Extract only the terminal filename component across Unix and Windows separators
        int lastForward = rawName.lastIndexOf('/');
        int lastBack = rawName.lastIndexOf('\\');
        int lastSep = Math.max(lastForward, lastBack);
        String baseName = lastSep >= 0 ? rawName.substring(lastSep + 1) : rawName;

        // Replace control characters, reserved OS characters, and the bidirectional overrides
        // that can disguise an extension ("exe.pdf" for a file that is really "fdp.exe")
        String cleaned = baseName
                .replaceAll("[\\x00-\\x1F\\x7F<>:\"/\\\\|?*\\u202A-\\u202E\\u2066-\\u2069]", "_");
        // Windows silently drops trailing dots and spaces
        cleaned = cleaned.replaceAll("[. ]+$", "").trim();
        if (cleaned.isEmpty()) {
            return "received_file.bin";
        }
        // Windows device names are reserved with or without an extension
        if (cleaned.matches("(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\\..*)?")) {
            cleaned = "_" + cleaned;
        }
        return withSuffix(cleaned, "");
    }

    /**
     * Inserts {@code suffix} before the extension, shortening the stem to respect the name limit.
     */
    private static String withSuffix(String name, String suffix) {
        int dot = name.lastIndexOf('.');
        boolean hasExtension = dot > 0 && name.length() - dot <= MAX_EXTENSION_LENGTH;
        String stem = hasExtension ? name.substring(0, dot) : name;
        String ext = hasExtension ? name.substring(dot) : "";
        int maxStem = AppConfig.MAX_FILENAME_LENGTH - suffix.length() - ext.length();
        if (stem.length() > maxStem) {
            stem = stem.substring(0, maxStem);
            if (ext.isEmpty() && suffix.isEmpty()) {
                stem = stem.replaceAll("[. ]+$", "");
            }
        }
        return stem + suffix + ext;
    }

    /**
     * Returns a unique temporary staging path inside the target directory. The original name is
     * deliberately not included, since a long one would push the temp name past the OS limit.
     */
    public static Path createTempPartFile(Path targetDir) throws IOException {
        Files.createDirectories(targetDir);
        return targetDir.resolve(".securevault-" + UUID.randomUUID() + ".part");
    }

    /**
     * Resolves a non-colliding destination path inside targetDir, adding (1), (2), ... if needed.
     */
    public static Path resolveUniqueDestination(Path targetDir, String safeFileName) throws IOException {
        Files.createDirectories(targetDir);
        Path candidate = targetDir.resolve(safeFileName);
        int counter = 1;
        while (Files.exists(candidate)) {
            candidate = targetDir.resolve(withSuffix(safeFileName, " (" + counter + ")"));
            counter++;
        }
        return candidate;
    }

    /**
     * Moves a verified temporary file to its final name, never replacing an existing file.
     * Synchronized so that concurrent transfers of the same filename each get their own name.
     */
    public static synchronized Path promoteTempFile(Path tempFile, Path targetDir, String rawFileName) throws IOException {
        String safeName = sanitizeFileName(rawFileName);
        while (true) {
            Path destination = resolveUniqueDestination(targetDir, safeName);
            try {
                return Files.move(tempFile, destination);
            } catch (FileAlreadyExistsException ex) {
                // Another program took the name between the check and the move; pick the next one
            }
        }
    }

    /**
     * Deletes a temporary or corrupted file without throwing if deletion fails.
     */
    public static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            if (Files.deleteIfExists(path)) {
                LoggerUtil.info("Cleaned up temporary/corrupted file: " + path.getFileName());
            }
        } catch (IOException ex) {
            LoggerUtil.warn("Failed to delete temporary file " + path + ": " + ex.getMessage());
        }
    }

    /**
     * Turns an I/O failure into a message a user can act on; many carry no message, or a cryptic one.
     */
    public static String describe(Throwable error) {
        if (error instanceof UnknownHostException) {
            return "Unknown host: " + error.getMessage();
        }
        if (error instanceof ConnectException) {
            return "Could not connect. Check the IP address and port, and that the receiver is started.";
        }
        if (error instanceof SocketTimeoutException) {
            return "The other device stopped responding";
        }
        if (error instanceof EOFException || error instanceof SocketException) {
            return "The connection was lost";
        }
        if (error instanceof AEADBadTagException) {
            return "Wrong passphrase, or the data was modified";
        }
        return error.getMessage() != null ? error.getMessage() : error.getClass().getSimpleName();
    }

    /**
     * Formats a byte count into a human-readable string (e.g., 5.24 MB).
     */
    public static String formatByteSize(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double value = bytes;
        String[] units = {"KB", "MB", "GB", "TB"};
        int unitIndex = -1;
        while (value >= 1024.0 && unitIndex < units.length - 1) {
            value /= 1024.0;
            unitIndex++;
        }
        return String.format(Locale.US, "%.2f %s", value, units[unitIndex]);
    }

    /**
     * Produces a compact hex dump of part of a file (useful for proving ciphertext entropy).
     */
    public static String hexPreview(Path file, long offset, int maxBytes) throws IOException {
        int limit = Math.max(1, maxBytes);
        byte[] buffer = new byte[limit];
        int read;
        try (InputStream in = Files.newInputStream(file)) {
            in.skipNBytes(offset);
            read = in.readNBytes(buffer, 0, limit);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < read; i++) {
            if (i > 0 && i % 16 == 0) {
                sb.append(System.lineSeparator());
            } else if (i > 0) {
                sb.append(' ');
            }
            sb.append(String.format("%02X", buffer[i]));
        }
        return sb.toString();
    }
}

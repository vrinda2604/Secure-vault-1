package com.securevault.config;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Properties;

/**
 * Central application configuration and cryptographic/protocol constants for SecureVault.
 */
public final class AppConfig {

    public static final String APP_NAME = "SecureVault";
    public static final String APP_VERSION = "1.0.0";

    /** Optional per-user override of the bundled application.properties. */
    public static final Path USER_CONFIG_FILE =
            Path.of(System.getProperty("user.home"), ".securevault", "application.properties");
    private static final Properties SETTINGS = loadSettings();

    // Networking & I/O
    public static final int MIN_PORT = 1024;
    public static final int MAX_PORT = 65535;
    public static final int DEFAULT_PORT = parsePort(SETTINGS.getProperty("server.port"), 9000);
    public static final int CHUNK_SIZE = 64 * 1024; // 64 KB streaming buffer
    public static final int SOCKET_CONNECT_TIMEOUT_MS = 10_000;
    public static final int SOCKET_READ_TIMEOUT_MS = 30_000;
    public static final int SERVER_THREAD_POOL_SIZE = 4;
    /** How long a connected peer may take to present its PIN before being dropped. */
    public static final int AUTH_TIMEOUT_MS = 10_000;
    /** How long the receiver's passphrase prompt stays open before the transfer is declined. */
    public static final int PASSPHRASE_PROMPT_TIMEOUT_MS = 120_000;
    /** How long the sender waits for the final result; must exceed the prompt timeout. */
    public static final int RESULT_TIMEOUT_MS = 300_000;
    /** Upper bound on discarding unread input so that a failure message reaches the sender. */
    public static final int REJECT_DRAIN_TIMEOUT_MS = 10_000;

    // Access control
    public static final int MAX_PIN_ATTEMPTS = 5;
    public static final long PIN_LOCKOUT_MS = 60_000L;

    // Cryptography
    public static final String CIPHER_ALGORITHM = "AES";
    public static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    public static final String KEY_DERIVATION_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String HASH_ALGORITHM = "SHA-256";
    public static final int AES_KEY_BITS = 256;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8; // 16 bytes
    public static final int GCM_IV_BYTES = 12;                // 96-bit nonce
    public static final int PBKDF2_SALT_BYTES = 16;           // 128-bit salt
    public static final int PBKDF2_ITERATIONS = 65_536;

    // Wire framing & validation bounds
    public static final int MAX_FILENAME_LENGTH = 255;
    public static final int MAX_PIN_LENGTH = 64;
    public static final byte AUTH_DENIED = 0x00;
    public static final byte AUTH_OK = 0x01;
    public static final byte TRANSFER_FAILED = 0x00;
    public static final byte TRANSFER_OK = 0x01;

    // Default directories
    public static final Path DEFAULT_DOWNLOAD_DIR =
            parseDirectory(SETTINGS.getProperty("download.dir"),
                    Path.of(System.getProperty("user.home"), "SecureVaultReceived"));
    public static final Path DEFAULT_LOG_DIR =
            Path.of(System.getProperty("user.home"), ".securevault", "logs");

    private AppConfig() {
        // Utility class
    }

    private static Properties loadSettings() {
        Properties settings = new Properties();
        try (InputStream in = AppConfig.class.getResourceAsStream("/application.properties")) {
            if (in != null) {
                settings.load(in);
            }
        } catch (IOException | IllegalArgumentException ignored) {
            // Built-in defaults apply
        }
        if (Files.isRegularFile(USER_CONFIG_FILE)) {
            try (Reader in = Files.newBufferedReader(USER_CONFIG_FILE, StandardCharsets.UTF_8)) {
                settings.load(in);
            } catch (IOException | IllegalArgumentException ex) {
                // LoggerUtil depends on this class, so report directly
                System.err.println("Ignoring unreadable " + USER_CONFIG_FILE + ": " + ex.getMessage());
            }
        }
        return settings;
    }

    static int parsePort(String value, int fallback) {
        try {
            int port = Integer.parseInt(value == null ? "" : value.trim());
            return port >= MIN_PORT && port <= MAX_PORT ? port : fallback;
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    static Path parseDirectory(String value, Path fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Path.of(value.trim().replace("${user.home}", System.getProperty("user.home")));
        } catch (InvalidPathException ex) {
            return fallback;
        }
    }
}

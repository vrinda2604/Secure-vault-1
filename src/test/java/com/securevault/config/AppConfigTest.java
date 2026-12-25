package com.securevault.config;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class AppConfigTest {

    @Test
    void invalidSettingsFallBackToDefaults() {
        assertEquals(9100, AppConfig.parsePort(" 9100 ", 9000));
        assertEquals(9000, AppConfig.parsePort("80", 9000));
        assertEquals(9000, AppConfig.parsePort("abc", 9000));
        assertEquals(9000, AppConfig.parsePort(null, 9000));

        Path fallback = Path.of("fallback");
        assertEquals(fallback, AppConfig.parseDirectory(" ", fallback));
        assertEquals(Path.of(System.getProperty("user.home"), "In"),
                AppConfig.parseDirectory("${user.home}/In", fallback));
    }
}

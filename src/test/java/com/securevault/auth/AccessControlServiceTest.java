package com.securevault.auth;

import com.securevault.config.AppConfig;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class AccessControlServiceTest {

    @Test
    void openAccessWhenPinIsBlank() {
        AccessControlService auth = new AccessControlService("");
        assertFalse(auth.isPinRequired());
        assertTrue(auth.authenticate("", "127.0.0.1"));
        assertTrue(auth.authenticate("anything", "127.0.0.1"));
    }

    @Test
    void pinValidationAllowsMatchAndBlocksMismatch() {
        AccessControlService auth = new AccessControlService("482910");
        assertTrue(auth.isPinRequired());

        assertFalse(auth.authenticate("000000", "192.168.1.50"));
        assertEquals(1, auth.getFailedAttempts());

        assertFalse(auth.authenticate(null, "192.168.1.50"));
        assertEquals(2, auth.getFailedAttempts());

        assertTrue(auth.authenticate("482910", "192.168.1.50"));
        assertEquals(0, auth.getFailedAttempts());
    }

    @Test
    void lockoutIsPerPeerAndExpires() {
        AtomicLong now = new AtomicLong();
        AccessControlService auth = new AccessControlService(now::get);
        auth.setExpectedPin("482910");
        for (int i = 0; i < AppConfig.MAX_PIN_ATTEMPTS; i++) {
            assertFalse(auth.isLockedOut("10.0.0.1"));
            assertFalse(auth.authenticate("000000", "10.0.0.1"));
        }
        assertTrue(auth.isLockedOut("10.0.0.1"));
        assertFalse(auth.authenticate("482910", "10.0.0.1"));
        assertTrue(auth.authenticate("482910", "10.0.0.2"));

        now.addAndGet(AppConfig.PIN_LOCKOUT_MS);
        assertTrue(auth.authenticate("482910", "10.0.0.1"));
    }
}

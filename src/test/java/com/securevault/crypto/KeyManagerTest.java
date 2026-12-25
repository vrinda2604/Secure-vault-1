package com.securevault.crypto;

import com.securevault.config.AppConfig;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class KeyManagerTest {

    private final KeyManager keyManager = new KeyManager();

    @Test
    void keyDerivationIsDeterministicForSamePassphraseAndSalt() throws GeneralSecurityException {
        byte[] salt = keyManager.generateSalt();
        byte[] iv = keyManager.generateIv();
        assertEquals(AppConfig.PBKDF2_SALT_BYTES, salt.length);
        assertEquals(AppConfig.GCM_IV_BYTES, iv.length);

        SecretKey k1 = keyManager.deriveKey("S3cur3V@ult!".toCharArray(), salt);
        SecretKey k2 = keyManager.deriveKey("S3cur3V@ult!".toCharArray(), salt);
        assertArrayEquals(k1.getEncoded(), k2.getEncoded());
        assertEquals(32, k1.getEncoded().length); // 256-bit AES key

        byte[] otherSalt = keyManager.generateSalt();
        SecretKey k3 = keyManager.deriveKey("S3cur3V@ult!".toCharArray(), otherSalt);
        assertFalse(Arrays.equals(k1.getEncoded(), k3.getEncoded()));
    }
}

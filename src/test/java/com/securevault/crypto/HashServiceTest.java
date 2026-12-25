package com.securevault.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class HashServiceTest {

    private final HashService hashService = new HashService();

    @Test
    void sha256MatchesStandardTestVector() {
        String digest = hashService.computeSha256("abc".getBytes(StandardCharsets.UTF_8));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest);
        assertTrue(hashService.verifySha256(digest, digest.toUpperCase()));
        assertFalse(hashService.verifySha256(digest, "0".repeat(64)));
    }

    @Test
    void singleChangedByteIsDetected() {
        byte[] data = new byte[100_000];
        String original = hashService.computeSha256(data);
        data[50_000] ^= 0x01;
        assertFalse(hashService.verifySha256(original, hashService.computeSha256(data)));
    }
}

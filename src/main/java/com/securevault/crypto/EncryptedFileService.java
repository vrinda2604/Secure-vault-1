package com.securevault.crypto;

import com.securevault.config.AppConfig;
import com.securevault.model.FileMetadata;
import com.securevault.network.TransferProtocol;
import com.securevault.util.FileUtils;

import javax.crypto.SecretKey;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Saves a file as an encrypted {@code .enc} container and restores it again.
 *
 * <p>Layout: {@code "SVLT"}, a version byte, the same metadata frame used on the wire, then the
 * same encrypted chunks. A {@code .enc} file is therefore what an eavesdropper would capture.</p>
 */
public final class EncryptedFileService {

    private static final byte[] MAGIC = "SVLT".getBytes(StandardCharsets.US_ASCII);
    private static final byte VERSION = 1;

    private final KeyManager keyManager = new KeyManager();
    private final HashService hashService = new HashService();
    private final AESCipherService cipherService = new AESCipherService();

    /**
     * Encrypts {@code source} into {@code target}, replacing {@code target} only once complete.
     *
     * @return the offset in {@code target} at which the ciphertext starts
     */
    public long encryptFile(Path source, Path target, char[] passphrase)
            throws IOException, GeneralSecurityException {
        if (Files.exists(target) && Files.isSameFile(source, target)) {
            throw new IOException("The encrypted copy cannot replace the original file");
        }
        long size = Files.size(source);
        byte[] salt = keyManager.generateSalt();
        SecretKey key = keyManager.deriveKey(passphrase, salt);
        FileMetadata metadata = new FileMetadata(
                FileUtils.sanitizeFileName(source.getFileName().toString()),
                size, salt, keyManager.generateIv(),
                hashService.computeSha256(source),
                cipherService.calculateEncryptedPayloadLength(size));

        Path temp = FileUtils.createTempPartFile(target.toAbsolutePath().getParent());
        try {
            long headerLength;
            try (InputStream in = Files.newInputStream(source);
                 DataOutputStream out = new DataOutputStream(
                         new BufferedOutputStream(Files.newOutputStream(temp), AppConfig.CHUNK_SIZE))) {
                out.write(MAGIC);
                out.writeByte(VERSION);
                TransferProtocol.writeMetadata(out, metadata);
                headerLength = out.size();
                cipherService.encryptStream(in, out, key, metadata.getIv(), size,
                        metadata.toAuthenticatedContext(), null);
            }
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            return headerLength;
        } finally {
            FileUtils.deleteQuietly(temp);
        }
    }

    /**
     * Decrypts and verifies a {@code .enc} file into {@code targetDir} under its original name.
     *
     * @return the restored file, which never replaces an existing one
     */
    public Path decryptFile(Path encryptedFile, Path targetDir, char[] passphrase)
            throws IOException, GeneralSecurityException {
        Path temp = FileUtils.createTempPartFile(targetDir);
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(Files.newInputStream(encryptedFile), AppConfig.CHUNK_SIZE))) {
            FileMetadata metadata = readHeader(in);
            SecretKey key = keyManager.deriveKey(passphrase, metadata.getSalt());
            try (OutputStream out = Files.newOutputStream(temp)) {
                cipherService.decryptStream(in, out, key, metadata.getIv(), metadata.getFileSize(),
                        metadata.getEncryptedPayloadLength(), metadata.toAuthenticatedContext(), null);
            }
            if (!hashService.verifySha256(metadata.getSha256Hash(), hashService.computeSha256(temp))) {
                throw new IOException("SHA-256 mismatch: the decrypted file was discarded");
            }
            return FileUtils.promoteTempFile(temp, targetDir, metadata.getFileName());
        } finally {
            FileUtils.deleteQuietly(temp);
        }
    }

    private static FileMetadata readHeader(DataInputStream in) throws IOException {
        try {
            byte[] magic = new byte[MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(MAGIC, magic) || in.readByte() != VERSION) {
                throw new IOException("Not a SecureVault .enc file, or made by an incompatible version");
            }
            return TransferProtocol.readMetadata(in);
        } catch (EOFException ex) {
            throw new IOException("The .enc file is incomplete", ex);
        }
    }
}

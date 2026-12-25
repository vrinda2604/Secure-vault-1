# SecureVault

Peer-to-peer encrypted file transfer over a LAN. Java 17, Swing, Maven; no runtime dependencies.
Every running copy can send, receive, or do both.

## Run it

Requires JDK 17+ and Maven.

```powershell
mvn package                              # runs all tests and builds the JAR
java -jar target/securevault-1.0.0.jar
```

## Send a file between two laptops

Both laptops must be on the same network and run the same version of SecureVault.

1. **Receiver:** open *Receive File*, press **Start Receiver**. Read the IP address, port and session PIN to the sender.
   If Windows Firewall asks, allow access on private networks.
2. **Sender:** open *Send File*, choose a file, enter that IP, port and PIN, and a passphrase agreed with the receiver.
   Press **Encrypt & Send File**.
3. **Receiver:** enter the same passphrase when prompted (within 2 minutes).
4. Both sides show **SHA-256 Verified**. The file is in `SecureVaultReceived` in the receiver's home folder.

To try it on one computer, send to `127.0.0.1`.

**Export .enc** saves an encrypted copy and shows its first bytes, to demonstrate what an eavesdropper sees.
**Decrypt .enc File** on the Receive tab restores it.

## Settings

Defaults are in `src/main/resources/application.properties`. To change them without rebuilding, copy that file to
`<home>/.securevault/application.properties` and edit it:

| Key | Default |
|---|---|
| `server.port` | `9000` |
| `download.dir` | `${user.home}/SecureVaultReceived` |

Logs are written to `<home>/.securevault/logs/`.

## Architecture

```mermaid
sequenceDiagram
    participant S as Sender (FileClient)
    participant R as Receiver (ClientHandler)
    S->>S: SHA-256 of file, random salt + IV, PBKDF2 key
    S->>R: Session PIN
    R-->>S: Accepted / denied
    S->>R: Name, size, salt, IV, SHA-256, encrypted length
    R->>R: Check disk space, prompt for passphrase, PBKDF2 key
    loop every 64 KB
        S->>R: AES-256-GCM chunk + tag
        R->>R: Authenticate, decrypt to temporary file
    end
    R->>R: SHA-256 of decrypted file, then rename into place
    R-->>S: Verified / reason for failure
```

| Package | Responsibility |
|---|---|
| `crypto` | Chunked AES-GCM, PBKDF2, SHA-256, `.enc` files |
| `auth` | Session PIN check and lockout |
| `network` | Server, client, wire protocol |
| `ui` | Swing window, Send and Receive panels |
| `model`, `config`, `util` | Metadata and status types, settings, file handling and logging |

## Security

- **Encryption:** `AES/GCM/NoPadding`, 256-bit key, 96-bit IV, 128-bit tag on each 64 KB chunk. The chunk number, a
  last-chunk flag and the file's name, size and hash are authenticated too, so none can be altered unnoticed.
- **Key derivation:** `PBKDF2WithHmacSHA256`, 16-byte random salt, 65,536 iterations.
- **Integrity:** GCM tags during decryption, then SHA-256 of the saved file.
- **Access control:** a random 6-digit PIN by default, compared in constant time. Five wrong attempts lock that
  address out for one minute.

### Known limitations

- The PIN, filename, size and SHA-256 are sent unencrypted. Someone capturing traffic can read them, but not the file.
  The PIN stops uninvited senders; the passphrase is what protects the content.
- Captured traffic can be used to guess the passphrase offline, so choose a long one. OWASP currently recommends
  600,000 PBKDF2 iterations; the project specification fixes 65,536.

## Tests

| ID | Scenario | Test |
|---|---|---|
| TC-01 | Standard transfer | `FileTransferTest.tc01…` |
| TC-02 | Wrong passphrase | `FileTransferTest.tc02…`, `AESCipherServiceTest.tc02…` |
| TC-03 | Wrong PIN | `FileTransferTest.tc03…` |
| TC-04 | Byte flipped in transit | `FileTransferTest.tc04…`, `AESCipherServiceTest.tc04…` |
| TC-05 | 500 MB file, with the heap capped at 128 MB | `FileTransferTest.tc05…`, `AESCipherServiceTest.tc05…` |
| TC-06 | Connection lost mid-transfer | `FileTransferTest.tc06…` |

TC-05 needs about 1 GB of free temporary disk space.

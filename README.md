# NovaCloud22 E2EE

Client-side end-to-end encryption modules for [NovaCloud22](https://novacloud22.dev). All cryptography runs in the browser using the Web Crypto API (`crypto.subtle`). The server only stores ciphertext, wrapped keys, and public KDF parameters.

- Website: https://novacloud22.dev
- Security Architecture: https://novacloud22.dev/architecture

## Key Hierarchy

```text
Vault Key (NovaCloud22-...)
  └─ PBKDF2-SHA256 (600,000 iterations, random 16-byte salt)
       └─ Key Encryption Key (KEK, AES-256-GCM, non-extractable)
            └─ wraps Master Key (random 256-bit AES-GCM key)
                 ├─ wraps per-file File Keys (AES-256-GCM)
                 ├─ wraps per-folder Folder Keys (AES-256-GCM)
                 ├─ wraps per-note Note Keys (AES-256-GCM)
                 ├─ wraps per-item Record Keys (AES-256-GCM)
                 └─ wraps RSA-OAEP 2048 & ECDSA P-256 private keys
```

### Public Share Links (`#k=` fragment)

When sharing a file or note via link, a random 256-bit `Share Key` wraps the `File Key` / `Note Key`. The raw `Share Key` is encoded as base64url and placed in the URL fragment (`#k=...`), which browsers do not send to the server in HTTP requests.

### File Container (`NCE2EE1`)

Files are encrypted in 4 MB chunks (`FILE_CHUNK_SIZE`) using `AES-256-GCM`:
- 32-byte header: magic (`NCE2EE1`), version (`1`), chunk size (`uint32`), 12-byte base nonce, total plaintext size (`uint64`)
- Per-chunk nonce: 8-byte base nonce prefix + 4-byte chunk index (`uint32`)
- Per-chunk AAD: chunk index (`uint32`) to prevent chunk reordering or truncation

## Modules

- `constants.js` — Cryptographic parameters (`AES-GCM` 256-bit, `PBKDF2-SHA256` 600k iterations, `NCE2EE1` header layout)
- `utils.js` — Web Crypto availability checks, random bytes, base64/base64url, UTF-8 helpers
- `kdf.js` — `deriveKEK` from the vault key
- `vault.js` — Vault creation, unlocking, vault-key rotation, RSA-OAEP keypair wrapping, and key fingerprints
- `fileCrypto.js` — Per-file AES-256-GCM chunked encryption/decryption, metadata encryption, and `#k=` share key helpers
- `shareKeyRecovery.js` — Owner-side wrapping and recovery of `#k=` share keys
- `blob.js` — Generic item-level record encryption
- `notes.js` — Encrypted notes and password-protected share key wrapping
- `folders.js` — Hierarchical folder key wrapping and encrypted folder names
- `manifest.js` — ECDSA P-256 signed file manifests

## Running Tests

Requires Node.js 20+ (built-in Web Crypto and `node:test`):

```bash
npm test
```

## License

AGPL-3.0 — see [LICENSE](./LICENSE).

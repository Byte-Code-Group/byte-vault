# Security Architecture & Threat Model

## Cryptographic Primitives

| Component | Algorithm / Standard | Details |
| --- | --- | --- |
| **Key Derivation (KDF)** | **Argon2id** (`v0x13`) | `m = 65536 KiB` (64 MiB), `t = 3` iterations, `p = 4` lanes, 32-byte random salt (`OsRng`). |
| **Keyfile Mixing** | **BLAKE3 + HKDF-SHA256** | Keyfile contents are hashed with BLAKE3 and combined with the Argon2id output via HKDF-SHA256 (`info = "byte-vault-master-key-v1"`). |
| **Authenticated Encryption** | **XChaCha20-Poly1305** | 256-bit key, fresh 192-bit random nonce (`OsRng`) on every save, 128-bit Poly1305 authentication tag. |
| **Header Authentication** | **AAD** | The entire 74-byte binary header (`BVLT` magic, version, flags, KDF params, salt, nonce) is passed as Associated Authenticated Data. |
| **2FA Authenticator** | **TOTP (RFC 6238)** | HMAC-SHA1 / SHA256 / SHA512, constant-time code verification (`subtle::ConstantTimeEq`). |
| **Recovery Codes** | **BLAKE3** | Domain-separated BLAKE3 hashes (`byte-vault-recovery-code-v1`) stored inside the encrypted vault; consumed on use. |
| **Memory Hygiene** | **`zeroize`** | Master keys, password inputs, and serialized plaintext buffers are wrapped in `Zeroizing` / `ZeroizeOnDrop`. |

## Keyfile vs. Vault TOTP 2FA

- **Cryptographic Keyfile ("Something you have")**: Mathematically required to derive the decryption key. Without the keyfile, the vault cannot be decrypted even if the master password is compromised.
- **Vault TOTP ("Something you have" app-level gate)**: Verified in constant time after decryption before the vault session is exposed to the user.

## File System & Operational Security

- Vault files and generated keyfiles are created with **`0600`** permissions on Unix (`rw-------`).
- Vault saves are **atomic**: written to a temporary file, flushed (`fsync`), and atomically renamed over the target file.
- Clipboard copies automatically clear after **20 seconds** (only if the clipboard still holds the copied secret).
- The TUI automatically locks and zeroizes the in-memory session after **5 minutes** of inactivity.

# 🔐 Byte Vault

**Byte Vault** is a fast, offline-first password manager and 2FA authenticator written in Rust, featuring a native **Desktop App** (**Tauri v2**), an interactive **Terminal UI (TUI)**, and a scriptable **CLI**.

Built with modern, audited cryptographic primitives (**Argon2id**, **XChaCha20-Poly1305**, **BLAKE3**, **HKDF-SHA256**, and **RFC 6238 TOTP**).

---

## ✨ Features

- **100% Offline & Local-First**: Zero cloud dependencies, zero telemetry. Your encrypted `.bvlt` vault lives on your machine with `0600` file permissions.
- **Military-Grade Encryption**:
  - **Argon2id** (`64 MiB`, `3` iterations, `4` lanes) for memory-hard master password derivation.
  - **XChaCha20-Poly1305** AEAD with a fresh random 192-bit nonce on every save and full header AAD authentication.
  - **Automatic Memory Zeroization** (`zeroize`) for master keys, passwords, and decrypted buffers.
- **Dual Two-Factor Authentication (2FA)**:
  1. **Vault Unlock 2FA**: Protect your vault with a **256-bit cryptographic Keyfile** (mixed via BLAKE3 + HKDF-SHA256) and/or **Vault TOTP** with one-time recovery codes and terminal QR code setup.
  2. **Built-in TOTP Authenticator**: Store `otpauth://` URIs or Base32 secrets per login and view live 6/8-digit codes with a real-time countdown bar.
- **Rich Credential Storage**: Title, Category (`Login`, `Email`, `Card`, `API Key`, `Note`, `Other`), Email, Username, Password, URL, TOTP, Tags, Notes, Favorites, and automatic **Password History** (last 10 passwords).
- **Secure Clipboard & Auto-Lock**: Copies secrets with automatic clipboard clearing after 20 seconds, and auto-locks the TUI after 5 minutes of inactivity.
- **CSPRNG Password Generator**: Configurable length, character classes, ambiguous character exclusion, and Shannon/pool entropy estimation.

---

## 🚀 Installation

### Desktop App (Tauri v2)

```bash
git clone https://github.com/Byte-Code-Group/byte-vault.git
cd byte-vault/src-tauri
cargo tauri build
```

### CLI / TUI Only

```bash
cargo install --path .
```

---

## 🖥️ Usage

### Desktop App (Default)

Launch **Byte Vault** directly from your system application menu, or run the built desktop binary.

### Interactive TUI (Terminal Mode)

```bash
byte-vault tui
```

#### TUI Keybindings

| Key | Action |
| --- | --- |
| `a` | Add new credential (`Ctrl+G` inside form generates a password) |
| `e` | Edit selected credential |
| `d` | Delete selected credential |
| `c` | Copy password to clipboard (auto-clears in 20s) |
| `t` | Copy live 2FA TOTP code to clipboard |
| `s` | Show / hide password |
| `f` | Toggle favorite (`★`) |
| `g` | Open password generator |
| `2` | Manage Vault-level 2FA |
| `/` | Focus search bar |
| `q` | Quit |

### CLI Commands

```bash
# Initialize a new vault (optionally with a cryptographic keyfile and TOTP 2FA)
byte-vault init --with-keyfile ~/.local/share/byte-vault/vault.key --with-2fa

# Add a login with auto-generated password
byte-vault add --title "GitHub" --email "dev@example.com" --username "myuser" --generate --url "https://github.com"

# List and search entries
byte-vault list --search github

# Get an entry and copy password or TOTP code
byte-vault get GitHub --copy
byte-vault totp GitHub --copy

# Generate a 24-character password without ambiguous characters
byte-vault gen --length 24 --exclude-ambiguous --copy

# Check or manage Vault 2FA
byte-vault 2fa status
byte-vault 2fa enable

# Change master password
byte-vault passwd
```

---

## 🛡️ Security

See [SECURITY.md](SECURITY.md) for full details on the cryptographic design, file format, and threat model.

---

## 📄 License

MIT License — [Byte Code Group](https://github.com/Byte-Code-Group)

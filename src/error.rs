use thiserror::Error;

/// Unified error type for Byte Vault operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("Invalid vault header: {0}")]
    InvalidHeader(String),

    #[error("Decryption failed: invalid master password, keyfile, or corrupted vault")]
    DecryptionFailed,

    #[error("This vault requires a keyfile in addition to the master password")]
    KeyfileRequired,

    #[error("Invalid keyfile: {0}")]
    KeyfileInvalid(String),

    #[error("Two-factor authentication code is required to unlock this vault")]
    TotpRequired,

    #[error("Invalid two-factor authentication or recovery code")]
    TotpInvalid,

    #[error("Invalid TOTP configuration or otpauth URI: {0}")]
    InvalidTotpUri(String),

    #[error("Entry not found: {0}")]
    EntryNotFound(String),

    #[error("Vault already exists at {0}")]
    VaultAlreadyExists(String),

    #[error("Vault not found at {0}. Run `byte-vault init` first.")]
    VaultNotFound(String),

    #[error("Clipboard error: {0}")]
    Clipboard(String),

    #[error("Operation cancelled by user")]
    Cancelled,
}

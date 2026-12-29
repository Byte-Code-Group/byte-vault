use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    decrypt_vault, derive_master_key, encrypt_vault, hash_recovery_code, KdfParams, VaultHeader,
};
use crate::error::VaultError;
use crate::totp::TotpConfig;

/// Returns the default vault file path (`~/.local/share/byte-vault/vault.bvlt`).
pub fn default_vault_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("byte-vault").join("vault.bvlt")
}

/// Entry category for organizing vault items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Category {
    #[default]
    Login,
    Email,
    Card,
    ApiKey,
    Note,
    Other,
}

impl Category {
    pub fn all() -> &'static [Category] {
        &[
            Category::Login,
            Category::Email,
            Category::Card,
            Category::ApiKey,
            Category::Note,
            Category::Other,
        ]
    }

    pub fn next(self) -> Self {
        match self {
            Self::Login => Self::Email,
            Self::Email => Self::Card,
            Self::Card => Self::ApiKey,
            Self::ApiKey => Self::Note,
            Self::Note => Self::Other,
            Self::Other => Self::Login,
        }
    }

    /// Name shown to people. `Display` is the stable identifier used by the UI and `FromStr`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::Email => "E-mail",
            Self::Card => "Cartão",
            Self::ApiKey => "Chave API",
            Self::Note => "Nota",
            Self::Other => "Outro",
        }
    }
}

impl std::fmt::Display for Category {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login => write!(f, "Login"),
            Self::Email => write!(f, "Email"),
            Self::Card => write!(f, "Card"),
            Self::ApiKey => write!(f, "API Key"),
            Self::Note => write!(f, "Note"),
            Self::Other => write!(f, "Other"),
        }
    }
}

impl FromStr for Category {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "login" => Ok(Self::Login),
            "email" => Ok(Self::Email),
            "card" => Ok(Self::Card),
            "apikey" | "api key" | "api_key" | "api-key" | "api" => Ok(Self::ApiKey),
            "note" | "notes" => Ok(Self::Note),
            "other" => Ok(Self::Other),
            other => Err(VaultError::InvalidInput(format!(
                "Categoria desconhecida: {other}"
            ))),
        }
    }
}

/// Historical password record stored when an entry's password is updated.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    #[zeroize(skip)]
    pub changed_at: DateTime<Utc>,
}

/// A single credential or secret stored in the vault.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    #[zeroize(skip)]
    pub id: Uuid,
    pub title: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub category: Category,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
    #[serde(default)]
    pub url: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub totp: Option<TotpConfig>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    #[zeroize(skip)]
    pub updated_at: DateTime<Utc>,
}

impl VaultEntry {
    pub fn new(title: String, password: String) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            title,
            category: Category::Login,
            email: None,
            username: None,
            password,
            url: None,
            totp: None,
            tags: Vec::new(),
            notes: None,
            favorite: false,
            password_history: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Updates the password and archives the previous one in `password_history` (up to 10 entries).
    pub fn update_password(&mut self, new_password: String) {
        if self.password != new_password && !self.password.is_empty() {
            self.password_history.insert(
                0,
                PasswordHistoryEntry {
                    password: std::mem::take(&mut self.password),
                    changed_at: Utc::now(),
                },
            );
            self.password_history.truncate(10);
        }
        self.password = new_password;
        self.updated_at = Utc::now();
    }

    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        self.title.to_ascii_lowercase().contains(&q)
            || self
                .email
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains(&q))
            || self
                .username
                .as_deref()
                .is_some_and(|u| u.to_ascii_lowercase().contains(&q))
            || self
                .url
                .as_deref()
                .is_some_and(|u| u.to_ascii_lowercase().contains(&q))
            || self
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&q))
            || self
                .notes
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().contains(&q))
    }
}

/// Vault-level two-factor authentication settings (TOTP + hashed recovery codes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultTotpSettings {
    pub config: TotpConfig,
    pub recovery_hashes: Vec<String>,
}

/// Decrypted payload of a Byte Vault file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    #[serde(default)]
    pub vault_2fa: Option<VaultTotpSettings>,
    pub entries: Vec<VaultEntry>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Default for VaultData {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            version: 1,
            vault_2fa: None,
            entries: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

/// Unlocked in-memory vault session with automatic key zeroization on drop.
pub struct VaultSession {
    pub path: PathBuf,
    pub header: VaultHeader,
    master_key: Zeroizing<[u8; 32]>,
    pub data: VaultData,
    /// Hash of the recovery code spent to open this session.
    used_recovery_hash: Option<String>,
}

impl VaultSession {
    /// Creates and persists a brand-new encrypted vault at `path`.
    pub fn create(
        path: PathBuf,
        password: &[u8],
        keyfile_bytes: Option<&[u8]>,
        kdf: KdfParams,
    ) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::VaultAlreadyExists(path.display().to_string()));
        }
        let header = VaultHeader::new(keyfile_bytes.is_some(), kdf);
        let master_key = derive_master_key(password, keyfile_bytes, &header)?;
        let mut session = Self {
            path,
            header,
            master_key,
            data: VaultData::default(),
            used_recovery_hash: None,
        };
        session.save()?;
        Ok(session)
    }

    /// Reads and decrypts an existing vault.
    ///
    /// If the vault has vault-level 2FA enabled, `totp_provider` is called to obtain
    /// a 6-digit TOTP code or a recovery code.
    pub fn open_with_2fa<F>(
        path: PathBuf,
        password: &[u8],
        keyfile_bytes: Option<&[u8]>,
        totp_provider: F,
    ) -> Result<Self, VaultError>
    where
        F: FnOnce() -> Result<String, VaultError>,
    {
        if !path.exists() {
            return Err(VaultError::VaultNotFound(path.display().to_string()));
        }
        let raw = fs::read(&path)?;
        let (header, plaintext) = decrypt_vault(&raw, password, keyfile_bytes)?;
        let keyfile_used = if header.requires_keyfile {
            keyfile_bytes
        } else {
            None
        };
        let master_key = derive_master_key(password, keyfile_used, &header)?;
        let data: VaultData = serde_json::from_slice(&plaintext)?;

        let mut session = Self {
            path,
            header,
            master_key,
            data,
            used_recovery_hash: None,
        };

        if let Some(ref two_fa) = session.data.vault_2fa {
            let code = totp_provider()?;
            let totp_ok = two_fa.config.verify_code(&code, 1)?;
            if !totp_ok {
                let candidate_hash = hash_recovery_code(&code);
                if let Some(pos) = two_fa
                    .recovery_hashes
                    .iter()
                    .position(|h| h == &candidate_hash)
                {
                    // Consume the one-time recovery code and persist.
                    if let Some(ref mut mut_2fa) = session.data.vault_2fa {
                        mut_2fa.recovery_hashes.remove(pos);
                    }
                    session.save()?;
                    session.used_recovery_hash = Some(candidate_hash);
                } else {
                    return Err(VaultError::TotpInvalid);
                }
            }
        }

        Ok(session)
    }

    /// Reads header metadata without decrypting the vault.
    pub fn peek_header(path: &Path) -> Result<VaultHeader, VaultError> {
        if !path.exists() {
            return Err(VaultError::VaultNotFound(path.display().to_string()));
        }
        let raw = fs::read(path)?;
        VaultHeader::from_bytes(&raw)
    }

    /// Saves the vault atomically with a fresh random XChaCha20-Poly1305 nonce and 0600 permissions.
    pub fn save(&mut self) -> Result<(), VaultError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Always rotate the nonce before every encryption.
        OsRng.fill_bytes(&mut self.header.nonce);
        self.data.updated_at = Utc::now();

        let plaintext = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let encrypted = encrypt_vault(&self.header, &self.master_key, &plaintext)?;

        let tmp_path = self.path.with_extension("bvlt.tmp");
        write_secure_file(&tmp_path, &encrypted)?;
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    /// Re-keys the vault with a new master password and/or keyfile.
    pub fn change_master_credentials(
        &mut self,
        new_password: &[u8],
        new_keyfile_bytes: Option<&[u8]>,
    ) -> Result<(), VaultError> {
        let new_header = VaultHeader::new(new_keyfile_bytes.is_some(), self.header.kdf);
        let new_key = derive_master_key(new_password, new_keyfile_bytes, &new_header)?;
        self.header = new_header;
        self.master_key = new_key;
        self.save()
    }

    /// Turns vault-level 2FA off after checking a current TOTP code or a recovery code.
    ///
    /// The recovery code spent to open this session is accepted too; otherwise someone who lost
    /// the authenticator and used their last code would be locked out for good.
    pub fn disable_2fa(&mut self, code: &str) -> Result<(), VaultError> {
        let Some(ref two_fa) = self.data.vault_2fa else {
            return Ok(());
        };
        let hash = hash_recovery_code(code);
        if !two_fa.config.verify_code(code, 1)?
            && !two_fa.recovery_hashes.contains(&hash)
            && self.used_recovery_hash.as_ref() != Some(&hash)
        {
            return Err(VaultError::TotpInvalid);
        }
        let previous = self.data.vault_2fa.take();
        if let Err(e) = self.save() {
            self.data.vault_2fa = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Returns entries matching `query`, sorted with favorites first, then by title.
    pub fn search(&self, query: &str) -> Vec<&VaultEntry> {
        let mut results: Vec<&VaultEntry> = self
            .data
            .entries
            .iter()
            .filter(|e| e.matches_query(query))
            .collect();
        results.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        results
    }

    /// Finds an entry by UUID, exact title (case-insensitive), or unique title substring.
    pub fn find_entry(&self, query: &str) -> Result<&VaultEntry, VaultError> {
        let idx = self.find_entry_index(query)?;
        Ok(&self.data.entries[idx])
    }

    /// Finds a mutable entry by UUID, exact title (case-insensitive), or unique title substring.
    pub fn find_entry_mut(&mut self, query: &str) -> Result<&mut VaultEntry, VaultError> {
        let idx = self.find_entry_index(query)?;
        Ok(&mut self.data.entries[idx])
    }

    fn find_entry_index(&self, query: &str) -> Result<usize, VaultError> {
        if let Ok(uuid) = Uuid::parse_str(query.trim()) {
            if let Some(pos) = self.data.entries.iter().position(|e| e.id == uuid) {
                return Ok(pos);
            }
        }
        let q = query.trim().to_ascii_lowercase();
        if let Some(pos) = self
            .data
            .entries
            .iter()
            .position(|e| e.title.to_ascii_lowercase() == q)
        {
            return Ok(pos);
        }
        let matches: Vec<usize> = self
            .data
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.title.to_ascii_lowercase().contains(&q))
            .map(|(i, _)| i)
            .collect();
        match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(VaultError::EntryNotFound(query.to_string())),
            _ => Err(VaultError::EntryNotFound(format!(
                "mais de uma corresponde a \"{query}\"; escreva o título completo ou use o ID"
            ))),
        }
    }
}

/// Writes `bytes` to `path` with restrictive permissions (`0600` on Unix) and fsyncs.
pub fn write_secure_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

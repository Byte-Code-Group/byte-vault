use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::VaultError;

pub const VAULT_MAGIC: [u8; 4] = *b"BVLT";
pub const VAULT_FORMAT_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 74;

const FLAG_REQUIRES_KEYFILE: u8 = 0b0000_0001;

/// Argon2id key derivation parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65536 = 64 MiB).
    pub m_cost: u32,
    /// Time cost / iterations (default: 3).
    pub t_cost: u32,
    /// Parallelism / lanes (default: 4).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

/// Unencrypted, AAD-authenticated binary header of a `.bvlt` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u8,
    pub requires_keyfile: bool,
    pub kdf: KdfParams,
    pub salt: [u8; 32],
    pub nonce: [u8; 24],
}

impl VaultHeader {
    /// Creates a new header with fresh random salt and XChaCha20 nonce.
    pub fn new(requires_keyfile: bool, kdf: KdfParams) -> Self {
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        Self {
            version: VAULT_FORMAT_VERSION,
            requires_keyfile,
            kdf,
            salt,
            nonce,
        }
    }

    /// Serializes the header to a fixed 74-byte array.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&VAULT_MAGIC);
        buf[4] = self.version;
        buf[5] = if self.requires_keyfile {
            FLAG_REQUIRES_KEYFILE
        } else {
            0
        };
        buf[6..10].copy_from_slice(&self.kdf.m_cost.to_le_bytes());
        buf[10..14].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[14..18].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[18..50].copy_from_slice(&self.salt);
        buf[50..74].copy_from_slice(&self.nonce);
        buf
    }

    /// Parses a header from the beginning of a vault file.
    pub fn from_bytes(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < HEADER_LEN {
            return Err(VaultError::InvalidHeader(
                "o arquivo está incompleto".into(),
            ));
        }
        if data[0..4] != VAULT_MAGIC {
            return Err(VaultError::InvalidHeader(
                "não é um cofre do Byte Vault".into(),
            ));
        }
        let version = data[4];
        if version != VAULT_FORMAT_VERSION {
            return Err(VaultError::InvalidHeader(format!(
                "versão {version} não suportada"
            )));
        }
        let flags = data[5];
        let requires_keyfile = (flags & FLAG_REQUIRES_KEYFILE) != 0;

        let m_cost = u32::from_le_bytes(data[6..10].try_into().unwrap());
        let t_cost = u32::from_le_bytes(data[10..14].try_into().unwrap());
        let p_cost = u32::from_le_bytes(data[14..18].try_into().unwrap());

        if m_cost < 8 || t_cost < 1 || p_cost < 1 {
            return Err(VaultError::InvalidHeader(
                "parâmetros do Argon2id inválidos".into(),
            ));
        }

        let mut salt = [0u8; 32];
        salt.copy_from_slice(&data[18..50]);

        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&data[50..74]);

        Ok(Self {
            version,
            requires_keyfile,
            kdf: KdfParams {
                m_cost,
                t_cost,
                p_cost,
            },
            salt,
            nonce,
        })
    }
}

/// Derives a 256-bit master key from the master password and optional keyfile bytes.
///
/// Uses Argon2id for memory-hard password stretching, then mixes any keyfile
/// via BLAKE3 + HKDF-SHA256.
pub fn derive_master_key(
    password: &[u8],
    keyfile_bytes: Option<&[u8]>,
    header: &VaultHeader,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(
        header.kdf.m_cost,
        header.kdf.t_cost,
        header.kdf.p_cost,
        Some(32),
    )
    .map_err(|e| VaultError::Crypto(format!("invalid Argon2 parameters: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kdf_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, &header.salt, kdf_key.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;

    if let Some(kf) = keyfile_bytes {
        let kf_hash = blake3::hash(kf);
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(kdf_key.as_ref());
        ikm[32..].copy_from_slice(kf_hash.as_bytes());

        let hk = Hkdf::<Sha256>::new(Some(&header.salt), ikm.as_ref());
        let mut final_key = Zeroizing::new([0u8; 32]);
        hk.expand(b"byte-vault-master-key-v1", final_key.as_mut())
            .map_err(|e| VaultError::Crypto(format!("HKDF expansion failed: {e}")))?;
        Ok(final_key)
    } else {
        Ok(kdf_key)
    }
}

/// Encrypts serialized vault plaintext using XChaCha20-Poly1305 with the header as AAD.
pub fn encrypt_vault(
    header: &VaultHeader,
    master_key: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let cipher = XChaCha20Poly1305::new(master_key.into());
    let nonce = XNonce::from_slice(&header.nonce);
    let header_bytes = header.to_bytes();

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a `.bvlt` file buffer and returns the parsed header + zeroized plaintext bytes.
pub fn decrypt_vault(
    data: &[u8],
    password: &[u8],
    keyfile_bytes: Option<&[u8]>,
) -> Result<(VaultHeader, Zeroizing<Vec<u8>>), VaultError> {
    let header = VaultHeader::from_bytes(data)?;

    if header.requires_keyfile && keyfile_bytes.is_none() {
        return Err(VaultError::KeyfileRequired);
    }

    let keyfile_used = if header.requires_keyfile {
        keyfile_bytes
    } else {
        None
    };

    let master_key = derive_master_key(password, keyfile_used, &header)?;
    let cipher = XChaCha20Poly1305::new(master_key.as_ref().into());
    let nonce = XNonce::from_slice(&header.nonce);
    let aad = &data[..HEADER_LEN];
    let ciphertext = &data[HEADER_LEN..];

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::DecryptionFailed)?;

    Ok((header, Zeroizing::new(plaintext)))
}

/// Generates 32 cryptographically random bytes for a new keyfile.
pub fn generate_keyfile_bytes() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    bytes
}

/// Hashes a recovery code using BLAKE3 with domain separation for safe storage.
pub fn hash_recovery_code(code: &str) -> String {
    let normalized = code.trim().to_ascii_uppercase().replace('-', "");
    let hash = blake3::derive_key("byte-vault-recovery-code-v1", normalized.as_bytes());
    data_encoding::HEXLOWER.encode(&hash)
}

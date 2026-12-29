use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qrcode::{render::unicode, QrCode};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::error::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl std::fmt::Display for TotpAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sha1 => write!(f, "SHA1"),
            Self::Sha256 => write!(f, "SHA256"),
            Self::Sha512 => write!(f, "SHA512"),
        }
    }
}

/// TOTP (RFC 6238) configuration for a vault entry or vault unlock 2FA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    pub secret: String,
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

impl TotpConfig {
    /// Creates a standard 6-digit, 30-second SHA1 TOTP config from a Base32 secret.
    pub fn from_secret(secret: &str) -> Result<Self, VaultError> {
        let cleaned = normalize_base32(secret);
        decode_base32(&cleaned)?;
        Ok(Self {
            secret: cleaned,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: None,
        })
    }

    /// Parses either an `otpauth://totp/...` URI or a raw Base32 secret.
    pub fn parse(input: &str) -> Result<Self, VaultError> {
        let trimmed = input.trim();
        if trimmed.starts_with("otpauth://") {
            Self::from_otpauth_uri(trimmed)
        } else {
            Self::from_secret(trimmed)
        }
    }

    /// Parses an `otpauth://totp/...` URI.
    pub fn from_otpauth_uri(uri: &str) -> Result<Self, VaultError> {
        let rest = uri.strip_prefix("otpauth://totp/").ok_or_else(|| {
            VaultError::InvalidTotpUri("o link deve começar com otpauth://totp/".into())
        })?;

        let (label_part, query_part) = rest
            .split_once('?')
            .ok_or_else(|| VaultError::InvalidTotpUri("o link está incompleto".into()))?;

        // Split on the literal ':' before decoding so an encoded %3A inside the issuer survives.
        let label = percent_decode(label_part);
        let (mut issuer, account) = if let Some((iss, acc)) = label_part.split_once(':') {
            (Some(percent_decode(iss)), Some(percent_decode(acc)))
        } else if let Some((iss, acc)) = label.split_once(':') {
            (Some(iss.to_string()), Some(acc.to_string()))
        } else if !label.is_empty() {
            (None, Some(label))
        } else {
            (None, None)
        };

        let mut secret: Option<String> = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6u32;
        let mut period = 30u64;

        for pair in query_part.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let val = percent_decode(v);
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = Some(normalize_base32(&val)),
                    "issuer" => issuer = Some(val),
                    "algorithm" => {
                        algorithm = match val.to_ascii_uppercase().as_str() {
                            "SHA1" => TotpAlgorithm::Sha1,
                            "SHA256" => TotpAlgorithm::Sha256,
                            "SHA512" => TotpAlgorithm::Sha512,
                            other => {
                                return Err(VaultError::InvalidTotpUri(format!(
                                    "algoritmo não suportado: {other}"
                                )))
                            }
                        };
                    }
                    "digits" => {
                        digits = val.parse::<u32>().map_err(|_| {
                            VaultError::InvalidTotpUri("número de dígitos inválido".into())
                        })?;
                        if digits != 6 && digits != 8 {
                            return Err(VaultError::InvalidTotpUri(
                                "o código deve ter 6 ou 8 dígitos".into(),
                            ));
                        }
                    }
                    "period" => {
                        period = val
                            .parse::<u64>()
                            .map_err(|_| VaultError::InvalidTotpUri("período inválido".into()))?;
                        if period == 0 {
                            return Err(VaultError::InvalidTotpUri(
                                "o período deve ser maior que 0".into(),
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }

        let secret =
            secret.ok_or_else(|| VaultError::InvalidTotpUri("falta o segredo no link".into()))?;
        decode_base32(&secret)?;

        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account,
        })
    }

    /// Generates an `otpauth://totp/...` URI suitable for QR code scanning.
    pub fn to_otpauth_uri(&self, default_label: &str) -> String {
        let issuer = percent_encode(self.issuer.as_deref().unwrap_or("ByteVault"));
        let account = percent_encode(self.account.as_deref().unwrap_or(default_label));
        format!(
            "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm={}&digits={}&period={}",
            self.secret, self.algorithm, self.digits, self.period
        )
    }

    /// Generates a TOTP code for a specific UNIX timestamp (seconds).
    pub fn generate_code_at(&self, unix_secs: u64) -> Result<String, VaultError> {
        let key = decode_base32(&self.secret)?;
        let counter = unix_secs / self.period;
        let msg = counter.to_be_bytes();

        let digest: Vec<u8> = match self.algorithm {
            TotpAlgorithm::Sha1 => {
                let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key)
                    .map_err(|e| VaultError::Crypto(e.to_string()))?;
                mac.update(&msg);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
                    .map_err(|e| VaultError::Crypto(e.to_string()))?;
                mac.update(&msg);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha512 => {
                let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key)
                    .map_err(|e| VaultError::Crypto(e.to_string()))?;
                mac.update(&msg);
                mac.finalize().into_bytes().to_vec()
            }
        };

        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let bin_code = ((digest[offset] as u32 & 0x7f) << 24)
            | ((digest[offset + 1] as u32) << 16)
            | ((digest[offset + 2] as u32) << 8)
            | (digest[offset + 3] as u32);

        let modulo = 10u32.pow(self.digits);
        let otp = bin_code % modulo;
        Ok(format!("{otp:0width$}", width = self.digits as usize))
    }

    /// Returns `(current_code, remaining_seconds)` for the current system time.
    pub fn current_code(&self) -> Result<(String, u64), VaultError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| VaultError::Crypto(format!("system clock error: {e}")))?
            .as_secs();
        let code = self.generate_code_at(now)?;
        let remaining = self.period - (now % self.period);
        Ok((code, remaining))
    }

    /// Verifies a user-supplied TOTP code in constant time, allowing `skew_steps` windows.
    pub fn verify_code(&self, code: &str, skew_steps: u64) -> Result<bool, VaultError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| VaultError::Crypto(format!("system clock error: {e}")))?
            .as_secs();
        self.verify_code_at(code, now, skew_steps)
    }

    /// Verifies a TOTP code at a specific timestamp in constant time.
    pub fn verify_code_at(
        &self,
        code: &str,
        unix_secs: u64,
        skew_steps: u64,
    ) -> Result<bool, VaultError> {
        let trimmed = code.trim();
        if trimmed.len() != self.digits as usize {
            return Ok(false);
        }
        let current_step = unix_secs / self.period;
        let start = current_step.saturating_sub(skew_steps);
        let end = current_step.saturating_add(skew_steps);

        let mut matched = subtle::Choice::from(0u8);
        for step in start..=end {
            let candidate = self.generate_code_at(step * self.period)?;
            matched |= candidate.as_bytes().ct_eq(trimmed.as_bytes());
        }
        Ok(bool::from(matched))
    }
}

/// Splits 6-digit codes in two groups of three, easier to read and type.
pub fn format_code(code: &str) -> String {
    match code.len() {
        6 => format!("{} {}", &code[..3], &code[3..]),
        _ => code.to_string(),
    }
}

/// Generates a new cryptographically random 160-bit Base32 TOTP secret.
pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

/// Renders a compact Unicode QR code for terminal display.
pub fn render_qr_ascii(data: &str) -> Result<String, VaultError> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| {
        VaultError::InvalidTotpUri(format!("não foi possível gerar o QR code: {e}"))
    })?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

fn normalize_base32(secret: &str) -> String {
    secret
        .trim()
        .replace([' ', '-'], "")
        .trim_end_matches('=')
        .to_ascii_uppercase()
}

fn decode_base32(secret: &str) -> Result<Vec<u8>, VaultError> {
    BASE32_NOPAD.decode(secret.as_bytes()).map_err(|e| {
        VaultError::InvalidTotpUri(format!("use só letras de A a Z e números de 2 a 7 ({e})"))
    })
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

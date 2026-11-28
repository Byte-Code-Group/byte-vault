use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use zeroize::Zeroizing;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";
const AMBIGUOUS: &[u8] = b"Il1O0";

/// Options for generating cryptographically random passwords.
#[derive(Debug, Clone, Copy)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

/// Generates a cryptographically secure random password ensuring at least one
/// character from each enabled character class.
pub fn generate_password(opts: PasswordOptions) -> Zeroizing<String> {
    let mut pools: Vec<Vec<u8>> = Vec::new();
    let filter = |src: &[u8]| -> Vec<u8> {
        src.iter()
            .copied()
            .filter(|b| !opts.exclude_ambiguous || !AMBIGUOUS.contains(b))
            .collect()
    };

    if opts.lowercase {
        pools.push(filter(LOWER));
    }
    if opts.uppercase {
        pools.push(filter(UPPER));
    }
    if opts.digits {
        pools.push(filter(DIGITS));
    }
    if opts.symbols {
        pools.push(filter(SYMBOLS));
    }
    if pools.is_empty() {
        pools.push(filter(LOWER));
    }

    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let len = opts.length.max(pools.len()).max(4);
    let mut chars: Vec<u8> = Vec::with_capacity(len);
    let mut rng = OsRng;

    // Guarantee at least one character from every selected pool.
    for pool in &pools {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }
    while chars.len() < len {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx]);
    }
    chars.shuffle(&mut rng);

    Zeroizing::new(String::from_utf8(chars).expect("ASCII charset"))
}

/// Estimates Shannon/pool entropy bits for a password.
pub fn estimate_entropy_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && c.is_ascii());
    let has_unicode = password.chars().any(|c| !c.is_ascii());

    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 32;
    }
    if has_unicode {
        pool += 64;
    }
    if pool == 0 {
        return 0.0;
    }
    (password.chars().count() as f64) * (pool as f64).log2()
}

/// Returns a human-readable strength label based on estimated entropy.
pub fn strength_label(entropy_bits: f64) -> &'static str {
    if entropy_bits < 40.0 {
        "Weak"
    } else if entropy_bits < 60.0 {
        "Fair"
    } else if entropy_bits < 80.0 {
        "Strong"
    } else {
        "Very Strong"
    }
}

/// Generates 8 random recovery codes (e.g., `ABCD-EFGH-IJKL`).
pub fn generate_recovery_codes(count: usize) -> Vec<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = OsRng;
    (0..count)
        .map(|_| {
            let mut s = String::with_capacity(14);
            for i in 0..12 {
                if i > 0 && i % 4 == 0 {
                    s.push('-');
                }
                let idx = rng.gen_range(0..ALPHABET.len());
                s.push(ALPHABET[idx] as char);
            }
            s
        })
        .collect()
}

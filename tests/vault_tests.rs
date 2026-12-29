use byte_vault::crypto::{
    decrypt_vault, derive_master_key, encrypt_vault, generate_keyfile_bytes, hash_recovery_code,
    KdfParams, VaultHeader, HEADER_LEN,
};
use byte_vault::error::VaultError;
use byte_vault::password_gen::{
    estimate_entropy_bits, generate_password, generate_recovery_codes, PasswordOptions,
};
use byte_vault::totp::{TotpAlgorithm, TotpConfig};
use byte_vault::vault::{Category, VaultEntry, VaultSession, VaultTotpSettings};
use tempfile::tempdir;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_cost: 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

#[test]
fn crypto_roundtrip_and_tamper_detection() {
    let header = VaultHeader::new(false, fast_kdf());
    let key = derive_master_key(b"correct-horse-battery-staple", None, &header).unwrap();
    let plaintext = b"super secret vault payload";

    let mut encrypted = encrypt_vault(&header, &key, plaintext).unwrap();
    assert!(encrypted.len() > HEADER_LEN);

    // Valid decryption
    let (parsed_hdr, decrypted) =
        decrypt_vault(&encrypted, b"correct-horse-battery-staple", None).unwrap();
    assert_eq!(parsed_hdr, header);
    assert_eq!(decrypted.as_slice(), plaintext);

    // Wrong password fails
    assert!(matches!(
        decrypt_vault(&encrypted, b"wrong-password", None),
        Err(VaultError::DecryptionFailed)
    ));

    // Tampered ciphertext fails Poly1305 tag
    let last = encrypted.len() - 1;
    encrypted[last] ^= 0xff;
    assert!(matches!(
        decrypt_vault(&encrypted, b"correct-horse-battery-staple", None),
        Err(VaultError::DecryptionFailed)
    ));
    encrypted[last] ^= 0xff;

    // Tampered header (AAD) fails authentication
    encrypted[5] ^= 0x01; // flip requires_keyfile flag
    assert!(decrypt_vault(&encrypted, b"correct-horse-battery-staple", None).is_err());
}

#[test]
fn keyfile_cryptographic_2fa_enforced() {
    let kf = generate_keyfile_bytes();
    let header = VaultHeader::new(true, fast_kdf());
    let key = derive_master_key(b"master-pass", Some(kf.as_ref()), &header).unwrap();
    let encrypted = encrypt_vault(&header, &key, b"secret").unwrap();

    // Missing keyfile rejected
    assert!(matches!(
        decrypt_vault(&encrypted, b"master-pass", None),
        Err(VaultError::KeyfileRequired)
    ));

    // Wrong keyfile rejected
    let wrong_kf = generate_keyfile_bytes();
    assert!(matches!(
        decrypt_vault(&encrypted, b"master-pass", Some(wrong_kf.as_ref())),
        Err(VaultError::DecryptionFailed)
    ));

    // Correct password + keyfile succeeds
    let (_, pt) = decrypt_vault(&encrypted, b"master-pass", Some(kf.as_ref())).unwrap();
    assert_eq!(pt.as_slice(), b"secret");
}

#[test]
fn totp_rfc6238_test_vectors() {
    // RFC 6238 Appendix B test secret: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    let cfg = TotpConfig {
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        algorithm: TotpAlgorithm::Sha1,
        digits: 8,
        period: 30,
        issuer: None,
        account: None,
    };

    assert_eq!(cfg.generate_code_at(59).unwrap(), "94287082");
    assert_eq!(cfg.generate_code_at(1111111109).unwrap(), "07081804");
    assert_eq!(cfg.generate_code_at(1234567890).unwrap(), "89005924");
    assert!(cfg.verify_code_at("89005924", 1234567890, 0).unwrap());
    assert!(!cfg.verify_code_at("00000000", 1234567890, 0).unwrap());
}

#[test]
fn totp_otpauth_uri_parsing() {
    let uri = "otpauth://totp/GitHub:gustavo@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
    let cfg = TotpConfig::parse(uri).unwrap();
    assert_eq!(cfg.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
    assert_eq!(cfg.account.as_deref(), Some("gustavo@example.com"));
    assert_eq!(cfg.algorithm, TotpAlgorithm::Sha256);
    assert_eq!(cfg.digits, 6);
    assert_eq!(cfg.period, 30);
}

#[test]
fn totp_otpauth_uri_roundtrip_encodes_label() {
    let mut cfg = TotpConfig::from_secret("JBSWY3DPEHPK3PXP").unwrap();
    cfg.issuer = Some("My Bank: PJ".into());
    let uri = cfg.to_otpauth_uri("Conta Corrente & Poupança");
    assert!(!uri.contains(' '));
    let back = TotpConfig::parse(&uri).unwrap();
    assert_eq!(back.issuer.as_deref(), Some("My Bank: PJ"));
    assert_eq!(back.account.as_deref(), Some("Conta Corrente & Poupança"));
}

#[test]
fn vault_session_crud_2fa_and_recovery_code() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("test.bvlt");

    let mut session =
        VaultSession::create(vault_path.clone(), b"my-master-pw", None, fast_kdf()).unwrap();

    let mut entry = VaultEntry::new("GitHub".into(), "initial-pw-123".into());
    entry.email = Some("dev@bytecodegroup.com".into());
    entry.username = Some("gustavo".into());
    entry.url = Some("https://github.com".into());
    entry.totp = Some(TotpConfig::from_secret("JBSWY3DPEHPK3PXP").unwrap());
    entry.update_password("rotated-pw-456".into());
    assert_eq!(entry.password_history.len(), 1);
    assert_eq!(entry.password_history[0].password, "initial-pw-123");

    session.data.entries.push(entry);

    // Enable vault-level 2FA with recovery codes
    let recovery = generate_recovery_codes(4);
    let hashes = recovery.iter().map(|c| hash_recovery_code(c)).collect();
    session.data.vault_2fa = Some(VaultTotpSettings {
        config: TotpConfig::from_secret("JBSWY3DPEHPK3PXP").unwrap(),
        recovery_hashes: hashes,
    });
    session.save().unwrap();

    // Opening with wrong 2FA code fails
    assert!(matches!(
        VaultSession::open_with_2fa(vault_path.clone(), b"my-master-pw", None, || Ok(
            "000000".into()
        )),
        Err(VaultError::TotpInvalid)
    ));

    // Opening with a valid recovery code succeeds and consumes that code
    let rc = recovery[0].clone();
    let reopened =
        VaultSession::open_with_2fa(vault_path.clone(), b"my-master-pw", None, || Ok(rc.clone()))
            .unwrap();
    assert_eq!(reopened.data.entries.len(), 1);
    assert_eq!(
        reopened
            .data
            .vault_2fa
            .as_ref()
            .unwrap()
            .recovery_hashes
            .len(),
        3
    );

    // Reusing the same recovery code fails
    assert!(matches!(
        VaultSession::open_with_2fa(vault_path, b"my-master-pw", None, || Ok(rc)),
        Err(VaultError::TotpInvalid)
    ));
}

#[test]
fn disabling_vault_2fa_requires_a_valid_code() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.bvlt");
    let mut session = VaultSession::create(path.clone(), b"pw", None, fast_kdf()).unwrap();
    let config = TotpConfig::from_secret("JBSWY3DPEHPK3PXP").unwrap();
    let recovery = generate_recovery_codes(1);
    let settings = VaultTotpSettings {
        config: config.clone(),
        recovery_hashes: vec![hash_recovery_code(&recovery[0])],
    };

    session.data.vault_2fa = Some(settings.clone());
    session.save().unwrap();
    for wrong in ["", "12345", "ABCD-EFGH-IJKL"] {
        assert!(matches!(
            session.disable_2fa(wrong),
            Err(VaultError::TotpInvalid)
        ));
        assert!(session.data.vault_2fa.is_some());
    }

    session.disable_2fa(&recovery[0]).unwrap();
    assert!(session.data.vault_2fa.is_none());

    // The last recovery code, spent to open the vault, still turns 2FA off in that session.
    session.data.vault_2fa = Some(settings.clone());
    session.save().unwrap();
    let mut session =
        VaultSession::open_with_2fa(path.clone(), b"pw", None, || Ok(recovery[0].clone())).unwrap();
    session.disable_2fa(&recovery[0]).unwrap();

    session.data.vault_2fa = Some(settings);
    let (code, _) = config.current_code().unwrap();
    session.disable_2fa(&code).unwrap();

    // Persisted: opening no longer asks for a code.
    VaultSession::open_with_2fa(path, b"pw", None, || Err(VaultError::TotpRequired)).unwrap();
}

#[test]
fn category_identifier_roundtrips() {
    for c in Category::all() {
        assert_eq!(c.to_string().parse::<Category>().unwrap(), *c);
    }
}

#[test]
fn password_generator_respects_options() {
    let pw = generate_password(PasswordOptions {
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
    });
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(!pw.chars().any(|c| "Il1O0".contains(c)));
    assert!(estimate_entropy_bits(&pw) > 100.0);
}

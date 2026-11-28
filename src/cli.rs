use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use crate::clipboard::copy_with_auto_clear;
use crate::crypto::{generate_keyfile_bytes, hash_recovery_code, KdfParams};
use crate::error::VaultError;
use crate::password_gen::{
    estimate_entropy_bits, generate_password, generate_recovery_codes, strength_label,
    PasswordOptions,
};
use crate::totp::{generate_totp_secret, render_qr_ascii, TotpConfig};
use crate::vault::{default_vault_path, write_secure_file, Category, VaultEntry, VaultSession, VaultTotpSettings};

#[derive(Parser, Debug)]
#[command(
    name = "byte-vault",
    version,
    about = "Secure offline-first password manager and 2FA authenticator",
    long_about = None
)]
pub struct Cli {
    /// Path to the encrypted vault file (.bvlt)
    #[arg(long, global = true, value_name = "FILE")]
    pub vault: Option<PathBuf>,

    /// Path to a keyfile for two-factor vault encryption
    #[arg(long, global = true, value_name = "FILE")]
    pub keyfile: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Launch the native Desktop GUI (default)
    Gui,

    /// Launch the interactive terminal UI
    Tui,

    /// Initialize a new encrypted vault
    Init {
        /// Generate and bind a cryptographic keyfile at this path
        #[arg(long, value_name = "FILE")]
        with_keyfile: Option<PathBuf>,

        /// Enable vault-level TOTP two-factor authentication right away
        #[arg(long)]
        with_2fa: bool,
    },

    /// Add a new credential entry
    Add(AddArgs),

    /// Retrieve and display an entry
    Get {
        /// Entry title, partial title, or UUID
        query: String,

        /// Reveal the plaintext password in terminal output
        #[arg(long)]
        show_password: bool,

        /// Copy the password to clipboard (auto-clears after 20s)
        #[arg(short, long)]
        copy: bool,

        /// Copy the TOTP 2FA code to clipboard instead of the password
        #[arg(long)]
        totp: bool,
    },

    /// List entries in the vault
    List {
        /// Filter by search query
        #[arg(short, long)]
        search: Option<String>,

        /// Filter by category (login, email, card, apikey, note, other)
        #[arg(short, long)]
        category: Option<String>,

        /// Filter by tag
        #[arg(short, long)]
        tag: Option<String>,

        /// Show only favorite entries
        #[arg(short, long)]
        favorites: bool,
    },

    /// Edit an existing entry
    Edit(EditArgs),

    /// Delete an entry
    Delete {
        /// Entry title, partial title, or UUID
        query: String,

        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// Show or copy the live 2FA TOTP code for an entry
    Totp {
        /// Entry title, partial title, or UUID
        query: String,

        /// Copy the generated TOTP code to clipboard
        #[arg(short, long)]
        copy: bool,
    },

    /// Generate a cryptographically secure password
    Gen {
        /// Password length
        #[arg(short, long, default_value_t = 20)]
        length: usize,

        /// Exclude symbols
        #[arg(long)]
        no_symbols: bool,

        /// Exclude digits
        #[arg(long)]
        no_digits: bool,

        /// Exclude uppercase letters
        #[arg(long)]
        no_upper: bool,

        /// Exclude ambiguous characters (I, l, 1, O, 0)
        #[arg(long)]
        exclude_ambiguous: bool,

        /// Copy generated password to clipboard
        #[arg(short, long)]
        copy: bool,
    },

    /// Manage vault-level two-factor authentication (TOTP & Keyfile)
    #[command(name = "2fa")]
    TwoFa {
        #[command(subcommand)]
        action: TwoFaAction,
    },

    /// Change the vault master password and/or keyfile
    Passwd {
        /// Bind a new keyfile (generates one if the file doesn't exist)
        #[arg(long, value_name = "FILE")]
        new_keyfile: Option<PathBuf>,

        /// Remove keyfile requirement (password-only encryption)
        #[arg(long)]
        remove_keyfile: bool,
    },

    /// Export decrypted vault entries to JSON (use with caution!)
    Export {
        /// Output JSON file path
        output: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum TwoFaAction {
    /// Enable TOTP 2FA on the vault itself (displays QR code and recovery codes)
    Enable,
    /// Disable vault-level TOTP 2FA
    Disable,
    /// Show current vault 2FA & keyfile status
    Status,
    /// Generate a standalone 256-bit cryptographic keyfile
    Keygen {
        /// Destination path for the new keyfile
        output: PathBuf,
    },
}

#[derive(Args, Debug)]
pub struct AddArgs {
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub email: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub generate: bool,
    #[arg(long, default_value_t = 20)]
    pub length: usize,
    #[arg(long)]
    pub url: Option<String>,
    #[arg(long)]
    pub totp: Option<String>,
    #[arg(long)]
    pub category: Option<String>,
    #[arg(long, value_delimiter = ',')]
    pub tags: Vec<String>,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub favorite: bool,
}

#[derive(Args, Debug)]
pub struct EditArgs {
    pub query: String,
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub email: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub generate: bool,
    #[arg(long, default_value_t = 20)]
    pub length: usize,
    #[arg(long)]
    pub url: Option<String>,
    #[arg(long)]
    pub totp: Option<String>,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub favorite: Option<bool>,
}

pub fn run_cli(cli: Cli) -> Result<(), VaultError> {
    let vault_path = cli.vault.unwrap_or_else(default_vault_path);
    let keyfile_path = cli.keyfile;

    match cli.command.unwrap_or(Commands::Gui) {
        Commands::Gui => crate::gui::run_gui(vault_path, keyfile_path),
        Commands::Tui => crate::tui::run_tui(vault_path, keyfile_path),
        Commands::Init {
            with_keyfile,
            with_2fa,
        } => cmd_init(&vault_path, with_keyfile.or(keyfile_path), with_2fa),
        Commands::Add(args) => cmd_add(&vault_path, keyfile_path.as_deref(), args),
        Commands::Get {
            query,
            show_password,
            copy,
            totp,
        } => cmd_get(&vault_path, keyfile_path.as_deref(), &query, show_password, copy, totp),
        Commands::List {
            search,
            category,
            tag,
            favorites,
        } => cmd_list(
            &vault_path,
            keyfile_path.as_deref(),
            search.as_deref(),
            category.as_deref(),
            tag.as_deref(),
            favorites,
        ),
        Commands::Edit(args) => cmd_edit(&vault_path, keyfile_path.as_deref(), args),
        Commands::Delete { query, yes } => {
            cmd_delete(&vault_path, keyfile_path.as_deref(), &query, yes)
        }
        Commands::Totp { query, copy } => {
            cmd_totp(&vault_path, keyfile_path.as_deref(), &query, copy)
        }
        Commands::Gen {
            length,
            no_symbols,
            no_digits,
            no_upper,
            exclude_ambiguous,
            copy,
        } => {
            let opts = PasswordOptions {
                length,
                lowercase: true,
                uppercase: !no_upper,
                digits: !no_digits,
                symbols: !no_symbols,
                exclude_ambiguous,
            };
            let pw = generate_password(opts);
            let bits = estimate_entropy_bits(&pw);
            println!("{}  ({:.0} bits - {})", &*pw, bits, strength_label(bits));
            if copy {
                copy_with_auto_clear(&pw, 20)?;
                println!("Copied to clipboard (auto-clears in 20s).");
            }
            Ok(())
        }
        Commands::TwoFa { action } => {
            cmd_twofa(&vault_path, keyfile_path.as_deref(), action)
        }
        Commands::Passwd {
            new_keyfile,
            remove_keyfile,
        } => cmd_passwd(
            &vault_path,
            keyfile_path.as_deref(),
            new_keyfile.as_deref(),
            remove_keyfile,
        ),
        Commands::Export { output } => {
            cmd_export(&vault_path, keyfile_path.as_deref(), &output)
        }
    }
}

fn cmd_init(
    vault_path: &Path,
    keyfile_path: Option<PathBuf>,
    with_2fa: bool,
) -> Result<(), VaultError> {
    if vault_path.exists() {
        return Err(VaultError::VaultAlreadyExists(
            vault_path.display().to_string(),
        ));
    }

    println!("Initializing new Byte Vault at {}", vault_path.display());
    let pw1 = prompt_secret("Master password: ")?;
    if pw1.is_empty() {
        return Err(VaultError::Crypto("master password cannot be empty".into()));
    }
    let pw2 = prompt_secret("Confirm master password: ")?;
    if *pw1 != *pw2 {
        return Err(VaultError::Crypto("passwords do not match".into()));
    }

    let keyfile_bytes = if let Some(ref kf_path) = keyfile_path {
        if kf_path.exists() {
            println!("Using existing keyfile at {}", kf_path.display());
            Some(Zeroizing::new(fs::read(kf_path)?))
        } else {
            let bytes = generate_keyfile_bytes();
            write_secure_file(kf_path, bytes.as_ref())?;
            println!(
                "Generated 256-bit keyfile at {} (chmod 0600). Keep a backup!",
                kf_path.display()
            );
            Some(Zeroizing::new(bytes.to_vec()))
        }
    } else {
        None
    };

    let mut session = VaultSession::create(
        vault_path.to_path_buf(),
        pw1.as_bytes(),
        keyfile_bytes.as_deref().map(|v| v.as_slice()),
        KdfParams::default(),
    )?;

    if with_2fa {
        setup_vault_2fa(&mut session)?;
    }

    println!("Vault created successfully at {}", vault_path.display());
    Ok(())
}

fn cmd_add(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    args: AddArgs,
) -> Result<(), VaultError> {
    let mut session = unlock_cli(vault_path, keyfile_path)?;

    let title = match args.title {
        Some(t) => t,
        None => prompt_line("Title (e.g. GitHub): ")?,
    };
    if title.trim().is_empty() {
        return Err(VaultError::InvalidHeader("title cannot be empty".into()));
    }

    let email = match args.email {
        Some(e) => non_empty(e),
        None => non_empty(prompt_line("Email (optional): ")?),
    };
    let username = match args.username {
        Some(u) => non_empty(u),
        None => non_empty(prompt_line("Username (optional): ")?),
    };

    let password = if args.generate {
        let pw = generate_password(PasswordOptions {
            length: args.length,
            ..Default::default()
        });
        println!("Generated strong password ({} chars).", pw.len());
        (*pw).clone()
    } else if let Some(p) = args.password {
        p
    } else {
        let p = prompt_secret("Password (leave empty to auto-generate): ")?;
        if p.is_empty() {
            let gen = generate_password(PasswordOptions {
                length: args.length,
                ..Default::default()
            });
            println!("Generated strong password ({} chars).", gen.len());
            (*gen).clone()
        } else {
            (*p).clone()
        }
    };

    let url = match args.url {
        Some(u) => non_empty(u),
        None => non_empty(prompt_line("URL (optional): ")?),
    };
    let totp_input = match args.totp {
        Some(t) => non_empty(t),
        None => non_empty(prompt_line("TOTP secret or otpauth:// URI (optional): ")?),
    };
    let totp = match totp_input {
        Some(raw) => Some(TotpConfig::parse(&raw)?),
        None => None,
    };

    let category = match args.category {
        Some(c) => c.parse::<Category>()?,
        None => Category::Login,
    };

    let mut entry = VaultEntry::new(title, password);
    entry.category = category;
    entry.email = email;
    entry.username = username;
    entry.url = url;
    entry.totp = totp;
    entry.tags = args.tags;
    entry.notes = args.notes;
    entry.favorite = args.favorite;

    let id = entry.id;
    let entry_title = entry.title.clone();
    session.data.entries.push(entry);
    session.save()?;

    println!("Added entry '{}' ({id}).", entry_title);
    Ok(())
}

fn cmd_get(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    query: &str,
    show_password: bool,
    copy: bool,
    copy_totp: bool,
) -> Result<(), VaultError> {
    let session = unlock_cli(vault_path, keyfile_path)?;
    let entry = session.find_entry(query)?;

    println!("Title:    {}", entry.title);
    println!("ID:       {}", entry.id);
    println!("Category: {}", entry.category);
    if let Some(ref email) = entry.email {
        println!("Email:    {email}");
    }
    if let Some(ref user) = entry.username {
        println!("Username: {user}");
    }
    if show_password {
        println!("Password: {}", entry.password);
    } else {
        println!("Password: •••••••• (use --show-password or --copy)");
    }
    if let Some(ref url) = entry.url {
        println!("URL:      {url}");
    }
    if let Some(ref totp) = entry.totp {
        let (code, rem) = totp.current_code()?;
        println!("TOTP 2FA: {code}  (expires in {rem}s)");
    }
    if !entry.tags.is_empty() {
        println!("Tags:     {}", entry.tags.join(", "));
    }
    if let Some(ref notes) = entry.notes {
        println!("Notes:    {notes}");
    }

    if copy_totp {
        let totp = entry.totp.as_ref().ok_or_else(|| {
            VaultError::InvalidTotpUri("this entry has no TOTP configured".into())
        })?;
        let (code, rem) = totp.current_code()?;
        copy_with_auto_clear(&code, 20)?;
        println!("Copied TOTP code ({code}, {rem}s left) to clipboard (auto-clears in 20s).");
    } else if copy {
        copy_with_auto_clear(&entry.password, 20)?;
        println!("Copied password to clipboard (auto-clears in 20s).");
    }

    Ok(())
}

fn cmd_list(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    search: Option<&str>,
    category: Option<&str>,
    tag: Option<&str>,
    favorites_only: bool,
) -> Result<(), VaultError> {
    let session = unlock_cli(vault_path, keyfile_path)?;
    let cat_filter = match category {
        Some(c) => Some(c.parse::<Category>()?),
        None => None,
    };

    let entries: Vec<&VaultEntry> = session
        .search(search.unwrap_or(""))
        .into_iter()
        .filter(|e| cat_filter.is_none_or(|c| e.category == c))
        .filter(|e| tag.is_none_or(|t| e.tags.iter().any(|et| et.eq_ignore_ascii_case(t))))
        .filter(|e| !favorites_only || e.favorite)
        .collect();

    if entries.is_empty() {
        println!("No matching entries found.");
        return Ok(());
    }

    println!(
        "{:<2} {:<24} {:<10} {:<26} {:<5}",
        "", "TITLE", "CATEGORY", "ACCOUNT", "2FA"
    );
    println!("{}", "-".repeat(72));
    for e in entries {
        let fav = if e.favorite { "★" } else { " " };
        let account = e
            .email
            .as_deref()
            .or(e.username.as_deref())
            .unwrap_or("-");
        let has_2fa = if e.totp.is_some() { "Yes" } else { "-" };
        println!(
            "{:<2} {:<24} {:<10} {:<26} {:<5}",
            fav,
            truncate(&e.title, 23),
            e.category.to_string(),
            truncate(account, 25),
            has_2fa
        );
    }
    Ok(())
}

fn cmd_edit(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    args: EditArgs,
) -> Result<(), VaultError> {
    let mut session = unlock_cli(vault_path, keyfile_path)?;
    let entry = session.find_entry_mut(&args.query)?;

    if let Some(t) = args.title {
        entry.title = t;
    }
    if let Some(e) = args.email {
        entry.email = non_empty(e);
    }
    if let Some(u) = args.username {
        entry.username = non_empty(u);
    }
    if args.generate {
        let pw = generate_password(PasswordOptions {
            length: args.length,
            ..Default::default()
        });
        entry.update_password((*pw).clone());
        println!("Generated and updated password.");
    } else if let Some(p) = args.password {
        entry.update_password(p);
    }
    if let Some(u) = args.url {
        entry.url = non_empty(u);
    }
    if let Some(t) = args.totp {
        entry.totp = if t.trim().is_empty() {
            None
        } else {
            Some(TotpConfig::parse(&t)?)
        };
    }
    if let Some(n) = args.notes {
        entry.notes = non_empty(n);
    }
    if let Some(f) = args.favorite {
        entry.favorite = f;
    }
    entry.updated_at = Utc::now();

    let title = entry.title.clone();
    session.save()?;
    println!("Updated entry '{title}'.");
    Ok(())
}

fn cmd_delete(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    query: &str,
    yes: bool,
) -> Result<(), VaultError> {
    let mut session = unlock_cli(vault_path, keyfile_path)?;
    let entry = session.find_entry(query)?;
    let id = entry.id;
    let title = entry.title.clone();

    if !yes {
        let ans = prompt_line(&format!("Delete '{title}' ({id})? [y/N]: "))?;
        if !ans.eq_ignore_ascii_case("y") && !ans.eq_ignore_ascii_case("yes") {
            return Err(VaultError::Cancelled);
        }
    }

    session.data.entries.retain(|e| e.id != id);
    session.save()?;
    println!("Deleted '{title}'.");
    Ok(())
}

fn cmd_totp(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    query: &str,
    copy: bool,
) -> Result<(), VaultError> {
    let session = unlock_cli(vault_path, keyfile_path)?;
    let entry = session.find_entry(query)?;
    let totp = entry.totp.as_ref().ok_or_else(|| {
        VaultError::InvalidTotpUri(format!("entry '{}' has no TOTP secret", entry.title))
    })?;
    let (code, rem) = totp.current_code()?;
    println!("{}: {}  ({}s remaining)", entry.title, code, rem);
    if copy {
        copy_with_auto_clear(&code, 20)?;
        println!("Copied to clipboard (auto-clears in 20s).");
    }
    Ok(())
}

fn cmd_twofa(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    action: TwoFaAction,
) -> Result<(), VaultError> {
    match action {
        TwoFaAction::Keygen { output } => {
            if output.exists() {
                return Err(VaultError::VaultAlreadyExists(output.display().to_string()));
            }
            let bytes = generate_keyfile_bytes();
            write_secure_file(&output, bytes.as_ref())?;
            println!(
                "Generated 256-bit keyfile at {} (chmod 0600).",
                output.display()
            );
            Ok(())
        }
        TwoFaAction::Status => {
            let header = VaultSession::peek_header(vault_path)?;
            println!("Vault:            {}", vault_path.display());
            println!("Keyfile required: {}", header.requires_keyfile);
            println!(
                "Argon2id params:  m={} KiB, t={}, p={}",
                header.kdf.m_cost, header.kdf.t_cost, header.kdf.p_cost
            );
            let session = unlock_cli(vault_path, keyfile_path)?;
            if let Some(ref two_fa) = session.data.vault_2fa {
                println!("Vault TOTP 2FA:   Enabled");
                println!(
                    "Recovery codes:   {} remaining",
                    two_fa.recovery_hashes.len()
                );
            } else {
                println!("Vault TOTP 2FA:   Disabled");
            }
            Ok(())
        }
        TwoFaAction::Enable => {
            let mut session = unlock_cli(vault_path, keyfile_path)?;
            setup_vault_2fa(&mut session)
        }
        TwoFaAction::Disable => {
            let mut session = unlock_cli(vault_path, keyfile_path)?;
            session.data.vault_2fa = None;
            session.save()?;
            println!("Vault-level TOTP 2FA disabled.");
            Ok(())
        }
    }
}

fn setup_vault_2fa(session: &mut VaultSession) -> Result<(), VaultError> {
    let secret = generate_totp_secret();
    let mut cfg = TotpConfig::from_secret(&secret)?;
    cfg.issuer = Some("ByteVault".into());
    cfg.account = Some("MasterVault".into());

    let uri = cfg.to_otpauth_uri("MasterVault");
    let qr = render_qr_ascii(&uri)?;

    println!("\nScan this QR code with your authenticator app (or enter the secret manually):\n");
    println!("{qr}");
    println!("Secret: {secret}");
    println!("URI:    {uri}\n");

    let code = prompt_line("Enter the 6-digit code from your authenticator app to confirm: ")?;
    if !cfg.verify_code(&code, 1)? {
        return Err(VaultError::TotpInvalid);
    }

    let recovery_codes = generate_recovery_codes(8);
    let recovery_hashes = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c))
        .collect();

    session.data.vault_2fa = Some(VaultTotpSettings {
        config: cfg,
        recovery_hashes,
    });
    session.save()?;

    println!("\nVault 2FA enabled! Save these one-time recovery codes in a safe place:");
    for rc in &recovery_codes {
        println!("  {rc}");
    }
    println!();
    Ok(())
}

fn cmd_passwd(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    new_keyfile: Option<&Path>,
    remove_keyfile: bool,
) -> Result<(), VaultError> {
    let mut session = unlock_cli(vault_path, keyfile_path)?;

    let new_pw1 = prompt_secret("New master password: ")?;
    if new_pw1.is_empty() {
        return Err(VaultError::Crypto("master password cannot be empty".into()));
    }
    let new_pw2 = prompt_secret("Confirm new master password: ")?;
    if *new_pw1 != *new_pw2 {
        return Err(VaultError::Crypto("passwords do not match".into()));
    }

    let new_kf_bytes = if remove_keyfile {
        None
    } else if let Some(kf_path) = new_keyfile {
        if kf_path.exists() {
            Some(Zeroizing::new(fs::read(kf_path)?))
        } else {
            let bytes = generate_keyfile_bytes();
            write_secure_file(kf_path, bytes.as_ref())?;
            println!("Generated new keyfile at {}", kf_path.display());
            Some(Zeroizing::new(bytes.to_vec()))
        }
    } else if session.header.requires_keyfile {
        let kf_path = keyfile_path.ok_or(VaultError::KeyfileRequired)?;
        Some(Zeroizing::new(fs::read(kf_path)?))
    } else {
        None
    };

    session.change_master_credentials(
        new_pw1.as_bytes(),
        new_kf_bytes.as_deref().map(|v| v.as_slice()),
    )?;
    println!("Master credentials updated and vault re-encrypted.");
    Ok(())
}

fn cmd_export(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    output: &Path,
) -> Result<(), VaultError> {
    let ans = prompt_line(
        "WARNING: Export writes PLAINTEXT secrets to disk. Type 'EXPORT' to continue: ",
    )?;
    if ans.trim() != "EXPORT" {
        return Err(VaultError::Cancelled);
    }
    let session = unlock_cli(vault_path, keyfile_path)?;
    let json = Zeroizing::new(serde_json::to_vec_pretty(&session.data)?);
    write_secure_file(output, &json)?;
    println!("Exported decrypted vault to {} (chmod 0600).", output.display());
    Ok(())
}

fn unlock_cli(vault_path: &Path, keyfile_path: Option<&Path>) -> Result<VaultSession, VaultError> {
    let header = VaultSession::peek_header(vault_path)?;
    let kf_bytes = if header.requires_keyfile {
        let kf_path = match keyfile_path {
            Some(p) => p.to_path_buf(),
            None => {
                let entered = prompt_line("Keyfile path required: ")?;
                PathBuf::from(entered.trim())
            }
        };
        if !kf_path.exists() {
            return Err(VaultError::KeyfileInvalid(format!(
                "file not found: {}",
                kf_path.display()
            )));
        }
        Some(Zeroizing::new(fs::read(&kf_path)?))
    } else {
        None
    };

    let pw = prompt_secret("Master password: ")?;
    VaultSession::open_with_2fa(
        vault_path.to_path_buf(),
        pw.as_bytes(),
        kf_bytes.as_deref().map(|v| v.as_slice()),
        || prompt_line("Vault 2FA code (or recovery code): "),
    )
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, VaultError> {
    print!("{prompt}");
    io::stdout().flush()?;
    let pw = rpassword::read_password().map_err(VaultError::Io)?;
    Ok(Zeroizing::new(pw))
}

fn prompt_line(prompt: &str) -> Result<String, VaultError> {
    print!("{prompt}");
    io::stdout().flush()?;
    let stdin = io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn non_empty(s: String) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

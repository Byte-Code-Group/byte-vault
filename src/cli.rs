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
use crate::totp::{format_code, generate_totp_secret, render_qr_ascii, TotpConfig};
use crate::vault::{
    default_vault_path, write_secure_file, Category, VaultEntry, VaultSession, VaultTotpSettings,
};

#[derive(Parser, Debug)]
#[command(
    name = "byte-vault",
    version,
    about = "Cofre de senhas offline e autenticador 2FA",
    long_about = None
)]
pub struct Cli {
    /// Caminho do cofre (.bvlt)
    #[arg(long, global = true, value_name = "FILE")]
    pub vault: Option<PathBuf>,

    /// Caminho do arquivo-chave
    #[arg(long, global = true, value_name = "FILE")]
    pub keyfile: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Abre a interface de terminal (padrão)
    Tui,

    /// Cria um cofre
    Init {
        /// Usa um arquivo-chave neste caminho (gera um se não existir)
        #[arg(long, value_name = "FILE")]
        with_keyfile: Option<PathBuf>,

        /// Já liga o 2FA do cofre
        #[arg(long)]
        with_2fa: bool,
    },

    /// Adiciona uma credencial
    Add(AddArgs),

    /// Mostra uma credencial
    Get {
        /// Título, parte do título ou ID
        query: String,

        /// Mostra a senha no terminal
        #[arg(long)]
        show_password: bool,

        /// Copia a senha (limpa em 20 s)
        #[arg(short, long)]
        copy: bool,

        /// Copia o código 2FA em vez da senha
        #[arg(long)]
        totp: bool,
    },

    /// Lista as credenciais
    List {
        /// Filtra por texto
        #[arg(short, long)]
        search: Option<String>,

        /// Filtra por categoria (login, email, card, apikey, note, other)
        #[arg(short, long)]
        category: Option<String>,

        /// Filtra por tag
        #[arg(short, long)]
        tag: Option<String>,

        /// Mostra só os favoritos
        #[arg(short, long)]
        favorites: bool,
    },

    /// Edita uma credencial
    Edit(EditArgs),

    /// Exclui uma credencial
    Delete {
        /// Título, parte do título ou ID
        query: String,

        /// Não pede confirmação
        #[arg(short, long)]
        yes: bool,
    },

    /// Mostra ou copia o código 2FA de uma credencial
    Totp {
        /// Título, parte do título ou ID
        query: String,

        /// Copia o código (limpa em 20 s)
        #[arg(short, long)]
        copy: bool,
    },

    /// Gera uma senha
    Gen {
        /// Comprimento da senha
        #[arg(short, long, default_value_t = 20)]
        length: usize,

        /// Sem símbolos
        #[arg(long)]
        no_symbols: bool,

        /// Sem números
        #[arg(long)]
        no_digits: bool,

        /// Sem maiúsculas
        #[arg(long)]
        no_upper: bool,

        /// Sem caracteres ambíguos (I, l, 1, O, 0)
        #[arg(long)]
        exclude_ambiguous: bool,

        /// Copia a senha gerada (limpa em 20 s)
        #[arg(short, long)]
        copy: bool,
    },

    /// Gerencia o 2FA do cofre e o arquivo-chave
    #[command(name = "2fa")]
    TwoFa {
        #[command(subcommand)]
        action: TwoFaAction,
    },

    /// Troca a senha mestra ou o arquivo-chave
    Passwd {
        /// Usa um novo arquivo-chave (gera um se não existir)
        #[arg(long, value_name = "FILE")]
        new_keyfile: Option<PathBuf>,

        /// Deixa de pedir o arquivo-chave
        #[arg(long)]
        remove_keyfile: bool,
    },

    /// Exporta as credenciais para JSON, sem criptografia
    Export {
        /// Caminho do arquivo JSON
        output: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum TwoFaAction {
    /// Liga o 2FA do cofre (mostra o QR code e os códigos de recuperação)
    Enable,
    /// Desliga o 2FA do cofre
    Disable,
    /// Mostra a situação do 2FA e do arquivo-chave
    Status,
    /// Gera um arquivo-chave avulso de 256 bits
    Keygen {
        /// Caminho do novo arquivo-chave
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

    match cli.command.unwrap_or(Commands::Tui) {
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
        } => cmd_get(
            &vault_path,
            keyfile_path.as_deref(),
            &query,
            show_password,
            copy,
            totp,
        ),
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
            println!("{}  ({:.0} bits - {})", *pw, bits, strength_label(bits));
            if copy {
                copy_with_auto_clear(&pw, 20)?;
                println!("Senha copiada. Limpa em 20 s.");
            }
            Ok(())
        }
        Commands::TwoFa { action } => cmd_twofa(&vault_path, keyfile_path.as_deref(), action),
        Commands::Passwd {
            new_keyfile,
            remove_keyfile,
        } => cmd_passwd(
            &vault_path,
            keyfile_path.as_deref(),
            new_keyfile.as_deref(),
            remove_keyfile,
        ),
        Commands::Export { output } => cmd_export(&vault_path, keyfile_path.as_deref(), &output),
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

    println!("Criando cofre em {}", vault_path.display());
    println!(
        "Se você esquecer a senha mestra, ninguém consegue abrir o cofre.\n\
         Para ter um backup, copie o arquivo .bvlt para outro lugar."
    );
    let pw1 = prompt_secret("Senha mestra: ")?;
    if pw1.is_empty() {
        return Err(VaultError::InvalidInput(
            "A senha mestra não pode estar vazia.".into(),
        ));
    }
    let pw2 = prompt_secret("Confirmar senha mestra: ")?;
    if *pw1 != *pw2 {
        return Err(VaultError::InvalidInput("As senhas não conferem.".into()));
    }

    let keyfile_bytes = if let Some(ref kf_path) = keyfile_path {
        if kf_path.exists() {
            println!("Usando o arquivo-chave em {}", kf_path.display());
            Some(Zeroizing::new(fs::read(kf_path)?))
        } else {
            let bytes = generate_keyfile_bytes();
            write_secure_file(kf_path, bytes.as_ref())?;
            println!(
                "Arquivo-chave gerado em {}. Sem ele o cofre não abre: guarde uma cópia.",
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

    println!("Cofre criado em {}", vault_path.display());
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
        None => prompt_line("Título (ex: GitHub): ")?,
    };
    if title.trim().is_empty() {
        return Err(VaultError::InvalidInput("O título é obrigatório.".into()));
    }

    let email = match args.email {
        Some(e) => non_empty(e),
        None => non_empty(prompt_line("E-mail (opcional): ")?),
    };
    let username = match args.username {
        Some(u) => non_empty(u),
        None => non_empty(prompt_line("Usuário (opcional): ")?),
    };

    let password = if args.generate {
        let pw = generate_password(PasswordOptions {
            length: args.length,
            ..Default::default()
        });
        println!("Senha gerada ({} caracteres).", pw.len());
        (*pw).clone()
    } else if let Some(p) = args.password {
        p
    } else {
        let p = prompt_secret("Senha (deixe vazio para gerar): ")?;
        if p.is_empty() {
            let gen = generate_password(PasswordOptions {
                length: args.length,
                ..Default::default()
            });
            println!("Senha gerada ({} caracteres).", gen.len());
            (*gen).clone()
        } else {
            (*p).clone()
        }
    };

    let url = match args.url {
        Some(u) => non_empty(u),
        None => non_empty(prompt_line("URL (opcional): ")?),
    };
    let totp_input = match args.totp {
        Some(t) => non_empty(t),
        None => non_empty(prompt_line("Segredo 2FA ou link otpauth:// (opcional): ")?),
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

    println!("Credencial \"{}\" adicionada ({id}).", entry_title);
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

    println!("Título:     {}", entry.title);
    println!("ID:         {}", entry.id);
    println!("Categoria:  {}", entry.category.label());
    if let Some(ref email) = entry.email {
        println!("E-mail:     {email}");
    }
    if let Some(ref user) = entry.username {
        println!("Usuário:    {user}");
    }
    if show_password {
        println!("Senha:      {}", entry.password);
    } else {
        println!("Senha:      •••••••• (use --show-password ou --copy)");
    }
    if let Some(ref url) = entry.url {
        println!("URL:        {url}");
    }
    if let Some(ref totp) = entry.totp {
        let (code, rem) = totp.current_code()?;
        println!("Código 2FA: {}  ({rem}s)", format_code(&code));
    }
    if !entry.tags.is_empty() {
        println!("Tags:       {}", entry.tags.join(", "));
    }
    if let Some(ref notes) = entry.notes {
        println!("Notas:      {notes}");
    }

    if copy_totp {
        let totp = entry.totp.as_ref().ok_or_else(|| {
            VaultError::InvalidInput("Esta credencial não tem código 2FA.".into())
        })?;
        let (code, _) = totp.current_code()?;
        copy_with_auto_clear(&code, 20)?;
        println!("Código 2FA copiado. Limpa em 20 s.");
    } else if copy {
        copy_with_auto_clear(&entry.password, 20)?;
        println!("Senha copiada. Limpa em 20 s.");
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
        println!("Nenhuma credencial encontrada.");
        return Ok(());
    }

    println!(
        "{:<2} {:<24} {:<10} {:<26} {:<5}",
        "", "TÍTULO", "CATEGORIA", "CONTA", "2FA"
    );
    println!("{}", "-".repeat(72));
    for e in entries {
        let fav = if e.favorite { "★" } else { " " };
        let account = e.email.as_deref().or(e.username.as_deref()).unwrap_or("-");
        let has_2fa = if e.totp.is_some() { "sim" } else { "-" };
        println!(
            "{:<2} {:<24} {:<10} {:<26} {:<5}",
            fav,
            truncate(&e.title, 23),
            e.category.label(),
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
        println!("Senha gerada e atualizada.");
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
    println!("Credencial \"{title}\" atualizada.");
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
        let ans = prompt_line(&format!(
            "Excluir \"{title}\" ({id})? A senha, o código 2FA e o histórico serão apagados. \
             Não dá para desfazer. [s/N]: "
        ))?;
        if !is_yes(&ans) {
            return Err(VaultError::Cancelled);
        }
    }

    session.data.entries.retain(|e| e.id != id);
    session.save()?;
    println!("Credencial \"{title}\" excluída.");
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
        VaultError::InvalidInput(format!("\"{}\" não tem código 2FA.", entry.title))
    })?;
    let (code, rem) = totp.current_code()?;
    println!("{}: {}  ({}s)", entry.title, format_code(&code), rem);
    if copy {
        copy_with_auto_clear(&code, 20)?;
        println!("Código 2FA copiado. Limpa em 20 s.");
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
                "Arquivo-chave gerado em {}. Guarde uma cópia.",
                output.display()
            );
            Ok(())
        }
        TwoFaAction::Status => {
            let header = VaultSession::peek_header(vault_path)?;
            println!("Cofre:         {}", vault_path.display());
            println!(
                "Arquivo-chave: {}",
                if header.requires_keyfile {
                    "obrigatório"
                } else {
                    "não usa"
                }
            );
            println!(
                "Argon2id:      m={} KiB, t={}, p={}",
                header.kdf.m_cost, header.kdf.t_cost, header.kdf.p_cost
            );
            let session = unlock_cli(vault_path, keyfile_path)?;
            if let Some(ref two_fa) = session.data.vault_2fa {
                println!("2FA do cofre:  ligado");
                println!(
                    "Códigos de recuperação restantes: {}",
                    two_fa.recovery_hashes.len()
                );
            } else {
                println!("2FA do cofre:  desligado");
            }
            Ok(())
        }
        TwoFaAction::Enable => {
            let mut session = unlock_cli(vault_path, keyfile_path)?;
            setup_vault_2fa(&mut session)
        }
        TwoFaAction::Disable => {
            let mut session = unlock_cli(vault_path, keyfile_path)?;
            if session.data.vault_2fa.is_none() {
                println!("O 2FA do cofre já está desligado.");
                return Ok(());
            }
            // unlock_cli has just checked a current code; only the confirmation is missing.
            let ans = prompt_line(
                "Desligar o 2FA do cofre? Os códigos de recuperação deixam de valer. [s/N]: ",
            )?;
            if !is_yes(&ans) {
                return Err(VaultError::Cancelled);
            }
            session.data.vault_2fa = None;
            session.save()?;
            println!("2FA do cofre desligado.");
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

    println!("\nEscaneie este QR code no seu autenticador (ou digite o segredo):\n");
    println!("{qr}");
    println!("Segredo: {secret}");
    println!("Link:    {uri}\n");

    let code = prompt_line("Código de 6 dígitos do autenticador para confirmar: ")?;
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

    println!("\n2FA do cofre ligado. Guarde estes códigos de recuperação (cada um vale uma vez):");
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

    let new_pw1 = prompt_secret("Nova senha mestra: ")?;
    if new_pw1.is_empty() {
        return Err(VaultError::InvalidInput(
            "A senha mestra não pode estar vazia.".into(),
        ));
    }
    let new_pw2 = prompt_secret("Confirmar nova senha mestra: ")?;
    if *new_pw1 != *new_pw2 {
        return Err(VaultError::InvalidInput("As senhas não conferem.".into()));
    }

    let new_kf_bytes = if remove_keyfile {
        None
    } else if let Some(kf_path) = new_keyfile {
        if kf_path.exists() {
            Some(Zeroizing::new(fs::read(kf_path)?))
        } else {
            let bytes = generate_keyfile_bytes();
            write_secure_file(kf_path, bytes.as_ref())?;
            println!("Arquivo-chave gerado em {}", kf_path.display());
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
    println!("Senha mestra trocada. O cofre foi criptografado de novo.");
    Ok(())
}

fn cmd_export(
    vault_path: &Path,
    keyfile_path: Option<&Path>,
    output: &Path,
) -> Result<(), VaultError> {
    let ans = prompt_line(
        "O arquivo exportado guarda suas senhas sem criptografia. Digite EXPORT para continuar: ",
    )?;
    if ans.trim() != "EXPORT" {
        return Err(VaultError::Cancelled);
    }
    let session = unlock_cli(vault_path, keyfile_path)?;
    let json = Zeroizing::new(serde_json::to_vec_pretty(&session.data)?);
    write_secure_file(output, &json)?;
    println!("Cofre exportado, sem criptografia, em {}", output.display());
    Ok(())
}

fn unlock_cli(vault_path: &Path, keyfile_path: Option<&Path>) -> Result<VaultSession, VaultError> {
    let header = VaultSession::peek_header(vault_path)?;
    let kf_bytes = if header.requires_keyfile {
        let kf_path = match keyfile_path {
            Some(p) => p.to_path_buf(),
            None => {
                let entered = prompt_line("Caminho do arquivo-chave: ")?;
                PathBuf::from(entered.trim())
            }
        };
        if !kf_path.exists() {
            return Err(VaultError::KeyfileInvalid(format!(
                "arquivo não encontrado: {}",
                kf_path.display()
            )));
        }
        Some(Zeroizing::new(fs::read(&kf_path)?))
    } else {
        None
    };

    let pw = prompt_secret("Senha mestra: ")?;
    VaultSession::open_with_2fa(
        vault_path.to_path_buf(),
        pw.as_bytes(),
        kf_bytes.as_deref().map(|v| v.as_slice()),
        || prompt_line("Código 2FA (ou de recuperação): "),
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

fn is_yes(answer: &str) -> bool {
    ["s", "sim", "y", "yes"]
        .iter()
        .any(|a| answer.trim().eq_ignore_ascii_case(a))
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

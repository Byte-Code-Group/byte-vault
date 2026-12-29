mod update;

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::Utc;
use qrcode::{render::svg, QrCode};
use serde::{Deserialize, Serialize};
use tauri::{Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use byte_vault::clipboard::copy_with_auto_clear;
use byte_vault::crypto::{generate_keyfile_bytes, hash_recovery_code, KdfParams};
use byte_vault::error::VaultError;
use byte_vault::password_gen::{
    estimate_entropy_bits, generate_password, generate_recovery_codes, strength_label,
    PasswordOptions,
};
use byte_vault::totp::{generate_totp_secret, TotpConfig};
use byte_vault::vault::{
    default_vault_path, write_secure_file, Category, VaultEntry, VaultSession, VaultTotpSettings,
};

pub struct AppState {
    pub vault_path: Mutex<PathBuf>,
    pub session: Mutex<Option<VaultSession>>,
    pub pending_2fa: Mutex<Option<TotpConfig>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatusDto {
    pub vault_path: String,
    pub exists: bool,
    pub unlocked: bool,
    pub requires_keyfile: bool,
    pub vault_2fa_enabled: bool,
    pub entry_count: usize,
    pub recovery_codes_remaining: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpLiveDto {
    pub code: String,
    pub remaining: u64,
    pub period: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistoryDto {
    pub password: String,
    pub changed_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryDto {
    pub id: String,
    pub title: String,
    pub category: String,
    pub email: Option<String>,
    pub username: Option<String>,
    pub password: String,
    pub entropy_bits: f64,
    pub strength: String,
    pub url: Option<String>,
    pub has_totp: bool,
    pub totp_secret: Option<String>,
    pub totp_live: Option<TotpLiveDto>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
    pub favorite: bool,
    pub password_history: Vec<PasswordHistoryDto>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveEntryInput {
    pub id: Option<String>,
    pub title: String,
    pub category: String,
    pub email: Option<String>,
    pub username: Option<String>,
    pub password: String,
    pub url: Option<String>,
    pub totp: Option<String>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
    pub favorite: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockResultDto {
    pub status: String, // "unlocked" | "needs_2fa"
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedPasswordDto {
    pub password: String,
    pub entropy_bits: f64,
    pub strength: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFaSetupDto {
    pub secret: String,
    pub uri: String,
    pub qr_svg: String,
}

fn entry_to_dto(e: &VaultEntry) -> EntryDto {
    let bits = estimate_entropy_bits(&e.password);
    let totp_live = e.totp.as_ref().and_then(|t| {
        t.current_code().ok().map(|(code, remaining)| TotpLiveDto {
            code,
            remaining,
            period: t.period,
        })
    });
    EntryDto {
        id: e.id.to_string(),
        title: e.title.clone(),
        category: e.category.to_string(),
        email: e.email.clone(),
        username: e.username.clone(),
        password: e.password.clone(),
        entropy_bits: bits,
        strength: strength_label(bits).to_string(),
        url: e.url.clone(),
        has_totp: e.totp.is_some(),
        totp_secret: e.totp.as_ref().map(|t| t.secret.clone()),
        totp_live,
        tags: e.tags.clone(),
        notes: e.notes.clone(),
        favorite: e.favorite,
        password_history: e
            .password_history
            .iter()
            .map(|h| PasswordHistoryDto {
                password: h.password.clone(),
                changed_at: h.changed_at.format("%d/%m/%Y %H:%M").to_string(),
            })
            .collect(),
        created_at: e.created_at.format("%d/%m/%Y %H:%M").to_string(),
        updated_at: e.updated_at.format("%d/%m/%Y %H:%M").to_string(),
    }
}

#[tauri::command]
fn get_vault_status(state: State<AppState>) -> Result<VaultStatusDto, String> {
    let path = state.vault_path.lock().unwrap().clone();
    let sess_guard = state.session.lock().unwrap();
    let exists = path.exists();

    if let Some(ref s) = *sess_guard {
        let (twofa_on, rc_count) = match s.data.vault_2fa {
            Some(ref t) => (true, t.recovery_hashes.len()),
            None => (false, 0),
        };
        return Ok(VaultStatusDto {
            vault_path: path.display().to_string(),
            exists: true,
            unlocked: true,
            requires_keyfile: s.header.requires_keyfile,
            vault_2fa_enabled: twofa_on,
            entry_count: s.data.entries.len(),
            recovery_codes_remaining: rc_count,
        });
    }

    let requires_keyfile = if exists {
        VaultSession::peek_header(&path)
            .map(|h| h.requires_keyfile)
            .unwrap_or(false)
    } else {
        false
    };

    Ok(VaultStatusDto {
        vault_path: path.display().to_string(),
        exists,
        unlocked: false,
        requires_keyfile,
        vault_2fa_enabled: false,
        entry_count: 0,
        recovery_codes_remaining: 0,
    })
}

#[tauri::command]
fn set_vault_path(state: State<AppState>, path: String) -> Result<VaultStatusDto, String> {
    {
        let mut sess = state.session.lock().unwrap();
        *sess = None;
    }
    {
        let mut vp = state.vault_path.lock().unwrap();
        *vp = PathBuf::from(path);
    }
    get_vault_status(state)
}

#[tauri::command]
fn create_vault(
    state: State<AppState>,
    password: String,
    keyfile_path: Option<String>,
) -> Result<(), String> {
    if password.is_empty() {
        return Err("A senha mestra não pode estar vazia.".into());
    }
    let path = state.vault_path.lock().unwrap().clone();
    let kf_bytes = match keyfile_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(kp) => {
            let p = PathBuf::from(kp);
            if p.exists() {
                Some(Zeroizing::new(fs::read(&p).map_err(|e| e.to_string())?))
            } else {
                let bytes = generate_keyfile_bytes();
                write_secure_file(&p, bytes.as_ref()).map_err(|e| e.to_string())?;
                Some(Zeroizing::new(bytes.to_vec()))
            }
        }
        None => None,
    };

    let session = VaultSession::create(
        path,
        password.as_bytes(),
        kf_bytes.as_deref().map(|v| v.as_slice()),
        KdfParams::default(),
    )
    .map_err(|e| e.to_string())?;

    *state.session.lock().unwrap() = Some(session);
    Ok(())
}

#[tauri::command]
fn unlock_vault(
    state: State<AppState>,
    password: String,
    keyfile_path: Option<String>,
    totp_code: Option<String>,
) -> Result<UnlockResultDto, String> {
    let path = state.vault_path.lock().unwrap().clone();
    let header = VaultSession::peek_header(&path).map_err(|e| e.to_string())?;

    let kf_bytes = if header.requires_keyfile {
        let kp = keyfile_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Este cofre também pede o arquivo-chave.".to_string())?;
        Some(Zeroizing::new(fs::read(kp).map_err(|e| {
            format!("Não foi possível ler o arquivo-chave: {e}")
        })?))
    } else {
        None
    };

    let res = VaultSession::open_with_2fa(
        path,
        password.as_bytes(),
        kf_bytes.as_deref().map(|v| v.as_slice()),
        || match totp_code {
            Some(ref c) if !c.trim().is_empty() => Ok(c.clone()),
            _ => Err(VaultError::TotpRequired),
        },
    );

    match res {
        Ok(session) => {
            *state.session.lock().unwrap() = Some(session);
            Ok(UnlockResultDto {
                status: "unlocked".into(),
            })
        }
        Err(VaultError::TotpRequired) => Ok(UnlockResultDto {
            status: "needs_2fa".into(),
        }),
        Err(e) => Err(e.unlock_message(header.requires_keyfile)),
    }
}

#[tauri::command]
fn lock_vault(state: State<AppState>) {
    *state.session.lock().unwrap() = None;
    *state.pending_2fa.lock().unwrap() = None;
}

#[tauri::command]
fn list_entries(state: State<AppState>) -> Result<Vec<EntryDto>, String> {
    let sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_ref()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;
    Ok(sess.search("").into_iter().map(entry_to_dto).collect())
}

#[tauri::command]
fn save_entry(state: State<AppState>, input: SaveEntryInput) -> Result<EntryDto, String> {
    if input.title.trim().is_empty() {
        return Err("O título é obrigatório.".into());
    }
    let category: Category = input
        .category
        .parse()
        .map_err(|e: VaultError| e.to_string())?;
    let totp = match input
        .totp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(TotpConfig::parse(raw).map_err(|e| e.to_string())?),
        None => None,
    };

    let non_empty = |o: Option<String>| -> Option<String> {
        o.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    let mut sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_mut()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;

    let saved_id = if let Some(ref id_str) = input.id {
        let uuid = Uuid::parse_str(id_str).map_err(|e| e.to_string())?;
        let entry = sess
            .data
            .entries
            .iter_mut()
            .find(|e| e.id == uuid)
            .ok_or_else(|| "Credencial não encontrada.".to_string())?;
        entry.title = input.title.trim().to_string();
        entry.category = category;
        entry.email = non_empty(input.email);
        entry.username = non_empty(input.username);
        entry.update_password(input.password);
        entry.url = non_empty(input.url);
        entry.totp = totp;
        entry.tags = input.tags;
        entry.notes = non_empty(input.notes);
        entry.favorite = input.favorite;
        entry.updated_at = Utc::now();
        uuid
    } else {
        let mut entry = VaultEntry::new(input.title.trim().to_string(), input.password);
        entry.category = category;
        entry.email = non_empty(input.email);
        entry.username = non_empty(input.username);
        entry.url = non_empty(input.url);
        entry.totp = totp;
        entry.tags = input.tags;
        entry.notes = non_empty(input.notes);
        entry.favorite = input.favorite;
        let uuid = entry.id;
        sess.data.entries.push(entry);
        uuid
    };

    sess.save().map_err(|e| e.to_string())?;
    let entry = sess.data.entries.iter().find(|e| e.id == saved_id).unwrap();
    Ok(entry_to_dto(entry))
}

#[tauri::command]
fn delete_entry(state: State<AppState>, id: String) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_mut()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;
    sess.data.entries.retain(|e| e.id != uuid);
    sess.save().map_err(|e| e.to_string())
}

#[tauri::command]
fn toggle_favorite(state: State<AppState>, id: String) -> Result<bool, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_mut()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;
    let entry = sess
        .data
        .entries
        .iter_mut()
        .find(|e| e.id == uuid)
        .ok_or_else(|| "Credencial não encontrada.".to_string())?;
    entry.favorite = !entry.favorite;
    entry.updated_at = Utc::now();
    let new_val = entry.favorite;
    sess.save().map_err(|e| e.to_string())?;
    Ok(new_val)
}

#[tauri::command]
fn copy_secret(secret: String, clear_after_secs: u64) -> Result<(), String> {
    copy_with_auto_clear(&secret, clear_after_secs).map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_password_cmd(
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> GeneratedPasswordDto {
    let opts = PasswordOptions {
        length,
        lowercase,
        uppercase,
        digits,
        symbols,
        exclude_ambiguous,
    };
    let pw = generate_password(opts);
    let bits = estimate_entropy_bits(&pw);
    GeneratedPasswordDto {
        password: (*pw).clone(),
        entropy_bits: bits,
        strength: strength_label(bits).to_string(),
    }
}

#[tauri::command]
fn password_strength(password: String) -> String {
    let password = Zeroizing::new(password);
    let bits = estimate_entropy_bits(&password);
    format!("{bits:.0} bits · {}", strength_label(bits))
}

#[tauri::command]
fn begin_enable_2fa(state: State<AppState>) -> Result<TwoFaSetupDto, String> {
    let secret = generate_totp_secret();
    let mut cfg = TotpConfig::from_secret(&secret).map_err(|e| e.to_string())?;
    cfg.issuer = Some("ByteVault".into());
    cfg.account = Some("MasterVault".into());
    let uri = cfg.to_otpauth_uri("MasterVault");

    let code = QrCode::new(uri.as_bytes()).map_err(|e| e.to_string())?;
    let qr_svg = code
        .render::<svg::Color>()
        .min_dimensions(180, 180)
        .dark_color(svg::Color("#0a0e16"))
        .light_color(svg::Color("#ffffff"))
        .build();

    *state.pending_2fa.lock().unwrap() = Some(cfg);
    Ok(TwoFaSetupDto {
        secret,
        uri,
        qr_svg,
    })
}

#[tauri::command]
fn confirm_enable_2fa(state: State<AppState>, code: String) -> Result<Vec<String>, String> {
    let cfg = state
        .pending_2fa
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "Nenhuma configuração 2FA pendente.".to_string())?;

    if !cfg.verify_code(&code, 1).map_err(|e| e.to_string())? {
        return Err(
            "Código inválido. Verifique o horário do dispositivo e tente novamente.".into(),
        );
    }

    let recovery_codes = generate_recovery_codes(8);
    let hashes = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c))
        .collect();

    let mut sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_mut()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;
    sess.data.vault_2fa = Some(VaultTotpSettings {
        config: cfg,
        recovery_hashes: hashes,
    });
    sess.save().map_err(|e| e.to_string())?;
    *state.pending_2fa.lock().unwrap() = None;

    Ok(recovery_codes)
}

#[tauri::command]
fn disable_2fa(state: State<AppState>, code: String) -> Result<(), String> {
    let mut sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_mut()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;
    sess.disable_2fa(&code).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_entry_totp_qr(state: State<AppState>, id: String) -> Result<TwoFaSetupDto, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let sess_guard = state.session.lock().unwrap();
    let sess = sess_guard
        .as_ref()
        .ok_or_else(|| "Cofre bloqueado.".to_string())?;
    let entry = sess
        .data
        .entries
        .iter()
        .find(|e| e.id == uuid)
        .ok_or_else(|| "Credencial não encontrada.".to_string())?;
    let totp = entry
        .totp
        .as_ref()
        .ok_or_else(|| "Esta credencial não possui segredo 2FA.".to_string())?;

    let uri = totp.to_otpauth_uri(&entry.title);
    let code = QrCode::new(uri.as_bytes()).map_err(|e| e.to_string())?;
    let qr_svg = code
        .render::<svg::Color>()
        .min_dimensions(180, 180)
        .dark_color(svg::Color("#0a0e16"))
        .light_color(svg::Color("#ffffff"))
        .build();

    Ok(TwoFaSetupDto {
        secret: totp.secret.clone(),
        uri,
        qr_svg,
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState {
        vault_path: Mutex::new(default_vault_path()),
        session: Mutex::new(None),
        pending_2fa: Mutex::new(None),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_vault_status,
            set_vault_path,
            create_vault,
            unlock_vault,
            lock_vault,
            list_entries,
            save_entry,
            delete_entry,
            toggle_favorite,
            copy_secret,
            generate_password_cmd,
            password_strength,
            begin_enable_2fa,
            confirm_enable_2fa,
            disable_2fa,
            get_entry_totp_qr,
            update::check_update,
            update::open_download_page,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Byte Vault");
}

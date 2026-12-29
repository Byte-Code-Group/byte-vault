use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use zeroize::Zeroizing;

use crate::clipboard::copy_with_auto_clear;
use crate::crypto::{generate_keyfile_bytes, hash_recovery_code, KdfParams};
use crate::error::VaultError;
use crate::password_gen::{
    estimate_entropy_bits, generate_password, generate_recovery_codes, strength_label,
    PasswordOptions,
};
use crate::totp::{format_code, generate_totp_secret, TotpConfig};
use crate::vault::{write_secure_file, Category, VaultEntry, VaultSession, VaultTotpSettings};

const AUTO_LOCK_SECS: u64 = 300; // 5 minutes

// Same palette as ui/css/app.css.
const SURFACE: Color = Color::Rgb(0x17, 0x20, 0x34);
const TEXT: Color = Color::Rgb(0xe7, 0xec, 0xf6);
const MUTED: Color = Color::Rgb(0x8b, 0x97, 0xb1);
const ACCENT: Color = Color::Rgb(0x8b, 0x5c, 0xf6);
const OK: Color = Color::Rgb(0x34, 0xd3, 0x99);
const WARN: Color = Color::Rgb(0xfb, 0xbf, 0x24);
const DANGER: Color = Color::Rgb(0xf8, 0x71, 0x71);

#[allow(clippy::large_enum_variant)] // single live instance; boxing buys nothing
enum Screen {
    CreateVault(CreateVaultState),
    Unlock(UnlockState),
    Unlock2fa(Unlock2faState),
    Dashboard(DashboardState),
}

struct CreateVaultState {
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    keyfile_path: String,
    active_field: usize, // 0=pw, 1=confirm, 2=keyfile
    error: Option<String>,
}

struct UnlockState {
    password: Zeroizing<String>,
    keyfile_path: String,
    requires_keyfile: bool,
    active_field: usize, // 0=pw, 1=keyfile
    auto_locked: bool,
    error: Option<String>,
}

struct Unlock2faState {
    password: Zeroizing<String>,
    keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
    code: String,
    error: Option<String>,
}

enum Modal {
    None,
    EntryForm(EntryFormState),
    ConfirmDelete,
    Generator(GeneratorState),
    Vault2fa(Vault2faModalState),
}

struct EntryFormState {
    editing_id: Option<uuid::Uuid>,
    title: String,
    category: Category,
    email: String,
    username: String,
    password: String,
    show_password: bool,
    url: String,
    totp: String,
    tags: String,
    notes: String,
    active_field: usize, // 0..=8
    error: Option<String>,
}

struct GeneratorState {
    password: Zeroizing<String>,
    length: usize,
}

struct Vault2faModalState {
    pending_secret: Option<String>,
    pending_uri: Option<String>,
    code_input: String,
    recovery_codes: Option<Vec<String>>,
    error: Option<String>,
}

struct DashboardState {
    session: VaultSession,
    search_query: String,
    search_focused: bool,
    selected_idx: usize,
    show_password: bool,
    status_msg: Option<(String, Instant)>,
    last_activity: Instant,
    modal: Modal,
}

impl DashboardState {
    fn filtered_ids(&self) -> Vec<uuid::Uuid> {
        self.session
            .search(&self.search_query)
            .into_iter()
            .map(|e| e.id)
            .collect()
    }

    fn selected_entry(&self) -> Option<&VaultEntry> {
        let ids = self.filtered_ids();
        let id = ids.get(self.selected_idx)?;
        self.session.data.entries.iter().find(|e| &e.id == id)
    }

    fn set_status(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((msg.into(), Instant::now()));
    }
}

pub fn run_tui(vault_path: PathBuf, keyfile_path: Option<PathBuf>) -> Result<(), VaultError> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_event_loop(&mut terminal, vault_path, keyfile_path);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    res
}

fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    vault_path: PathBuf,
    keyfile_path: Option<PathBuf>,
) -> Result<(), VaultError> {
    let mut screen = initial_screen(&vault_path, keyfile_path.as_ref());

    loop {
        // Auto-lock check
        if let Screen::Dashboard(ref dash) = screen {
            if dash.last_activity.elapsed() >= Duration::from_secs(AUTO_LOCK_SECS) {
                let req_kf = dash.session.header.requires_keyfile;
                let kf_str = keyfile_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                screen = Screen::Unlock(UnlockState {
                    password: Zeroizing::new(String::new()),
                    keyfile_path: kf_str,
                    requires_keyfile: req_kf,
                    active_field: 0,
                    auto_locked: true,
                    error: None,
                });
            }
        }

        terminal.draw(|f| draw_screen(f, &screen, &vault_path))?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    return Ok(());
                }
                match handle_key(key, &mut screen, &vault_path, keyfile_path.as_ref()) {
                    LoopAction::Continue => {}
                    LoopAction::Quit => return Ok(()),
                }
            }
        }
    }
}

enum LoopAction {
    Continue,
    Quit,
}

fn initial_screen(vault_path: &Path, keyfile_path: Option<&PathBuf>) -> Screen {
    let kf_str = keyfile_path
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    if !vault_path.exists() {
        Screen::CreateVault(CreateVaultState {
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            keyfile_path: kf_str,
            active_field: 0,
            error: None,
        })
    } else {
        let requires_keyfile = VaultSession::peek_header(vault_path)
            .map(|h| h.requires_keyfile)
            .unwrap_or(false);
        Screen::Unlock(UnlockState {
            password: Zeroizing::new(String::new()),
            keyfile_path: kf_str,
            requires_keyfile,
            active_field: 0,
            auto_locked: false,
            error: None,
        })
    }
}

fn handle_key(
    key: KeyEvent,
    screen: &mut Screen,
    vault_path: &Path,
    default_keyfile: Option<&PathBuf>,
) -> LoopAction {
    match screen {
        Screen::CreateVault(state) => match key.code {
            KeyCode::Esc => return LoopAction::Quit,
            KeyCode::Tab | KeyCode::Down => {
                state.active_field = (state.active_field + 1) % 3;
            }
            KeyCode::BackTab | KeyCode::Up => {
                state.active_field = (state.active_field + 2) % 3;
            }
            KeyCode::Backspace => match state.active_field {
                0 => {
                    state.password.pop();
                }
                1 => {
                    state.confirm.pop();
                }
                _ => {
                    state.keyfile_path.pop();
                }
            },
            KeyCode::Char(c) => match state.active_field {
                0 => state.password.push(c),
                1 => state.confirm.push(c),
                _ => state.keyfile_path.push(c),
            },
            KeyCode::Enter => {
                if state.password.is_empty() {
                    state.error = Some("A senha mestra não pode estar vazia.".into());
                    return LoopAction::Continue;
                }
                if *state.password != *state.confirm {
                    state.error = Some("As senhas não conferem.".into());
                    return LoopAction::Continue;
                }
                let kf_bytes = if state.keyfile_path.trim().is_empty() {
                    None
                } else {
                    let p = PathBuf::from(state.keyfile_path.trim());
                    if p.exists() {
                        match fs::read(&p) {
                            Ok(b) => Some(Zeroizing::new(b)),
                            Err(e) => {
                                state.error =
                                    Some(format!("Não foi possível ler o arquivo-chave: {e}"));
                                return LoopAction::Continue;
                            }
                        }
                    } else {
                        let bytes = generate_keyfile_bytes();
                        if let Err(e) = write_secure_file(&p, bytes.as_ref()) {
                            state.error =
                                Some(format!("Não foi possível gravar o arquivo-chave: {e}"));
                            return LoopAction::Continue;
                        }
                        Some(Zeroizing::new(bytes.to_vec()))
                    }
                };

                match VaultSession::create(
                    vault_path.to_path_buf(),
                    state.password.as_bytes(),
                    kf_bytes.as_deref().map(|v| v.as_slice()),
                    KdfParams::default(),
                ) {
                    Ok(session) => {
                        *screen = Screen::Dashboard(DashboardState {
                            session,
                            search_query: String::new(),
                            search_focused: false,
                            selected_idx: 0,
                            show_password: false,
                            status_msg: Some((
                                "Cofre criado. Aperte 'a' para adicionar a primeira credencial."
                                    .into(),
                                Instant::now(),
                            )),
                            last_activity: Instant::now(),
                            modal: Modal::None,
                        });
                    }
                    Err(e) => state.error = Some(e.to_string()),
                }
            }
            _ => {}
        },

        Screen::Unlock(state) => match key.code {
            KeyCode::Esc => return LoopAction::Quit,
            KeyCode::Tab | KeyCode::Down if state.requires_keyfile => {
                state.active_field = (state.active_field + 1) % 2;
            }
            KeyCode::BackTab | KeyCode::Up if state.requires_keyfile => {
                state.active_field = (state.active_field + 1) % 2;
            }
            KeyCode::Backspace => match state.active_field {
                0 => {
                    state.password.pop();
                }
                _ => {
                    state.keyfile_path.pop();
                }
            },
            KeyCode::Char(c) => match state.active_field {
                0 => state.password.push(c),
                _ => state.keyfile_path.push(c),
            },
            KeyCode::Enter => {
                let kf_bytes = if state.requires_keyfile {
                    let trimmed = state.keyfile_path.trim();
                    if trimmed.is_empty() {
                        state.error = Some("Informe o caminho do arquivo-chave.".into());
                        return LoopAction::Continue;
                    }
                    match fs::read(trimmed) {
                        Ok(b) => Some(Zeroizing::new(b)),
                        Err(e) => {
                            state.error =
                                Some(format!("Não foi possível ler o arquivo-chave: {e}"));
                            return LoopAction::Continue;
                        }
                    }
                } else {
                    None
                };

                let attempt = VaultSession::open_with_2fa(
                    vault_path.to_path_buf(),
                    state.password.as_bytes(),
                    kf_bytes.as_deref().map(|v| v.as_slice()),
                    || Err(VaultError::TotpRequired),
                );
                match attempt {
                    Ok(session) => {
                        *screen = Screen::Dashboard(DashboardState {
                            session,
                            search_query: String::new(),
                            search_focused: false,
                            selected_idx: 0,
                            show_password: false,
                            status_msg: None,
                            last_activity: Instant::now(),
                            modal: Modal::None,
                        });
                    }
                    Err(VaultError::TotpRequired) => {
                        let pw =
                            std::mem::replace(&mut state.password, Zeroizing::new(String::new()));
                        *screen = Screen::Unlock2fa(Unlock2faState {
                            password: pw,
                            keyfile_bytes: kf_bytes,
                            code: String::new(),
                            error: None,
                        });
                    }
                    Err(e) => {
                        state.password.clear();
                        state.error = Some(e.unlock_message(state.requires_keyfile));
                    }
                }
            }
            _ => {}
        },

        Screen::Unlock2fa(state) => match key.code {
            KeyCode::Esc => {
                *screen = initial_screen(vault_path, default_keyfile);
            }
            KeyCode::Backspace => {
                state.code.pop();
            }
            KeyCode::Char(c) => {
                state.code.push(c);
            }
            KeyCode::Enter => {
                let code = state.code.clone();
                match VaultSession::open_with_2fa(
                    vault_path.to_path_buf(),
                    state.password.as_bytes(),
                    state.keyfile_bytes.as_deref().map(|v| v.as_slice()),
                    || Ok(code),
                ) {
                    Ok(session) => {
                        *screen = Screen::Dashboard(DashboardState {
                            session,
                            search_query: String::new(),
                            search_focused: false,
                            selected_idx: 0,
                            show_password: false,
                            status_msg: None,
                            last_activity: Instant::now(),
                            modal: Modal::None,
                        });
                    }
                    Err(e) => {
                        state.code.clear();
                        state.error = Some(e.to_string());
                    }
                }
            }
            _ => {}
        },

        Screen::Dashboard(dash) => {
            dash.last_activity = Instant::now();
            return handle_dashboard_key(key, dash);
        }
    }
    LoopAction::Continue
}

fn handle_dashboard_key(key: KeyEvent, dash: &mut DashboardState) -> LoopAction {
    // Handle active modal first
    match &mut dash.modal {
        Modal::ConfirmDelete => match key.code {
            KeyCode::Char('s' | 'S' | 'y' | 'Y') => {
                if let Some(entry) = dash.selected_entry().cloned() {
                    dash.session.data.entries.retain(|e| e.id != entry.id);
                    let _ = dash.session.save();
                    let len = dash.filtered_ids().len();
                    if dash.selected_idx >= len && len > 0 {
                        dash.selected_idx = len - 1;
                    }
                    dash.set_status(format!("Credencial \"{}\" excluída.", entry.title));
                }
                dash.modal = Modal::None;
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                dash.modal = Modal::None;
            }
            _ => {}
        },

        Modal::Generator(gen_state) => match key.code {
            KeyCode::Esc => dash.modal = Modal::None,
            KeyCode::Char('r') => {
                gen_state.password = generate_password(PasswordOptions {
                    length: gen_state.length,
                    ..Default::default()
                });
            }
            KeyCode::Char('+') | KeyCode::Up => {
                gen_state.length = (gen_state.length + 2).min(64);
                gen_state.password = generate_password(PasswordOptions {
                    length: gen_state.length,
                    ..Default::default()
                });
            }
            KeyCode::Char('-') | KeyCode::Down => {
                gen_state.length = gen_state.length.saturating_sub(2).max(8);
                gen_state.password = generate_password(PasswordOptions {
                    length: gen_state.length,
                    ..Default::default()
                });
            }
            KeyCode::Char('c') | KeyCode::Enter => {
                let msg = match copy_with_auto_clear(&gen_state.password, 20) {
                    Ok(()) => "✓ Senha copiada. Limpa em 20 s.".to_string(),
                    Err(e) => e.to_string(),
                };
                dash.modal = Modal::None;
                dash.set_status(msg);
            }
            _ => {}
        },

        Modal::Vault2fa(m) => {
            if m.recovery_codes.is_some() {
                if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
                    dash.modal = Modal::None;
                }
                return LoopAction::Continue;
            }
            let is_enabled = dash.session.data.vault_2fa.is_some();
            match key.code {
                KeyCode::Esc => dash.modal = Modal::None,
                KeyCode::Enter if is_enabled => match dash.session.disable_2fa(&m.code_input) {
                    Ok(()) => {
                        dash.modal = Modal::None;
                        dash.set_status("2FA do cofre desligado.");
                    }
                    Err(e) => {
                        m.code_input.clear();
                        m.error = Some(e.to_string());
                    }
                },
                // Recovery codes have letters and dashes.
                KeyCode::Char(c) if is_enabled => m.code_input.push(c),
                KeyCode::Backspace => {
                    m.code_input.pop();
                }
                KeyCode::Char(c) if !is_enabled && c.is_ascii_digit() => {
                    if m.code_input.len() < 6 {
                        m.code_input.push(c);
                    }
                }
                KeyCode::Enter if !is_enabled => {
                    if let Some(ref secret) = m.pending_secret {
                        if let Ok(mut cfg) = TotpConfig::from_secret(secret) {
                            cfg.issuer = Some("ByteVault".into());
                            cfg.account = Some("MasterVault".into());
                            match cfg.verify_code(&m.code_input, 1) {
                                Ok(true) => {
                                    let codes = generate_recovery_codes(8);
                                    let hashes =
                                        codes.iter().map(|c| hash_recovery_code(c)).collect();
                                    dash.session.data.vault_2fa = Some(VaultTotpSettings {
                                        config: cfg,
                                        recovery_hashes: hashes,
                                    });
                                    let _ = dash.session.save();
                                    m.recovery_codes = Some(codes);
                                    m.error = None;
                                }
                                _ => {
                                    m.code_input.clear();
                                    m.error = Some("Código 2FA incorreto.".into());
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        Modal::EntryForm(form) => {
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('g') {
                let pw = generate_password(PasswordOptions::default());
                form.password = (*pw).clone();
                form.show_password = true;
                return LoopAction::Continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p') {
                form.show_password = !form.show_password;
                return LoopAction::Continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('s') {
                save_entry_form(dash);
                return LoopAction::Continue;
            }
            match key.code {
                KeyCode::Esc => dash.modal = Modal::None,
                KeyCode::Tab | KeyCode::Down => {
                    form.active_field = (form.active_field + 1) % 9;
                }
                KeyCode::BackTab | KeyCode::Up => {
                    form.active_field = (form.active_field + 8) % 9;
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.active_field == 1 => {
                    form.category = form.category.next();
                }
                KeyCode::Enter => {
                    if form.active_field == 8 {
                        save_entry_form(dash);
                    } else {
                        form.active_field = (form.active_field + 1) % 9;
                    }
                }
                KeyCode::Backspace => {
                    active_form_field_mut(form).pop();
                }
                KeyCode::Char(c) if form.active_field != 1 => {
                    active_form_field_mut(form).push(c);
                }
                _ => {}
            }
        }

        Modal::None => {
            if dash.search_focused {
                match key.code {
                    KeyCode::Esc | KeyCode::Enter => dash.search_focused = false,
                    KeyCode::Backspace => {
                        dash.search_query.pop();
                        dash.selected_idx = 0;
                    }
                    KeyCode::Char(c) => {
                        dash.search_query.push(c);
                        dash.selected_idx = 0;
                    }
                    _ => {}
                }
                return LoopAction::Continue;
            }

            let count = dash.filtered_ids().len();
            match key.code {
                KeyCode::Char('q') => return LoopAction::Quit,
                KeyCode::Char('/') => dash.search_focused = true,
                KeyCode::Down | KeyCode::Char('j') => {
                    if count > 0 {
                        dash.selected_idx = (dash.selected_idx + 1).min(count - 1);
                        dash.show_password = false;
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    dash.selected_idx = dash.selected_idx.saturating_sub(1);
                    dash.show_password = false;
                }
                KeyCode::Char('s') => dash.show_password = !dash.show_password,
                KeyCode::Char('f') => {
                    if let Some(id) = dash.selected_entry().map(|e| e.id) {
                        if let Some(e) = dash.session.data.entries.iter_mut().find(|e| e.id == id) {
                            e.favorite = !e.favorite;
                            e.updated_at = Utc::now();
                        }
                        let _ = dash.session.save();
                    }
                }
                KeyCode::Char('c') => {
                    if let Some(entry) = dash.selected_entry() {
                        let pw = entry.password.clone();
                        match copy_with_auto_clear(&pw, 20) {
                            Ok(()) => dash.set_status("✓ Senha copiada. Limpa em 20 s."),
                            Err(e) => dash.set_status(e.to_string()),
                        }
                    }
                }
                KeyCode::Char('t') => {
                    if let Some(entry) = dash.selected_entry() {
                        if let Some(ref totp) = entry.totp {
                            match totp.current_code() {
                                Ok((code, _)) => match copy_with_auto_clear(&code, 20) {
                                    Ok(()) => {
                                        dash.set_status("✓ Código 2FA copiado. Limpa em 20 s.")
                                    }
                                    Err(e) => dash.set_status(e.to_string()),
                                },
                                Err(e) => dash.set_status(e.to_string()),
                            }
                        } else {
                            dash.set_status("Esta credencial não tem código 2FA.");
                        }
                    }
                }
                KeyCode::Char('a') => {
                    dash.modal = Modal::EntryForm(EntryFormState {
                        editing_id: None,
                        title: String::new(),
                        category: Category::Login,
                        email: String::new(),
                        username: String::new(),
                        password: String::new(),
                        show_password: false,
                        url: String::new(),
                        totp: String::new(),
                        tags: String::new(),
                        notes: String::new(),
                        active_field: 0,
                        error: None,
                    });
                }
                KeyCode::Char('e') => {
                    if let Some(entry) = dash.selected_entry().cloned() {
                        dash.modal = Modal::EntryForm(EntryFormState {
                            editing_id: Some(entry.id),
                            title: entry.title.clone(),
                            category: entry.category,
                            email: entry.email.clone().unwrap_or_default(),
                            username: entry.username.clone().unwrap_or_default(),
                            password: entry.password.clone(),
                            show_password: false,
                            url: entry.url.clone().unwrap_or_default(),
                            totp: entry.totp.clone().map(|t| t.secret).unwrap_or_default(),
                            tags: entry.tags.join(", "),
                            notes: entry.notes.clone().unwrap_or_default(),
                            active_field: 0,
                            error: None,
                        });
                    }
                }
                KeyCode::Char('d') => {
                    if dash.selected_entry().is_some() {
                        dash.modal = Modal::ConfirmDelete;
                    }
                }
                KeyCode::Char('g') => {
                    dash.modal = Modal::Generator(GeneratorState {
                        password: generate_password(PasswordOptions::default()),
                        length: 20,
                    });
                }
                KeyCode::Char('2') => {
                    if dash.session.data.vault_2fa.is_some() {
                        dash.modal = Modal::Vault2fa(Vault2faModalState {
                            pending_secret: None,
                            pending_uri: None,
                            code_input: String::new(),
                            recovery_codes: None,
                            error: None,
                        });
                    } else {
                        let secret = generate_totp_secret();
                        let mut cfg = TotpConfig::from_secret(&secret).unwrap();
                        cfg.issuer = Some("ByteVault".into());
                        cfg.account = Some("MasterVault".into());
                        let uri = cfg.to_otpauth_uri("MasterVault");
                        dash.modal = Modal::Vault2fa(Vault2faModalState {
                            pending_secret: Some(secret),
                            pending_uri: Some(uri),
                            code_input: String::new(),
                            recovery_codes: None,
                            error: None,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    LoopAction::Continue
}

fn active_form_field_mut(form: &mut EntryFormState) -> &mut String {
    match form.active_field {
        0 => &mut form.title,
        2 => &mut form.email,
        3 => &mut form.username,
        4 => &mut form.password,
        5 => &mut form.url,
        6 => &mut form.totp,
        7 => &mut form.tags,
        _ => &mut form.notes,
    }
}

fn save_entry_form(dash: &mut DashboardState) {
    let Modal::EntryForm(ref mut form) = dash.modal else {
        return;
    };
    if form.title.trim().is_empty() {
        form.error = Some("O título é obrigatório.".into());
        return;
    }
    let totp = if form.totp.trim().is_empty() {
        None
    } else {
        match TotpConfig::parse(&form.totp) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                form.error = Some(e.to_string());
                return;
            }
        }
    };

    let tags: Vec<String> = form
        .tags
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let non_empty = |s: &str| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    };

    if let Some(edit_id) = form.editing_id {
        if let Some(entry) = dash
            .session
            .data
            .entries
            .iter_mut()
            .find(|e| e.id == edit_id)
        {
            entry.title = form.title.trim().to_string();
            entry.category = form.category;
            entry.email = non_empty(&form.email);
            entry.username = non_empty(&form.username);
            entry.update_password(form.password.clone());
            entry.url = non_empty(&form.url);
            entry.totp = totp;
            entry.tags = tags;
            entry.notes = non_empty(&form.notes);
            entry.updated_at = Utc::now();
        }
        let _ = dash.session.save();
        dash.modal = Modal::None;
        dash.set_status("✓ Credencial atualizada.");
    } else {
        let mut entry = VaultEntry::new(form.title.trim().to_string(), form.password.clone());
        entry.category = form.category;
        entry.email = non_empty(&form.email);
        entry.username = non_empty(&form.username);
        entry.url = non_empty(&form.url);
        entry.totp = totp;
        entry.tags = tags;
        entry.notes = non_empty(&form.notes);
        dash.session.data.entries.push(entry);
        let _ = dash.session.save();
        dash.modal = Modal::None;
        dash.set_status("✓ Credencial adicionada.");
    }
}

fn draw_screen(f: &mut Frame, screen: &Screen, vault_path: &Path) {
    match screen {
        Screen::CreateVault(state) => draw_create_vault(f, state, vault_path),
        Screen::Unlock(state) => draw_unlock(f, state, vault_path),
        Screen::Unlock2fa(state) => draw_unlock_2fa(f, state),
        Screen::Dashboard(dash) => draw_dashboard(f, dash),
    }
}

fn draw_create_vault(f: &mut Frame, state: &CreateVaultState, vault_path: &Path) {
    let area = centered_rect(80, 90, f.area());
    let block = Block::default()
        .title(" Byte Vault · criar cofre ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let mask = |s: &str| "•".repeat(s.chars().count());
    let pw_masked = mask(&state.password);
    let confirm_masked = mask(&state.confirm);
    let mut lines = vec![
        Line::from(Span::styled(
            vault_path.display().to_string(),
            Style::default().fg(MUTED),
        )),
        Line::from(""),
        field_line("Senha mestra", &pw_masked, state.active_field == 0),
        field_line("Confirmar senha", &confirm_masked, state.active_field == 1),
        field_line(
            "Arquivo-chave (opcional)",
            &state.keyfile_path,
            state.active_field == 2,
        ),
        Line::from(""),
        Line::from(format!(
            "Força da senha: {}",
            if state.password.is_empty() {
                "-"
            } else {
                strength_label(estimate_entropy_bits(&state.password))
            }
        )),
        Line::from("Se você esquecer esta senha, ninguém consegue abrir o cofre."),
        Line::from("Com arquivo-chave, sem ele o cofre também não abre."),
        Line::from("Para ter um backup, copie o arquivo .bvlt para outro lugar."),
        Line::from(""),
        Line::from(Span::styled(
            "Tab: próximo campo · Enter: criar cofre · Esc: sair",
            Style::default().fg(MUTED),
        )),
    ];
    if let Some(ref err) = state.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(DANGER),
        )));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_unlock(f: &mut Frame, state: &UnlockState, vault_path: &Path) {
    let area = centered_rect(70, 60, f.area());
    let block = Block::default()
        .title(" Byte Vault ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let mask = "•".repeat(state.password.chars().count());
    let mut lines = vec![
        Line::from(Span::styled(
            vault_path.display().to_string(),
            Style::default().fg(MUTED),
        )),
        Line::from(Span::styled(
            if state.auto_locked {
                "● Cofre bloqueado: 5 minutos sem uso."
            } else {
                "● bloqueado"
            },
            Style::default().fg(OK),
        )),
        Line::from(""),
        field_line("Senha mestra", &mask, state.active_field == 0),
    ];
    if state.requires_keyfile {
        lines.push(field_line(
            "Arquivo-chave",
            &state.keyfile_path,
            state.active_field == 1,
        ));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Enter: desbloquear · Esc: sair",
        Style::default().fg(MUTED),
    )));
    if let Some(ref err) = state.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(DANGER),
        )));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_unlock_2fa(f: &mut Frame, state: &Unlock2faState) {
    let area = centered_rect(54, 35, f.area());
    let block = Block::default()
        .title(" Código 2FA ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let mut lines = vec![
        Line::from("Do autenticador ou um código de recuperação."),
        Line::from(""),
        field_line("Código 2FA", &state.code, true),
        Line::from(""),
        Line::from(Span::styled(
            "Enter: desbloquear · Esc: voltar",
            Style::default().fg(MUTED),
        )),
    ];
    if let Some(ref err) = state.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(DANGER),
        )));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_dashboard(f: &mut Frame, dash: &DashboardState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(f.area());

    // Header bar
    let rem_lock = AUTO_LOCK_SECS.saturating_sub(dash.last_activity.elapsed().as_secs());
    let twofa_badge = if dash.session.data.vault_2fa.is_some() {
        Span::styled(" 2FA ligado ", Style::default().fg(OK))
    } else {
        Span::styled(" 2FA desligado ", Style::default().fg(WARN))
    };
    let kf_badge = if dash.session.header.requires_keyfile {
        Span::styled("· arquivo-chave ", Style::default().fg(ACCENT))
    } else {
        Span::raw("")
    };
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " Byte Vault ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::raw(match dash.session.data.entries.len() {
            1 => "│ 1 credencial │ ".to_string(),
            n => format!("│ {n} credenciais │ "),
        }),
        twofa_badge,
        kf_badge,
        Span::styled(
            format!("│ Auto-bloqueio {:02}:{:02}", rem_lock / 60, rem_lock % 60),
            Style::default().fg(MUTED),
        ),
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(header, chunks[0]);

    // Body: left list + right detail
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
        .split(chunks[1]);

    // Left pane: search + list
    let left_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(body[0]);

    let search_style = if dash.search_focused {
        Style::default().fg(ACCENT)
    } else {
        Style::default().fg(MUTED)
    };
    let search = Paragraph::new(format!(" {}", dash.search_query)).block(
        Block::default()
            .title(" Buscar (/) ")
            .borders(Borders::ALL)
            .border_style(search_style),
    );
    f.render_widget(search, left_chunks[0]);

    let entries = dash.session.search(&dash.search_query);
    let items: Vec<ListItem> = entries
        .iter()
        .map(|e| {
            let fav = if e.favorite { "★ " } else { "  " };
            let totp_tag = if e.totp.is_some() { " [2FA]" } else { "" };
            ListItem::new(format!("{fav}{}{totp_tag}", e.title))
        })
        .collect();
    let mut list_state = ListState::default();
    if !items.is_empty() {
        list_state.select(Some(dash.selected_idx.min(items.len() - 1)));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .title(" Credenciais ")
                .borders(Borders::ALL),
        )
        .highlight_style(
            Style::default()
                .bg(SURFACE)
                .fg(TEXT)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, left_chunks[1], &mut list_state);

    // Right pane: details + live TOTP
    draw_entry_details(f, dash, body[1]);

    // Footer status
    let status_text = if let Some((ref msg, when)) = dash.status_msg {
        if when.elapsed() < Duration::from_secs(5) {
            Span::styled(msg.as_str(), Style::default().fg(OK))
        } else {
            default_keybindings_span()
        }
    } else {
        default_keybindings_span()
    };
    f.render_widget(
        Paragraph::new(Line::from(status_text)).wrap(Wrap { trim: true }),
        chunks[2],
    );

    // Modals
    match &dash.modal {
        Modal::None => {}
        Modal::ConfirmDelete => draw_confirm_delete(f, dash),
        Modal::Generator(g) => draw_generator_modal(f, g),
        Modal::EntryForm(form) => draw_entry_form(f, form),
        Modal::Vault2fa(m) => draw_vault_2fa_modal(f, dash, m),
    }
}

fn default_keybindings_span<'a>() -> Span<'a> {
    Span::styled(
        " a:Nova  e:Editar  d:Excluir  c:Copiar senha  t:Copiar 2FA  s:Mostrar  f:Favorito  g:Gerar  2:2FA do cofre  /:Buscar  q:Sair",
        Style::default().fg(MUTED),
    )
}

fn draw_entry_details(f: &mut Frame, dash: &DashboardState, area: Rect) {
    let block = Block::default().title(" Detalhes ").borders(Borders::ALL);
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(entry) = dash.selected_entry() else {
        f.render_widget(
            Paragraph::new(if dash.session.data.entries.is_empty() {
                "Nenhuma credencial ainda. Aperte 'a' para criar a primeira."
            } else {
                "Nenhuma credencial encontrada."
            }),
            inner,
        );
        return;
    };

    let pw_display = if dash.show_password {
        entry.password.clone()
    } else {
        "••••••••••••".to_string()
    };

    let tags_display = if entry.tags.is_empty() {
        "-".to_string()
    } else {
        entry.tags.join(", ")
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                &entry.title,
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("  {}", entry.category.label())),
            if entry.favorite {
                Span::styled("  ★ Favorito", Style::default().fg(WARN))
            } else {
                Span::raw("")
            },
        ]),
        Line::from(""),
        detail_line("E-mail", entry.email.as_deref().unwrap_or("-")),
        detail_line("Usuário", entry.username.as_deref().unwrap_or("-")),
        detail_line("Senha", &pw_display),
        detail_line("URL", entry.url.as_deref().unwrap_or("-")),
        detail_line("Tags", &tags_display),
        detail_line("Notas", entry.notes.as_deref().unwrap_or("-")),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "Criada em {} · Atualizada em {} · Histórico: {}",
                entry.created_at.format("%d/%m/%Y"),
                entry.updated_at.format("%d/%m/%Y %H:%M"),
                entry.password_history.len()
            ),
            Style::default().fg(MUTED),
        )),
    ];

    if let Some(ref totp) = entry.totp {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(5)])
            .split(inner);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);

        if let Ok((code, rem)) = totp.current_code() {
            let formatted = format_code(&code);
            let ratio = (rem as f64 / totp.period as f64).clamp(0.0, 1.0);
            let gauge_color = if rem <= 5 { WARN } else { OK };
            let gauge = Gauge::default()
                .block(
                    Block::default()
                        .title(" Código 2FA (t copia) ")
                        .borders(Borders::ALL),
                )
                .gauge_style(Style::default().fg(gauge_color))
                .ratio(ratio)
                .label(format!("  {formatted}   ({rem}s)"));
            f.render_widget(gauge, chunks[1]);
        }
    } else {
        lines.push(Line::from(""));
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }
}

fn draw_confirm_delete(f: &mut Frame, dash: &DashboardState) {
    let area = centered_rect(70, 50, f.area());
    f.render_widget(Clear, area);
    let title = dash
        .selected_entry()
        .map(|e| e.title.as_str())
        .unwrap_or("esta credencial");
    let p = Paragraph::new(vec![
        Line::from(""),
        Line::from(format!("Excluir \"{title}\"?")),
        Line::from(""),
        Line::from("A senha, o código 2FA e o histórico desta credencial serão apagados."),
        Line::from("Não dá para desfazer."),
        Line::from(""),
        Line::from(Span::styled(
            "s: excluir · n ou Esc: cancelar",
            Style::default().fg(MUTED),
        )),
    ])
    .wrap(Wrap { trim: false })
    .block(
        Block::default()
            .title(" Excluir credencial ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(DANGER)),
    );
    f.render_widget(p, area);
}

fn draw_generator_modal(f: &mut Frame, g: &GeneratorState) {
    let area = centered_rect(60, 32, f.area());
    f.render_widget(Clear, area);
    let bits = estimate_entropy_bits(&g.password);
    let p = Paragraph::new(vec![
        Line::from(""),
        Line::from(Span::styled(
            g.password.as_str(),
            Style::default().fg(OK).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Comprimento: {} · Entropia: {:.0} bits · {}",
            g.length,
            bits,
            strength_label(bits)
        )),
        Line::from(""),
        Line::from(Span::styled(
            "r: gerar outra · +/-: comprimento · c ou Enter: copiar · Esc: fechar",
            Style::default().fg(MUTED),
        )),
    ])
    .block(
        Block::default()
            .title(" Gerador de senhas ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT)),
    );
    f.render_widget(p, area);
}

fn draw_entry_form(f: &mut Frame, form: &EntryFormState) {
    let area = centered_rect(72, 72, f.area());
    f.render_widget(Clear, area);
    let title = if form.editing_id.is_some() {
        " Editar credencial "
    } else {
        " Nova credencial "
    };
    let cat_str = form.category.label();
    let pw_display = if form.show_password {
        form.password.clone()
    } else {
        "•".repeat(form.password.chars().count())
    };
    let mut lines = vec![
        field_line("Título *", &form.title, form.active_field == 0),
        field_line("Categoria (espaço)", cat_str, form.active_field == 1),
        field_line("E-mail", &form.email, form.active_field == 2),
        field_line("Usuário", &form.username, form.active_field == 3),
        field_line(
            "Senha",
            &pw_display,
            form.active_field == 4,
        ),
        field_line("URL", &form.url, form.active_field == 5),
        field_line("Segredo ou link 2FA", &form.totp, form.active_field == 6),
        field_line("Tags (com vírgula)", &form.tags, form.active_field == 7),
        field_line("Notas", &form.notes, form.active_field == 8),
        Line::from(""),
        Line::from(Span::styled(
            "Tab/↑↓: campos · Ctrl+G: gerar senha · Ctrl+P: mostrar senha · Ctrl+S: salvar · Esc: cancelar",
            Style::default().fg(MUTED),
        )),
    ];
    if let Some(ref err) = form.error {
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(DANGER),
        )));
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_vault_2fa_modal(f: &mut Frame, dash: &DashboardState, m: &Vault2faModalState) {
    let area = centered_rect(80, 80, f.area());
    f.render_widget(Clear, area);
    let mut lines = Vec::new();

    if let Some(ref codes) = m.recovery_codes {
        lines.push(Line::from(Span::styled(
            "✓ 2FA do cofre ligado. Guarde estes códigos de recuperação:",
            Style::default().fg(OK),
        )));
        lines.push(Line::from(""));
        for c in codes {
            lines.push(Line::from(format!("  {c}")));
        }
        lines.push(Line::from(""));
        lines.push(Line::from("Cada um vale uma vez. Enter ou Esc: fechar"));
    } else if dash.session.data.vault_2fa.is_some() {
        lines.push(Line::from("O 2FA do cofre está ligado."));
        lines.push(Line::from(""));
        lines.push(Line::from(
            "Para desligar, digite o código 2FA atual ou um de recuperação.",
        ));
        lines.push(Line::from(
            "O cofre vai abrir sem código, e os de recuperação deixam de valer.",
        ));
        lines.push(Line::from(""));
        lines.push(field_line("Código 2FA atual", &m.code_input, true));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Enter: desligar 2FA · Esc: fechar",
            Style::default().fg(MUTED),
        )));
    } else {
        lines.push(Line::from(
            "Adicione este segredo ao seu autenticador (Google Authenticator, Aegis etc.):",
        ));
        lines.push(Line::from(""));
        if let Some(ref sec) = m.pending_secret {
            lines.push(Line::from(Span::styled(
                format!("Segredo: {sec}"),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            )));
        }
        if let Some(ref uri) = m.pending_uri {
            lines.push(Line::from(Span::styled(
                format!("Link: {uri}"),
                Style::default().fg(MUTED),
            )));
        }
        lines.push(Line::from(""));
        lines.push(field_line("Código de 6 dígitos", &m.code_input, true));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Enter: ligar 2FA · Esc: cancelar",
            Style::default().fg(MUTED),
        )));
    }
    if let Some(ref err) = m.error {
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(DANGER),
        )));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" 2FA do cofre ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn field_line<'a>(label: &'a str, value: &'a str, active: bool) -> Line<'a> {
    let label_style = if active {
        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(MUTED)
    };
    let cursor = if active { "█" } else { "" };
    Line::from(vec![
        Span::styled(format!("{label:<24}: "), label_style),
        Span::raw(format!("{value}{cursor}")),
    ])
}

fn detail_line<'a>(label: &'a str, value: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{label:<10}: "), Style::default().fg(MUTED)),
        Span::raw(value),
    ])
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

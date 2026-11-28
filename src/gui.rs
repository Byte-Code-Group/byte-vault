use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use eframe::egui;
use qrcode::{Color as QrColor, QrCode};
use rfd::FileDialog;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::clipboard::copy_with_auto_clear;
use crate::crypto::{generate_keyfile_bytes, hash_recovery_code, KdfParams};
use crate::error::VaultError;
use crate::password_gen::{
    estimate_entropy_bits, generate_password, generate_recovery_codes, strength_label,
    PasswordOptions,
};
use crate::totp::{generate_totp_secret, TotpConfig};
use crate::vault::{
    write_secure_file, Category, VaultEntry, VaultSession, VaultTotpSettings,
};

const AUTO_LOCK_SECS: u64 = 300; // 5 minutes

pub fn run_gui(vault_path: PathBuf, keyfile_path: Option<PathBuf>) -> Result<(), VaultError> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1060.0, 680.0])
            .with_min_inner_size([820.0, 520.0])
            .with_title("Byte Vault — Offline Password Manager"),
        ..Default::default()
    };

    eframe::run_native(
        "Byte Vault",
        options,
        Box::new(move |cc| {
            configure_style(&cc.egui_ctx);
            Ok(Box::new(ByteVaultApp::new(vault_path, keyfile_path)))
        }),
    )
    .map_err(|e| VaultError::Io(std::io::Error::other(e.to_string())))
}

fn configure_style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_rounding = egui::Rounding::same(8.0);
    visuals.widgets.noninteractive.rounding = egui::Rounding::same(6.0);
    visuals.widgets.inactive.rounding = egui::Rounding::same(6.0);
    visuals.widgets.hovered.rounding = egui::Rounding::same(6.0);
    visuals.widgets.active.rounding = egui::Rounding::same(6.0);
    visuals.selection.bg_fill = egui::Color32::from_rgb(38, 102, 168);
    ctx.set_visuals(visuals);
}

enum AppScreen {
    CreateVault(CreateVaultState),
    Unlock(UnlockState),
    Unlock2fa(Unlock2faState),
    Dashboard(Box<DashboardState>),
}

struct CreateVaultState {
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    keyfile_path: String,
    show_passwords: bool,
    error: Option<String>,
}

struct UnlockState {
    password: Zeroizing<String>,
    keyfile_path: String,
    requires_keyfile: bool,
    show_password: bool,
    error: Option<String>,
}

struct Unlock2faState {
    password: Zeroizing<String>,
    keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
    code: String,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    All,
    Favorites,
    Category(Category),
}

struct DashboardState {
    session: VaultSession,
    search: String,
    filter: FilterMode,
    selected_id: Option<Uuid>,
    show_password: bool,
    status_toast: Option<(String, Instant)>,
    last_activity: Instant,
    entry_modal: Option<EntryModalState>,
    confirm_delete_id: Option<Uuid>,
    generator_modal: Option<GeneratorModalState>,
    twofa_modal: Option<TwoFaModalState>,
}

struct EntryModalState {
    editing_id: Option<Uuid>,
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
    favorite: bool,
    error: Option<String>,
}

struct GeneratorModalState {
    opts: PasswordOptions,
    password: Zeroizing<String>,
}

struct TwoFaModalState {
    pending_secret: Option<String>,
    pending_uri: Option<String>,
    code_input: String,
    recovery_codes: Option<Vec<String>>,
    error: Option<String>,
}

struct ByteVaultApp {
    vault_path: PathBuf,
    default_keyfile: Option<PathBuf>,
    screen: AppScreen,
}

impl ByteVaultApp {
    fn new(vault_path: PathBuf, keyfile_path: Option<PathBuf>) -> Self {
        let screen = Self::initial_screen(&vault_path, keyfile_path.as_ref());
        Self {
            vault_path,
            default_keyfile: keyfile_path,
            screen,
        }
    }

    fn initial_screen(vault_path: &PathBuf, keyfile_path: Option<&PathBuf>) -> AppScreen {
        let kf_str = keyfile_path
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        if !vault_path.exists() {
            AppScreen::CreateVault(CreateVaultState {
                password: Zeroizing::new(String::new()),
                confirm: Zeroizing::new(String::new()),
                keyfile_path: kf_str,
                show_passwords: false,
                error: None,
            })
        } else {
            let requires_keyfile = VaultSession::peek_header(vault_path)
                .map(|h| h.requires_keyfile)
                .unwrap_or(false);
            AppScreen::Unlock(UnlockState {
                password: Zeroizing::new(String::new()),
                keyfile_path: kf_str,
                requires_keyfile,
                show_password: false,
                error: None,
            })
        }
    }

    fn lock_vault(&mut self, reason: Option<String>) {
        let mut screen = Self::initial_screen(&self.vault_path, self.default_keyfile.as_ref());
        if let AppScreen::Unlock(ref mut u) = screen {
            u.error = reason;
        }
        self.screen = screen;
    }
}

impl eframe::App for ByteVaultApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Keep TOTP countdown & auto-lock timer ticking smoothly
        ctx.request_repaint_after(Duration::from_millis(250));

        // Reset inactivity timer on any pointer/key input
        let had_input = ctx.input(|i| !i.events.is_empty());
        if let AppScreen::Dashboard(ref mut dash) = self.screen {
            if had_input {
                dash.last_activity = Instant::now();
            } else if dash.last_activity.elapsed() >= Duration::from_secs(AUTO_LOCK_SECS) {
                self.lock_vault(Some("Vault auto-locked due to inactivity.".into()));
                return;
            }
        }

        match &mut self.screen {
            AppScreen::CreateVault(_) => self.ui_create_vault(ctx),
            AppScreen::Unlock(_) => self.ui_unlock(ctx),
            AppScreen::Unlock2fa(_) => self.ui_unlock_2fa(ctx),
            AppScreen::Dashboard(_) => self.ui_dashboard(ctx),
        }
    }
}

impl ByteVaultApp {
    fn ui_create_vault(&mut self, ctx: &egui::Context) {
        let AppScreen::CreateVault(state) = &mut self.screen else {
            return;
        };

        let mut created_session: Option<VaultSession> = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.heading(
                    egui::RichText::new("🔐 Byte Vault")
                        .size(28.0)
                        .strong()
                        .color(egui::Color32::from_rgb(100, 190, 255)),
                );
                ui.label("Create a new offline encrypted vault");
                ui.add_space(20.0);

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(20.0))
                    .show(ui, |ui| {
                        ui.set_max_width(480.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Vault location: {}",
                                self.vault_path.display()
                            ))
                            .small()
                            .color(egui::Color32::GRAY),
                        );
                        ui.add_space(10.0);

                        ui.label("Master Password");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut *state.password)
                                    .password(!state.show_passwords)
                                    .desired_width(360.0),
                            );
                            if ui
                                .button(if state.show_passwords { "Hide" } else { "Show" })
                                .clicked()
                            {
                                state.show_passwords = !state.show_passwords;
                            }
                        });
                        ui.add_space(8.0);

                        ui.label("Confirm Master Password");
                        ui.add(
                            egui::TextEdit::singleline(&mut *state.confirm)
                                .password(!state.show_passwords)
                                .desired_width(360.0),
                        );
                        ui.add_space(12.0);

                        ui.label("Keyfile (Optional cryptographic 2FA)");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut state.keyfile_path)
                                    .hint_text("Leave empty for password-only")
                                    .desired_width(240.0),
                            );
                            if ui.button("Browse...").clicked() {
                                if let Some(p) = FileDialog::new().pick_file() {
                                    state.keyfile_path = p.display().to_string();
                                }
                            }
                            if ui.button("New...").clicked() {
                                if let Some(p) =
                                    FileDialog::new().set_file_name("vault.key").save_file()
                                {
                                    state.keyfile_path = p.display().to_string();
                                }
                            }
                        });

                        if let Some(ref err) = state.error {
                            ui.add_space(10.0);
                            ui.colored_label(egui::Color32::LIGHT_RED, err);
                        }

                        ui.add_space(16.0);
                        let submit = ui
                            .add_sized(
                                [360.0, 34.0],
                                egui::Button::new("Create Encrypted Vault"),
                            )
                            .clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if submit {
                            if state.password.is_empty() {
                                state.error = Some("Master password cannot be empty.".into());
                            } else if *state.password != *state.confirm {
                                state.error = Some("Passwords do not match.".into());
                            } else {
                                let kf_result = if state.keyfile_path.trim().is_empty() {
                                    Ok(None)
                                } else {
                                    let p = PathBuf::from(state.keyfile_path.trim());
                                    if p.exists() {
                                        fs::read(&p).map(|b| Some(Zeroizing::new(b))).map_err(VaultError::Io)
                                    } else {
                                        let bytes = generate_keyfile_bytes();
                                        write_secure_file(&p, bytes.as_ref())
                                            .map(|()| Some(Zeroizing::new(bytes.to_vec())))
                                    }
                                };

                                match kf_result {
                                    Ok(kf_bytes) => {
                                        match VaultSession::create(
                                            self.vault_path.clone(),
                                            state.password.as_bytes(),
                                            kf_bytes.as_deref().map(|v| v.as_slice()),
                                            KdfParams::default(),
                                        ) {
                                            Ok(session) => created_session = Some(session),
                                            Err(e) => state.error = Some(e.to_string()),
                                        }
                                    }
                                    Err(e) => state.error = Some(e.to_string()),
                                }
                            }
                        }
                    });
            });
        });

        if let Some(session) = created_session {
            self.screen = AppScreen::Dashboard(Box::new(DashboardState::new(
                session,
                Some("Vault created! Click '+ New Entry' to add your first login.".into()),
            )));
        }
    }

    fn ui_unlock(&mut self, ctx: &egui::Context) {
        let AppScreen::Unlock(state) = &mut self.screen else {
            return;
        };

        let mut next_screen: Option<AppScreen> = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(50.0);
            ui.vertical_centered(|ui| {
                ui.heading(
                    egui::RichText::new("🔐 Byte Vault")
                        .size(28.0)
                        .strong()
                        .color(egui::Color32::from_rgb(100, 190, 255)),
                );
                ui.label("Offline Password Manager & 2FA Authenticator");
                ui.add_space(20.0);

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(20.0))
                    .show(ui, |ui| {
                        ui.set_max_width(460.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("Vault: {}", self.vault_path.display()))
                                    .small()
                                    .color(egui::Color32::GRAY),
                            );
                            if ui.small_button("Switch...").clicked() {
                                if let Some(p) = FileDialog::new()
                                    .add_filter("Byte Vault", &["bvlt"])
                                    .pick_file()
                                {
                                    self.vault_path = p;
                                    state.requires_keyfile = VaultSession::peek_header(&self.vault_path)
                                        .map(|h| h.requires_keyfile)
                                        .unwrap_or(false);
                                    state.error = None;
                                }
                            }
                        });
                        ui.add_space(10.0);

                        ui.label("Master Password");
                        ui.horizontal(|ui| {
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut *state.password)
                                    .password(!state.show_password)
                                    .desired_width(340.0),
                            );
                            if state.password.is_empty() && !state.requires_keyfile {
                                resp.request_focus();
                            }
                            if ui
                                .button(if state.show_password { "Hide" } else { "Show" })
                                .clicked()
                            {
                                state.show_password = !state.show_password;
                            }
                        });

                        if state.requires_keyfile {
                            ui.add_space(10.0);
                            ui.label("Keyfile (Required)");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.keyfile_path)
                                        .desired_width(310.0),
                                );
                                if ui.button("Browse...").clicked() {
                                    if let Some(p) = FileDialog::new().pick_file() {
                                        state.keyfile_path = p.display().to_string();
                                    }
                                }
                            });
                        }

                        if let Some(ref err) = state.error {
                            ui.add_space(10.0);
                            ui.colored_label(egui::Color32::LIGHT_RED, err);
                        }

                        ui.add_space(16.0);
                        let unlock_clicked = ui
                            .add_sized([340.0, 34.0], egui::Button::new("Unlock Vault"))
                            .clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if unlock_clicked {
                            let kf_bytes = if state.requires_keyfile {
                                let trimmed = state.keyfile_path.trim();
                                if trimmed.is_empty() {
                                    state.error = Some("Keyfile path is required.".into());
                                    return;
                                }
                                match fs::read(trimmed) {
                                    Ok(b) => Some(Zeroizing::new(b)),
                                    Err(e) => {
                                        state.error = Some(format!("Cannot read keyfile: {e}"));
                                        return;
                                    }
                                }
                            } else {
                                None
                            };

                            match VaultSession::open_with_2fa(
                                self.vault_path.clone(),
                                state.password.as_bytes(),
                                kf_bytes.as_deref().map(|v| v.as_slice()),
                                || Err(VaultError::TotpRequired),
                            ) {
                                Ok(session) => {
                                    next_screen = Some(AppScreen::Dashboard(Box::new(
                                        DashboardState::new(session, None),
                                    )));
                                }
                                Err(VaultError::TotpRequired) => {
                                    let pw = std::mem::replace(
                                        &mut state.password,
                                        Zeroizing::new(String::new()),
                                    );
                                    next_screen = Some(AppScreen::Unlock2fa(Unlock2faState {
                                        password: pw,
                                        keyfile_bytes: kf_bytes,
                                        code: String::new(),
                                        error: None,
                                    }));
                                }
                                Err(e) => {
                                    state.password.clear();
                                    state.error = Some(e.to_string());
                                }
                            }
                        }
                    });
            });
        });

        if let Some(s) = next_screen {
            self.screen = s;
        }
    }

    fn ui_unlock_2fa(&mut self, ctx: &egui::Context) {
        let AppScreen::Unlock2fa(state) = &mut self.screen else {
            return;
        };

        let mut next_screen: Option<AppScreen> = None;
        let mut go_back = false;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(70.0);
            ui.vertical_centered(|ui| {
                ui.heading("🛡️ Two-Factor Authentication");
                ui.add_space(16.0);
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(20.0))
                    .show(ui, |ui| {
                        ui.set_max_width(400.0);
                        ui.label("Enter your 6-digit TOTP code or a recovery code:");
                        ui.add_space(8.0);
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut state.code)
                                .hint_text("123456 or ABCD-EFGH-IJKL")
                                .desired_width(300.0),
                        );
                        if state.code.is_empty() {
                            resp.request_focus();
                        }
                        if let Some(ref err) = state.error {
                            ui.add_space(8.0);
                            ui.colored_label(egui::Color32::LIGHT_RED, err);
                        }
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui.button("← Back").clicked() {
                                go_back = true;
                            }
                            let verify = ui.button("Verify & Unlock").clicked()
                                || ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if verify {
                                let code = state.code.clone();
                                match VaultSession::open_with_2fa(
                                    self.vault_path.clone(),
                                    state.password.as_bytes(),
                                    state.keyfile_bytes.as_deref().map(|v| v.as_slice()),
                                    || Ok(code),
                                ) {
                                    Ok(session) => {
                                        next_screen = Some(AppScreen::Dashboard(Box::new(
                                            DashboardState::new(session, None),
                                        )));
                                    }
                                    Err(e) => {
                                        state.code.clear();
                                        state.error = Some(e.to_string());
                                    }
                                }
                            }
                        });
                    });
            });
        });

        if go_back {
            self.lock_vault(None);
        } else if let Some(s) = next_screen {
            self.screen = s;
        }
    }

    fn ui_dashboard(&mut self, ctx: &egui::Context) {
        let mut should_lock = false;

        {
            let AppScreen::Dashboard(dash) = &mut self.screen else {
                return;
            };

            // Top Toolbar
            egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.heading(
                        egui::RichText::new("🔐 Byte Vault")
                            .strong()
                            .color(egui::Color32::from_rgb(100, 190, 255)),
                    );
                    ui.separator();

                    ui.add(
                        egui::TextEdit::singleline(&mut dash.search)
                            .hint_text("🔍 Search logins, emails, tags...")
                            .desired_width(220.0),
                    );
                    if !dash.search.is_empty() && ui.button("✕").clicked() {
                        dash.search.clear();
                    }

                    ui.separator();
                    if ui.button("➕ New Entry").clicked() {
                        dash.entry_modal = Some(EntryModalState::new_empty());
                    }
                    if ui.button("🔑 Generator").clicked() {
                        let opts = PasswordOptions::default();
                        dash.generator_modal = Some(GeneratorModalState {
                            opts,
                            password: generate_password(opts),
                        });
                    }
                    let twofa_label = if dash.session.data.vault_2fa.is_some() {
                        "🛡️ 2FA: ON"
                    } else {
                        "🛡️ 2FA: OFF"
                    };
                    if ui.button(twofa_label).clicked() {
                        dash.open_twofa_modal();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("🔒 Lock").clicked() {
                            should_lock = true;
                        }
                        let rem = AUTO_LOCK_SECS
                            .saturating_sub(dash.last_activity.elapsed().as_secs());
                        ui.label(
                            egui::RichText::new(format!("Auto-lock {:02}:{:02}", rem / 60, rem % 60))
                                .small()
                                .color(egui::Color32::GRAY),
                        );
                    });
                });

                // Category filter strip
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut dash.filter, FilterMode::All, "All");
                    ui.selectable_value(&mut dash.filter, FilterMode::Favorites, "★ Favorites");
                    for &cat in Category::all() {
                        ui.selectable_value(
                            &mut dash.filter,
                            FilterMode::Category(cat),
                            cat.to_string(),
                        );
                    }
                });
                ui.add_space(4.0);
            });

            // Bottom Toast / Status Bar
            egui::TopBottomPanel::bottom("bottom_bar").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let count = dash.session.data.entries.len();
                    ui.label(
                        egui::RichText::new(format!("{count} entries"))
                            .small()
                            .color(egui::Color32::GRAY),
                    );
                    if dash.session.header.requires_keyfile {
                        ui.separator();
                        ui.label(
                            egui::RichText::new("Keyfile Protected")
                                .small()
                                .color(egui::Color32::from_rgb(100, 190, 255)),
                        );
                    }
                    if let Some((ref msg, when)) = dash.status_toast {
                        if when.elapsed() < Duration::from_secs(5) {
                            ui.separator();
                            ui.colored_label(egui::Color32::LIGHT_GREEN, msg);
                        }
                    }
                });
            });

            // Left Sidebar: Entry List
            egui::SidePanel::left("entry_list")
                .default_width(290.0)
                .min_width(220.0)
                .show(ctx, |ui| {
                    ui.add_space(6.0);
                    let entries = dash.filtered_entries();
                    if entries.is_empty() {
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                egui::RichText::new("No entries match.")
                                    .color(egui::Color32::GRAY),
                            );
                        });
                        return;
                    }

                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for entry in entries {
                            let is_selected = dash.selected_id == Some(entry.id);
                            let fav = if entry.favorite { "★ " } else { "" };
                            let twofa = if entry.totp.is_some() { "  [2FA]" } else { "" };
                            let subtitle = entry
                                .email
                                .as_deref()
                                .or(entry.username.as_deref())
                                .unwrap_or("");

                            let label = if subtitle.is_empty() {
                                format!("{fav}{}{twofa}", entry.title)
                            } else {
                                format!("{fav}{}{twofa}\n  {subtitle}", entry.title)
                            };

                            if ui.selectable_label(is_selected, label).clicked() {
                                dash.selected_id = Some(entry.id);
                                dash.show_password = false;
                            }
                        }
                    });
                });

            // Central Panel: Entry Details
            egui::CentralPanel::default().show(ctx, |ui| {
                dash.ui_entry_details(ui);
            });

            // Modals
            dash.ui_modals(ctx);
        }

        if should_lock {
            self.lock_vault(None);
        }
    }
}

impl DashboardState {
    fn new(session: VaultSession, toast: Option<String>) -> Self {
        let first_id = session.search("").first().map(|e| e.id);
        Self {
            session,
            search: String::new(),
            filter: FilterMode::All,
            selected_id: first_id,
            show_password: false,
            status_toast: toast.map(|m| (m, Instant::now())),
            last_activity: Instant::now(),
            entry_modal: None,
            confirm_delete_id: None,
            generator_modal: None,
            twofa_modal: None,
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    fn filtered_entries(&self) -> Vec<VaultEntry> {
        self.session
            .search(&self.search)
            .into_iter()
            .filter(|e| match self.filter {
                FilterMode::All => true,
                FilterMode::Favorites => e.favorite,
                FilterMode::Category(c) => e.category == c,
            })
            .cloned()
            .collect()
    }

    fn selected_entry(&self) -> Option<VaultEntry> {
        let id = self.selected_id?;
        self.session
            .data
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
    }

    fn open_twofa_modal(&mut self) {
        if self.session.data.vault_2fa.is_some() {
            self.twofa_modal = Some(TwoFaModalState {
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
            self.twofa_modal = Some(TwoFaModalState {
                pending_secret: Some(secret),
                pending_uri: Some(uri),
                code_input: String::new(),
                recovery_codes: None,
                error: None,
            });
        }
    }

    fn ui_entry_details(&mut self, ui: &mut egui::Ui) {
        let Some(entry) = self.selected_entry() else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    egui::RichText::new("Select an entry or click '➕ New Entry' to get started.")
                        .color(egui::Color32::GRAY),
                );
            });
            return;
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(8.0);
            // Header row
            ui.horizontal(|ui| {
                ui.heading(&entry.title);
                ui.label(
                    egui::RichText::new(format!("[{}]", entry.category))
                        .color(egui::Color32::from_rgb(100, 190, 255)),
                );
                if ui
                    .button(if entry.favorite { "★" } else { "☆" })
                    .on_hover_text("Toggle favorite")
                    .clicked()
                {
                    if let Some(e) = self
                        .session
                        .data
                        .entries
                        .iter_mut()
                        .find(|e| e.id == entry.id)
                    {
                        e.favorite = !e.favorite;
                        e.updated_at = Utc::now();
                    }
                    let _ = self.session.save();
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("🗑️ Delete").clicked() {
                        self.confirm_delete_id = Some(entry.id);
                    }
                    if ui.button("✏️ Edit").clicked() {
                        self.entry_modal = Some(EntryModalState::from_entry(&entry));
                    }
                });
            });

            ui.separator();
            ui.add_space(8.0);

            if let Some(ref email) = entry.email {
                if self.ui_copy_row(ui, "Email", email) {
                    self.copy_secret(email, "Email copied (auto-clears in 20s)");
                }
            }
            if let Some(ref user) = entry.username {
                if self.ui_copy_row(ui, "Username", user) {
                    self.copy_secret(user, "Username copied (auto-clears in 20s)");
                }
            }

            // Password row
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Password:")
                        .strong()
                        .color(egui::Color32::LIGHT_GRAY),
                );
                let pw_text = if self.show_password {
                    entry.password.as_str()
                } else {
                    "••••••••••••"
                };
                ui.monospace(pw_text);
                if ui
                    .button(if self.show_password { "Hide" } else { "Show" })
                    .clicked()
                {
                    self.show_password = !self.show_password;
                }
                if ui.button("📋 Copy").clicked() {
                    self.copy_secret(&entry.password, "Password copied (auto-clears in 20s)");
                }
                let bits = estimate_entropy_bits(&entry.password);
                ui.label(
                    egui::RichText::new(format!("({:.0} bits · {})", bits, strength_label(bits)))
                        .small()
                        .color(egui::Color32::GRAY),
                );
            });
            ui.add_space(6.0);

            if let Some(ref url) = entry.url {
                if self.ui_copy_row(ui, "URL", url) {
                    self.copy_secret(url, "URL copied");
                }
            }

            // Live 2FA TOTP Card
            if let Some(ref totp) = entry.totp {
                ui.add_space(10.0);
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(14.0))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("🛡️ Two-Factor Authentication (TOTP)")
                                .strong()
                                .color(egui::Color32::from_rgb(120, 220, 140)),
                        );
                        ui.add_space(6.0);
                        if let Ok((code, rem)) = totp.current_code() {
                            let formatted = if code.len() == 6 {
                                format!("{} {}", &code[..3], &code[3..])
                            } else {
                                code.clone()
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(formatted)
                                        .monospace()
                                        .size(26.0)
                                        .strong(),
                                );
                                ui.add_space(12.0);
                                if ui.button("📋 Copy 2FA").clicked() {
                                    self.copy_secret(&code, "TOTP code copied (auto-clears in 20s)");
                                }
                            });
                            let progress = (rem as f32 / totp.period as f32).clamp(0.0, 1.0);
                            ui.add(
                                egui::ProgressBar::new(progress)
                                    .text(format!("Expires in {rem}s"))
                                    .desired_width(300.0),
                            );
                        }
                    });
                ui.add_space(10.0);
            }

            if !entry.tags.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Tags:")
                            .strong()
                            .color(egui::Color32::LIGHT_GRAY),
                    );
                    ui.label(entry.tags.join(", "));
                });
                ui.add_space(6.0);
            }

            if let Some(ref notes) = entry.notes {
                ui.label(
                    egui::RichText::new("Notes:")
                        .strong()
                        .color(egui::Color32::LIGHT_GRAY),
                );
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.label(notes);
                });
                ui.add_space(8.0);
            }

            if !entry.password_history.is_empty() {
                ui.collapsing(
                    format!("Password History ({})", entry.password_history.len()),
                    |ui| {
                        for h in &entry.password_history {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(
                                        h.changed_at.format("%Y-%m-%d %H:%M").to_string(),
                                    )
                                    .small()
                                    .color(egui::Color32::GRAY),
                                );
                                ui.monospace("••••••••");
                                if ui.small_button("Copy").clicked() {
                                    self.copy_secret(
                                        &h.password,
                                        "Historical password copied (auto-clears in 20s)",
                                    );
                                }
                            });
                        }
                    },
                );
            }

            ui.add_space(12.0);
            ui.label(
                egui::RichText::new(format!(
                    "Created: {}  ·  Updated: {}",
                    entry.created_at.format("%Y-%m-%d %H:%M"),
                    entry.updated_at.format("%Y-%m-%d %H:%M")
                ))
                .small()
                .color(egui::Color32::GRAY),
            );
        });
    }

    fn ui_copy_row(&self, ui: &mut egui::Ui, label: &str, value: &str) -> bool {
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(format!("{label}:"))
                    .strong()
                    .color(egui::Color32::LIGHT_GRAY),
            );
            ui.label(value);
            if ui.small_button("📋 Copy").clicked() {
                clicked = true;
            }
        });
        ui.add_space(4.0);
        clicked
    }

    fn copy_secret(&mut self, secret: &str, ok_msg: &str) {
        match copy_with_auto_clear(secret, 20) {
            Ok(()) => self.set_toast(format!("✓ {ok_msg}")),
            Err(e) => self.set_toast(format!("Clipboard error: {e}")),
        }
    }

    fn ui_modals(&mut self, ctx: &egui::Context) {
        // 1. Delete confirmation
        if let Some(del_id) = self.confirm_delete_id {
            let mut close = false;
            let mut confirm = false;
            egui::Window::new("Confirm Delete")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Are you sure you want to permanently delete this entry?");
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui
                            .button(egui::RichText::new("Delete").color(egui::Color32::LIGHT_RED))
                            .clicked()
                        {
                            confirm = true;
                        }
                    });
                });
            if confirm {
                self.session.data.entries.retain(|e| e.id != del_id);
                let _ = self.session.save();
                self.selected_id = self.filtered_entries().first().map(|e| e.id);
                self.confirm_delete_id = None;
                self.set_toast("Entry deleted.");
            } else if close {
                self.confirm_delete_id = None;
            }
        }

        // 2. Password generator modal
        if let Some(mut gen_modal) = self.generator_modal.take() {
            let mut open = true;
            let mut copied_pw: Option<String> = None;
            egui::Window::new("🔑 Password Generator")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(gen_modal.password.as_str())
                                .monospace()
                                .size(16.0)
                                .color(egui::Color32::LIGHT_GREEN),
                        );
                    });
                    let bits = estimate_entropy_bits(&gen_modal.password);
                    ui.label(format!(
                        "Entropy: {:.0} bits ({})",
                        bits,
                        strength_label(bits)
                    ));
                    ui.add_space(8.0);

                    let mut changed = false;
                    changed |= ui
                        .add(egui::Slider::new(&mut gen_modal.opts.length, 8..=64).text("Length"))
                        .changed();
                    changed |= ui
                        .checkbox(&mut gen_modal.opts.uppercase, "Uppercase (A-Z)")
                        .changed();
                    changed |= ui
                        .checkbox(&mut gen_modal.opts.lowercase, "Lowercase (a-z)")
                        .changed();
                    changed |= ui
                        .checkbox(&mut gen_modal.opts.digits, "Digits (0-9)")
                        .changed();
                    changed |= ui
                        .checkbox(&mut gen_modal.opts.symbols, "Symbols (!@#$...)")
                        .changed();
                    changed |= ui
                        .checkbox(
                            &mut gen_modal.opts.exclude_ambiguous,
                            "Exclude ambiguous (I, l, 1, O, 0)",
                        )
                        .changed();

                    if changed {
                        gen_modal.password = generate_password(gen_modal.opts);
                    }

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("🔄 Regenerate").clicked() {
                            gen_modal.password = generate_password(gen_modal.opts);
                        }
                        if ui.button("📋 Copy").clicked() {
                            copied_pw = Some((*gen_modal.password).clone());
                        }
                    });
                });
            if let Some(pw) = copied_pw {
                self.copy_secret(&pw, "Generated password copied (auto-clears in 20s)");
            }
            if open {
                self.generator_modal = Some(gen_modal);
            }
        }

        // 3. Add / Edit Entry modal
        if let Some(mut form) = self.entry_modal.take() {
            let mut open = true;
            let mut saved_id: Option<Uuid> = None;
            let title_text = if form.editing_id.is_some() {
                "✏️ Edit Credential"
            } else {
                "➕ New Credential"
            };

            egui::Window::new(title_text)
                .open(&mut open)
                .collapsible(false)
                .resizable(true)
                .default_width(460.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    egui::Grid::new("entry_form_grid")
                        .num_columns(2)
                        .spacing([10.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Title *");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.title).desired_width(300.0),
                            );
                            ui.end_row();

                            ui.label("Category");
                            egui::ComboBox::from_id_salt("cat_combo")
                                .selected_text(form.category.to_string())
                                .show_ui(ui, |ui| {
                                    for &c in Category::all() {
                                        ui.selectable_value(&mut form.category, c, c.to_string());
                                    }
                                });
                            ui.end_row();

                            ui.label("Email");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.email).desired_width(300.0),
                            );
                            ui.end_row();

                            ui.label("Username");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.username).desired_width(300.0),
                            );
                            ui.end_row();

                            ui.label("Password");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut form.password)
                                        .password(!form.show_password)
                                        .desired_width(190.0),
                                );
                                if ui
                                    .button(if form.show_password { "Hide" } else { "Show" })
                                    .clicked()
                                {
                                    form.show_password = !form.show_password;
                                }
                                if ui.button("🎲 Gen").clicked() {
                                    let pw = generate_password(PasswordOptions::default());
                                    form.password = (*pw).clone();
                                }
                            });
                            ui.end_row();

                            ui.label("URL");
                            ui.add(egui::TextEdit::singleline(&mut form.url).desired_width(300.0));
                            ui.end_row();

                            ui.label("TOTP Secret / URI");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.totp)
                                    .hint_text("Base32 secret or otpauth://...")
                                    .desired_width(300.0),
                            );
                            ui.end_row();

                            ui.label("Tags");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.tags)
                                    .hint_text("work, finance, dev")
                                    .desired_width(300.0),
                            );
                            ui.end_row();

                            ui.label("Favorite");
                            ui.checkbox(&mut form.favorite, "Pin to favorites");
                            ui.end_row();

                            ui.label("Notes");
                            ui.add(
                                egui::TextEdit::multiline(&mut form.notes)
                                    .desired_rows(3)
                                    .desired_width(300.0),
                            );
                            ui.end_row();
                        });

                    if let Some(ref err) = form.error {
                        ui.add_space(6.0);
                        ui.colored_label(egui::Color32::LIGHT_RED, err);
                    }

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() {
                            if form.title.trim().is_empty() {
                                form.error = Some("Title is required.".into());
                            } else {
                                let totp_res = if form.totp.trim().is_empty() {
                                    Ok(None)
                                } else {
                                    TotpConfig::parse(&form.totp).map(Some)
                                };
                                match totp_res {
                                    Ok(totp) => {
                                        let id = self.apply_entry_form(&form, totp);
                                        saved_id = Some(id);
                                    }
                                    Err(e) => form.error = Some(e.to_string()),
                                }
                            }
                        }
                    });
                });

            if let Some(id) = saved_id {
                self.selected_id = Some(id);
                self.set_toast("✓ Entry saved.");
            } else if open {
                self.entry_modal = Some(form);
            }
        }

        // 4. Vault 2FA Modal (with graphical QR Code!)
        if let Some(mut m) = self.twofa_modal.take() {
            let mut open = true;
            let mut close_now = false;
            let mut toast_msg: Option<String> = None;

            egui::Window::new("🛡️ Vault Two-Factor Authentication")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(400.0);
                    if let Some(ref codes) = m.recovery_codes {
                        ui.colored_label(
                            egui::Color32::LIGHT_GREEN,
                            "✓ Vault 2FA Enabled! Save these one-time recovery codes:",
                        );
                        ui.add_space(8.0);
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            for c in codes {
                                ui.monospace(c);
                            }
                        });
                        ui.add_space(8.0);
                        if ui.button("Done").clicked() {
                            close_now = true;
                        }
                    } else if self.session.data.vault_2fa.is_some() {
                        ui.label("Vault-level TOTP 2FA is currently ENABLED.");
                        if let Some(ref twofa) = self.session.data.vault_2fa {
                            ui.label(format!(
                                "Remaining recovery codes: {}",
                                twofa.recovery_hashes.len()
                            ));
                        }
                        ui.add_space(12.0);
                        if ui
                            .button(
                                egui::RichText::new("Disable Vault 2FA")
                                    .color(egui::Color32::LIGHT_RED),
                            )
                            .clicked()
                        {
                            self.session.data.vault_2fa = None;
                            let _ = self.session.save();
                            toast_msg = Some("Vault 2FA disabled.".into());
                            close_now = true;
                        }
                    } else {
                        ui.label("Scan this QR code with your authenticator app:");
                        ui.add_space(8.0);
                        if let Some(ref uri) = m.pending_uri {
                            draw_qr_code(ui, uri, 5.0);
                        }
                        if let Some(ref sec) = m.pending_secret {
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label("Secret:");
                                ui.monospace(sec);
                                if ui.small_button("Copy").clicked() {
                                    let _ = copy_with_auto_clear(sec, 20);
                                }
                            });
                        }
                        ui.add_space(10.0);
                        ui.label("Enter 6-digit verification code:");
                        ui.add(
                            egui::TextEdit::singleline(&mut m.code_input)
                                .hint_text("123456")
                                .desired_width(140.0),
                        );
                        if let Some(ref err) = m.error {
                            ui.colored_label(egui::Color32::LIGHT_RED, err);
                        }
                        ui.add_space(8.0);
                        if ui.button("Verify & Enable").clicked() {
                            if let Some(ref secret) = m.pending_secret {
                                if let Ok(mut cfg) = TotpConfig::from_secret(secret) {
                                    cfg.issuer = Some("ByteVault".into());
                                    cfg.account = Some("MasterVault".into());
                                    match cfg.verify_code(&m.code_input, 1) {
                                        Ok(true) => {
                                            let codes = generate_recovery_codes(8);
                                            let hashes = codes
                                                .iter()
                                                .map(|c| hash_recovery_code(c))
                                                .collect();
                                            self.session.data.vault_2fa = Some(VaultTotpSettings {
                                                config: cfg,
                                                recovery_hashes: hashes,
                                            });
                                            let _ = self.session.save();
                                            m.recovery_codes = Some(codes);
                                            m.error = None;
                                        }
                                        _ => {
                                            m.code_input.clear();
                                            m.error = Some("Invalid code. Try again.".into());
                                        }
                                    }
                                }
                            }
                        }
                    }
                });

            if let Some(msg) = toast_msg {
                self.set_toast(msg);
            }
            if open && !close_now {
                self.twofa_modal = Some(m);
            }
        }
    }

    fn apply_entry_form(&mut self, form: &EntryModalState, totp: Option<TotpConfig>) -> Uuid {
        let non_empty = |s: &str| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        };
        let tags: Vec<String> = form
            .tags
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let id = if let Some(edit_id) = form.editing_id {
            if let Some(entry) = self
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
                entry.favorite = form.favorite;
                entry.updated_at = Utc::now();
            }
            edit_id
        } else {
            let mut entry = VaultEntry::new(form.title.trim().to_string(), form.password.clone());
            entry.category = form.category;
            entry.email = non_empty(&form.email);
            entry.username = non_empty(&form.username);
            entry.url = non_empty(&form.url);
            entry.totp = totp;
            entry.tags = tags;
            entry.notes = non_empty(&form.notes);
            entry.favorite = form.favorite;
            let new_id = entry.id;
            self.session.data.entries.push(entry);
            new_id
        };

        let _ = self.session.save();
        id
    }
}

impl EntryModalState {
    fn new_empty() -> Self {
        Self {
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
            favorite: false,
            error: None,
        }
    }

    fn from_entry(entry: &VaultEntry) -> Self {
        Self {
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
            favorite: entry.favorite,
            error: None,
        }
    }
}

fn draw_qr_code(ui: &mut egui::Ui, data: &str, module_px: f32) {
    let Ok(code) = QrCode::new(data.as_bytes()) else {
        return;
    };
    let width = code.width();
    let quiet = 2usize;
    let total = width + quiet * 2;
    let size = egui::vec2(total as f32 * module_px, total as f32 * module_px);

    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, egui::Color32::WHITE);

    let colors = code.to_colors();
    for y in 0..width {
        for x in 0..width {
            if colors[y * width + x] == QrColor::Dark {
                let min = egui::pos2(
                    rect.min.x + (x + quiet) as f32 * module_px,
                    rect.min.y + (y + quiet) as f32 * module_px,
                );
                let cell = egui::Rect::from_min_size(min, egui::vec2(module_px, module_px));
                painter.rect_filled(cell, 0.0, egui::Color32::BLACK);
            }
        }
    }
}

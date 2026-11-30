//! Localization — English/Russian
//!
//! App settings (language + theme) are persisted together in
//! %LOCALAPPDATA%\AIVPN\settings.json. Legacy lang.txt is migrated on first load.

use crate::appearance::{ColorScheme, UiLayout};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Ru,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default = "default_lang")]
    pub lang: Lang,
    #[serde(default = "default_dark")]
    pub dark_mode: bool,
    #[serde(default)]
    pub ui_layout: UiLayout,
    #[serde(default)]
    pub color_scheme: Option<ColorScheme>,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub adaptive_level: u8,
    #[serde(default)]
    pub dns_proxy: String,
    #[serde(default = "default_preferred_mask")]
    pub preferred_mask: String,
    #[serde(default)]
    pub connect_on_startup: bool,
    // Advanced/operator bootstrap discovery — lets a client with no working
    // aivpn:// key yet discover a server/mask via signed multi-channel fallback.
    #[serde(default)]
    pub bootstrap_cdn_url: String,
    #[serde(default)]
    pub bootstrap_telegram_token: String,
    #[serde(skip)]
    pub(crate) unreadable_token: Option<String>,
    #[serde(default)]
    pub bootstrap_telegram_chat: String,
    #[serde(default)]
    pub bootstrap_github: String,
    #[serde(default)]
    pub server_signing_key: String,
    // Polymorphic per-session mask variant (§3). Takes precedence over
    // preferred_mask when enabled and preferred_mask is a concrete preset.
    #[serde(default)]
    pub polymorphic_mask: bool,
    // Crowdsourced mask feedback opt-ins (§2).
    #[serde(default)]
    pub share_mask_feedback: bool,
    #[serde(default)]
    pub receive_mask_hints: bool,
    #[serde(default)]
    pub country_code: String,
}

fn default_lang() -> Lang {
    Lang::En
}
fn default_dark() -> bool {
    true
}
fn default_preferred_mask() -> String {
    "auto".to_string()
}

fn settings_path() -> PathBuf {
    crate::local_data_dir()
        .unwrap_or_default()
        .join("AIVPN")
        .join("settings.json")
}

impl AppSettings {
    pub fn effective_color_scheme(&self) -> ColorScheme {
        self.color_scheme.unwrap_or(if self.dark_mode {
            ColorScheme::Dark
        } else {
            ColorScheme::Light
        })
    }

    pub fn load() -> Self {
        let path = settings_path();
        if path.exists() {
            if let Ok(data) = std::fs::read_to_string(&path) {
                if let Ok(mut s) = serde_json::from_str::<AppSettings>(&data) {
                    // MEDIUM: the Telegram bootstrap bot token is a real credential
                    // (grants control of the bootstrap-distribution bot) that used to
                    // be stored in plaintext here, unlike the connection key — which
                    // is DPAPI-encrypted in keys.json. Decrypt it the same way,
                    // transparently migrating any legacy-plaintext value (mirrors
                    // KeyStorage::load()'s handling of legacy plaintext keys below).
                    let mut needs_save = false;
                    if !s.bootstrap_telegram_token.is_empty() {
                        match crate::key_storage::unprotect_bootstrap_token(
                            &s.bootstrap_telegram_token,
                        ) {
                            Ok(decrypted) => {
                                if decrypted == s.bootstrap_telegram_token {
                                    // Didn't change → base64 decode failed → legacy
                                    // plaintext. Re-encrypt on the immediate save below.
                                    needs_save = true;
                                } else {
                                    s.bootstrap_telegram_token = decrypted;
                                }
                            }
                            Err(e) => {
                                crate::vpn_manager::gui_log(&format!(
                                    "Недоступен сохраненный токен bootstrap: {e}"
                                ));
                                s.unreadable_token =
                                    Some(std::mem::take(&mut s.bootstrap_telegram_token));
                            }
                        }
                    }
                    if needs_save {
                        if let Err(error) = s.save() {
                            crate::vpn_manager::gui_log(&error);
                        }
                    }
                    return s;
                }
            }
        }
        // Migrate from legacy lang.txt
        let lang_txt = crate::local_data_dir()
            .unwrap_or_default()
            .join("AIVPN")
            .join("lang.txt");
        let lang = if let Ok(v) = std::fs::read_to_string(lang_txt) {
            match v.trim() {
                "ru" => Lang::Ru,
                _ => Lang::En,
            }
        } else {
            Lang::En
        };
        AppSettings {
            lang,
            dark_mode: true,
            ui_layout: UiLayout::FluentDesktop,
            color_scheme: Some(ColorScheme::System),
            kill_switch: false,
            adaptive_level: 0,
            dns_proxy: String::new(),
            preferred_mask: "auto".to_string(),
            connect_on_startup: false,
            bootstrap_cdn_url: String::new(),
            bootstrap_telegram_token: String::new(),
            unreadable_token: None,
            bootstrap_telegram_chat: String::new(),
            bootstrap_github: String::new(),
            server_signing_key: String::new(),
            polymorphic_mask: false,
            share_mask_feedback: false,
            receive_mask_hints: false,
            country_code: String::new(),
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let path = settings_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut on_disk = self.clone();
        if !on_disk.bootstrap_telegram_token.is_empty() {
            on_disk.bootstrap_telegram_token = crate::key_storage::protect_key(
                &on_disk.bootstrap_telegram_token,
            )
            .map_err(|e| format!("Cannot encrypt bootstrap token; settings were not saved: {e}"))?;
        } else if let Some(stored) = &self.unreadable_token {
            on_disk.bootstrap_telegram_token.clone_from(stored);
        }
        let json = serde_json::to_vec_pretty(&on_disk).map_err(|e| e.to_string())?;
        let nonce = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            aivpn_common::crypto::random_bytes(16),
        );
        let tmp = path.with_extension(format!("{nonce}.tmp"));
        use std::io::Write;
        let write = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut file| file.write_all(&json).and_then(|_| file.sync_all()));
        if let Err(error) = write {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Cannot save settings: {error}"));
        }
        if let Err(error) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Cannot save settings: {error}"));
        }
        Ok(())
    }
}

impl Lang {
    pub fn label(&self) -> &'static str {
        match self {
            Lang::En => "EN",
            Lang::Ru => "RU",
        }
    }
}

/// Translate a key to current language
pub fn t(lang: Lang, key: &str) -> &'static str {
    match (lang, key) {
        // Status
        (Lang::En, "status") => "Status",
        (Lang::Ru, "status") => "Статус",
        (Lang::En, "connected") => "Connected",
        (Lang::Ru, "connected") => "Подключено",
        (Lang::En, "disconnected") => "Disconnected",
        (Lang::Ru, "disconnected") => "Отключено",
        (Lang::En, "connecting") => "Connecting...",
        (Lang::Ru, "connecting") => "Подключение...",
        (Lang::En, "disconnecting") => "Disconnecting...",
        (Lang::Ru, "disconnecting") => "Отключение...",

        // Buttons
        (Lang::En, "connect") => "Connect",
        (Lang::Ru, "connect") => "Подключить",
        (Lang::En, "disconnect") => "Disconnect",
        (Lang::Ru, "disconnect") => "Отключить",

        // Keys
        (Lang::En, "keys") => "Connection Keys",
        (Lang::Ru, "keys") => "Ключи подключения",
        (Lang::En, "copy") => "Copy",
        (Lang::Ru, "copy") => "Копировать",
        (Lang::En, "add_key") => "Add Key",
        (Lang::Ru, "add_key") => "Добавить ключ",
        (Lang::En, "key_name") => "Name",
        (Lang::Ru, "key_name") => "Название",
        (Lang::En, "key_value") => "Key (aivpn://...)",
        (Lang::Ru, "key_value") => "Ключ (aivpn://...)",
        (Lang::En, "save") => "Save",
        (Lang::Ru, "save") => "Сохранить",
        (Lang::En, "cancel") => "Cancel",
        (Lang::Ru, "cancel") => "Отмена",
        (Lang::En, "delete") => "Delete",
        (Lang::Ru, "delete") => "Удалить",
        (Lang::En, "edit") => "Edit",
        (Lang::Ru, "edit") => "Изм.",
        (Lang::En, "no_keys") => "No keys added",
        (Lang::Ru, "no_keys") => "Ключи не добавлены",

        // Traffic
        (Lang::En, "traffic") => "Traffic",
        (Lang::Ru, "traffic") => "Трафик",
        (Lang::En, "downloaded") => "Downloaded",
        (Lang::Ru, "downloaded") => "Получено",
        (Lang::En, "uploaded") => "Uploaded",
        (Lang::Ru, "uploaded") => "Отправлено",

        // Options
        (Lang::En, "full_tunnel") => "Route all traffic through VPN",
        (Lang::Ru, "full_tunnel") => "Весь трафик через VPN",
        (Lang::En, "proxy_mode") => "Proxy mode (no admin rights)",
        (Lang::Ru, "proxy_mode") => "Прокси-режим (без прав адм.)",
        (Lang::En, "proxy_addr") => "Listen address",
        (Lang::Ru, "proxy_addr") => "Адрес прослушивания",
        (Lang::En, "exclude_routes") => "Exclude routes (one CIDR per line)",
        (Lang::Ru, "exclude_routes") => "Исключить маршруты (по одному CIDR)",
        (Lang::En, "exclude_routes_hint") => "e.g. 192.168.1.0/24",
        (Lang::Ru, "exclude_routes_hint") => "напр. 192.168.1.0/24",
        (Lang::En, "include_routes") => "Include routes only (one CIDR per line)",
        (Lang::Ru, "include_routes") => "Только эти маршруты (по одному CIDR)",
        (Lang::En, "include_routes_hint") => "e.g. 10.0.0.0/8 — leave empty to route everything",
        (Lang::Ru, "include_routes_hint") => "напр. 10.0.0.0/8 — оставьте пустым, чтобы маршрутизировать всё",

        // Misc
        (Lang::En, "show") => "Show",
        (Lang::Ru, "show") => "Показать",
        (Lang::En, "quit") => "Quit",
        (Lang::Ru, "quit") => "Выход",
        (Lang::En, "version") => "Version",
        (Lang::Ru, "version") => "Версия",
        (Lang::En, "no_key_selected") => "Select a key first",
        (Lang::Ru, "no_key_selected") => "Сначала выберите ключ",
        (Lang::En, "client_not_found") => "Client binary not found",
        (Lang::Ru, "client_not_found") => "Клиент не найден",

        // Recording
        (Lang::En, "record_new_mask") => "Record New Mask",
        (Lang::Ru, "record_new_mask") => "Записать новую маску",
        (Lang::En, "record_service_name") => "Service name",
        (Lang::Ru, "record_service_name") => "Имя сервиса",
        (Lang::En, "stop_recording") => "Stop Recording",
        (Lang::Ru, "stop_recording") => "Остановить запись",
        (Lang::En, "recording_ready") => "Ready to record",
        (Lang::Ru, "recording_ready") => "Готово к записи",
        (Lang::En, "recording_starting") => "Starting recording...",
        (Lang::Ru, "recording_starting") => "Запуск записи...",
        (Lang::En, "recording_active") => "Recording in progress — use the service normally",
        (Lang::Ru, "recording_active") => "Запись идёт — используйте сервис",
        (Lang::En, "recording_stopping") => "Stopping recording...",
        (Lang::Ru, "recording_stopping") => "Остановка записи...",
        (Lang::En, "recording_analyzing") => "Server analyzing traffic...",
        (Lang::Ru, "recording_analyzing") => "Сервер анализирует трафик...",
        (Lang::En, "recording_success") => "Mask recorded",
        (Lang::Ru, "recording_success") => "Маска записана",
        (Lang::En, "recording_failed") => "Recording failed",
        (Lang::Ru, "recording_failed") => "Запись не удалась",
        (Lang::En, "recording_self_test_failed") => "Self-test failed",
        (Lang::Ru, "recording_self_test_failed") => "Самотест не пройден",
        (Lang::En, "dismiss") => "Dismiss",
        (Lang::Ru, "dismiss") => "Закрыть",

        // Kill-switch
        (Lang::En, "kill_switch") => "Kill Switch (block traffic if VPN drops)",
        (Lang::Ru, "kill_switch") => "Kill Switch (блок трафика при разрыве VPN)",

        // DNS proxy
        (Lang::En, "dns_proxy") => "DNS Proxy (leave empty to disable)",
        (Lang::Ru, "dns_proxy") => "DNS-прокси (пусто — отключено)",

        // Adaptive / diagnostics
        (Lang::En, "adaptive_mode") => "Adaptive Mode",
        (Lang::Ru, "adaptive_mode") => "Адаптивный режим",
        (Lang::En, "adaptive_hint") => "Initial keepalive/FEC: Off 8s/off, Light 6s/1:16, Aggressive 4s/1:8, Satellite 15s/1:4. Then adjusted to link quality; masking stays active.",
        (Lang::Ru, "adaptive_hint") => "Начальные keepalive/FEC: Off 8с/выкл., Light 6с/1:16, Aggressive 4с/1:8, Satellite 15с/1:4. Далее по качеству канала; маска остается активной.",
        (Lang::En, "mask_hint") => "Traffic camouflage — auto picks the best profile",
        (Lang::Ru, "mask_hint") => "Маскировка трафика — auto выбирает лучший профиль",
        (Lang::En, "dns_hint") => "Route DNS through the tunnel to prevent leaks",
        (Lang::Ru, "dns_hint") => "Направить DNS через туннель для защиты от утечек",
        (Lang::En, "startup_hint") => "Launch VPN automatically when Windows starts",
        (Lang::Ru, "startup_hint") => "Автозапуск VPN при старте Windows",

        // No-traffic warning
        (Lang::En, "no_traffic_warn") => {
            "Tunnel up, no traffic. Check aivpn-client.exe and server."
        }
        (Lang::Ru, "no_traffic_warn") => {
            "Туннель активен, трафика нет. Проверьте aivpn-client.exe и сервер."
        }

        // Assigned VPN IP (HIGH #2, client parity): live value from the
        // client's traffic.stats `ip:` field, updated on a server pool
        // re-home — not the connection key's static one-time-parsed IP.
        (Lang::En, "vpn_ip_label") => "IP",
        (Lang::Ru, "vpn_ip_label") => "IP",

        // 3c: bootstrap-fallback indicator — live value from the client's
        // traffic.stats `fallback:` key (this GUI's child stdout is piped to
        // Stdio::null(), so unlike Linux it can't read the client's
        // "AIVPN-STATUS bootstrap-fallback" stdout line directly).
        (Lang::En, "bootstrap_fallback_label") => "Using built-in mask (fallback)",
        (Lang::Ru, "bootstrap_fallback_label") => "Встроенная маска (аварийный режим)",

        // Tray connect/disconnect
        (Lang::En, "tray_connect") => "Connect",
        (Lang::Ru, "tray_connect") => "Подключить",
        (Lang::En, "tray_disconnect") => "Disconnect",
        (Lang::Ru, "tray_disconnect") => "Отключить",

        // Mask profile
        (Lang::En, "mask_profile") => "Mask Profile",
        (Lang::Ru, "mask_profile") => "Профиль маски",

        // Autostart
        (Lang::En, "connect_on_startup") => "Connect on Windows startup",
        (Lang::Ru, "connect_on_startup") => "Запускать при старте Windows",

        // mTLS certificate
        (Lang::En, "mtls_cert_path") => "mTLS Certificate path (optional)",
        (Lang::Ru, "mtls_cert_path") => "Путь к mTLS-сертификату (необязательно)",
        (Lang::En, "mtls_cert_hint") => "C:\\path\\to\\cert.pem",
        (Lang::Ru, "mtls_cert_hint") => "C:\\путь\\к\\cert.pem",

        // Diagnostics / benchmark
        (Lang::En, "run_benchmark") => "Run Benchmark",
        (Lang::Ru, "run_benchmark") => "Тест скорости",
        (Lang::En, "bench_limited") => "Speed is limited by the test method; link capacity may be higher.",
        (Lang::Ru, "bench_limited") => "Скорость ограничена методом теста; пропускная способность канала может быть выше.",
        (Lang::En, "bench_running") => "Running...",
        (Lang::Ru, "bench_running") => "Выполняется...",

        // Bootstrap descriptor discovery (advanced/operator use)
        (Lang::En, "bootstrap_section") => "Bootstrap discovery (advanced)",
        (Lang::Ru, "bootstrap_section") => "Обнаружение сервера (доп.)",
        (Lang::En, "bootstrap_hint") => "For operators only. Finds a server/mask via signed CDN/Telegram/GitHub channels when you don't have a working aivpn:// key yet.",
        (Lang::Ru, "bootstrap_hint") => "Только для операторов. Поиск сервера/маски через подписанные каналы CDN/Telegram/GitHub, если рабочего ключа aivpn:// ещё нет.",
        (Lang::En, "bootstrap_cdn_url") => "CDN bootstrap URL",
        (Lang::Ru, "bootstrap_cdn_url") => "CDN URL для bootstrap",
        (Lang::En, "bootstrap_telegram_token") => "Telegram bootstrap bot token",
        (Lang::Ru, "bootstrap_telegram_token") => "Токен Telegram-бота для bootstrap",
        (Lang::En, "bootstrap_telegram_chat") => "Telegram bootstrap chat/channel ID (optional)",
        (Lang::Ru, "bootstrap_telegram_chat") => "ID чата/канала Telegram для bootstrap (необязательно)",
        (Lang::En, "bootstrap_github") => "GitHub bootstrap repo (owner/repo)",
        (Lang::Ru, "bootstrap_github") => "GitHub-репозиторий для bootstrap (owner/repo)",
        (Lang::En, "server_signing_key") => "Server signing public key (base64)",
        (Lang::Ru, "server_signing_key") => "Публичный ключ подписи сервера (base64)",

        // Polymorphic per-session mask variant
        (Lang::En, "polymorphic_mask") => "Polymorphic (per-session unique)",
        (Lang::Ru, "polymorphic_mask") => "Полиморфная (уникальна для сессии)",
        (Lang::En, "polymorphic_mask_hint") => {
            "Requests a unique per-session variant of the selected mask preset"
        }
        (Lang::Ru, "polymorphic_mask_hint") => {
            "Запрашивает уникальный для сессии вариант выбранного профиля маски"
        }

        // Crowdsourced mask feedback (opt-in)
        (Lang::En, "mask_feedback_section") => "Crowdsourced mask feedback (optional)",
        (Lang::Ru, "mask_feedback_section") => "Общая статистика по маскам (необязательно)",
        (Lang::En, "mask_feedback_hint") => {
            "Helps everyone pick working masks faster. No fine-grained location ever leaves the client."
        }
        (Lang::Ru, "mask_feedback_hint") => {
            "Помогает всем быстрее находить рабочие маски. Точное местоположение никогда не покидает клиент."
        }
        (Lang::En, "share_mask_feedback") => "Share blocked-mask feedback",
        (Lang::Ru, "share_mask_feedback") => "Делиться данными о заблокированных масках",
        (Lang::En, "receive_mask_hints") => "Receive mask hints for my region",
        (Lang::Ru, "receive_mask_hints") => "Получать подсказки по маскам для моего региона",
        (Lang::En, "country_code") => "Country code (ISO 3166-1 alpha-2, e.g. DE)",
        (Lang::Ru, "country_code") => "Код страны (ISO 3166-1 alpha-2, напр. DE)",

        // Admin panel (P3.4) — in-tunnel client management, Admin role only
        (Lang::En, "admin_panel") => "Admin — Clients",
        (Lang::Ru, "admin_panel") => "Админ — Клиенты",
        (Lang::En, "admin_refresh") => "Refresh",
        (Lang::Ru, "admin_refresh") => "Обновить",
        (Lang::En, "admin_loading") => "Loading…",
        (Lang::Ru, "admin_loading") => "Загрузка…",
        (Lang::En, "admin_no_clients") => "No clients registered",
        (Lang::Ru, "admin_no_clients") => "Клиенты не зарегистрированы",
        (Lang::En, "admin_one_time_badge") => "one-time",
        (Lang::Ru, "admin_one_time_badge") => "разовый",
        (Lang::En, "admin_expires") => "Expires",
        (Lang::Ru, "admin_expires") => "Истекает",
        (Lang::En, "admin_key_qr") => "Key / QR",
        (Lang::Ru, "admin_key_qr") => "Ключ / QR",
        (Lang::En, "admin_reset_device") => "Reset device",
        (Lang::Ru, "admin_reset_device") => "Сбросить устройство",
        (Lang::En, "admin_revoke") => "Revoke",
        (Lang::Ru, "admin_revoke") => "Отозвать",
        (Lang::En, "admin_add_client") => "Add client",
        (Lang::Ru, "admin_add_client") => "Добавить клиента",
        (Lang::En, "admin_one_time") => "One-time enrollment (bind first connecting device)",
        (Lang::Ru, "admin_one_time") => {
            "Разовая привязка (первое подключённое устройство)"
        }
        (Lang::En, "admin_expiry_hint") => "Expiry (RFC3339, optional)",
        (Lang::Ru, "admin_expiry_hint") => "Срок действия (RFC3339, необязательно)",
        (Lang::En, "admin_enabled") => "Enabled",
        (Lang::Ru, "admin_enabled") => "Включён",
        (Lang::En, "admin_status_header") => "Server status",
        (Lang::Ru, "admin_status_header") => "Статус сервера",
        (Lang::En, "admin_status_clients") => "Clients enabled/total",
        (Lang::Ru, "admin_status_clients") => "Клиентов включено/всего",
        (Lang::En, "admin_status_kernel") => "Kernel module",
        (Lang::Ru, "admin_status_kernel") => "Kernel-модуль",
        (Lang::En, "admin_save_key_file") => "Save key to file",
        (Lang::Ru, "admin_save_key_file") => "Сохранить ключ в файл",
        (Lang::En, "admin_show_qr") => "Show QR",
        (Lang::Ru, "admin_show_qr") => "Показать QR",
        (Lang::En, "admin_save_qr_file") => "Save QR to file",
        (Lang::Ru, "admin_save_qr_file") => "Сохранить QR в файл",
        (Lang::En, "admin_saved_to") => "Saved to",
        (Lang::Ru, "admin_saved_to") => "Сохранено в",
        (Lang::En, "admin_revoke_confirm_title") => "Revoke client?",
        (Lang::Ru, "admin_revoke_confirm_title") => "Отозвать клиента?",
        (Lang::En, "admin_revoke_confirm_body") => "Permanently revoke and disconnect",
        (Lang::Ru, "admin_revoke_confirm_body") => "Безвозвратно отозвать и отключить",
        (Lang::En, "admin_revoke_confirm_warn") => {
            "This cannot be undone. The client's key stops working immediately."
        }
        (Lang::Ru, "admin_revoke_confirm_warn") => {
            "Это необратимо. Ключ клиента перестанет работать немедленно."
        }

        // G-A1: Viewer read-only admin-panel badge
        (Lang::En, "admin_view_only") => "View only",
        (Lang::Ru, "admin_view_only") => "Только просмотр",

        // G-A2: audit-log panel (Viewer + Admin, GET-only)
        (Lang::En, "admin_audit_panel") => "Audit log",
        (Lang::Ru, "admin_audit_panel") => "Журнал аудита",
        (Lang::En, "admin_audit_no_entries") => "No audit entries",
        (Lang::Ru, "admin_audit_no_entries") => "Нет записей аудита",
        (Lang::En, "admin_audit_chain_verified") => "chain verified",
        (Lang::Ru, "admin_audit_chain_verified") => "цепочка подтверждена",
        (Lang::En, "admin_audit_chain_broken") => "chain BROKEN",
        (Lang::Ru, "admin_audit_chain_broken") => "ЦЕПОЧКА НАРУШЕНА",

        // Per-client exit node (B3) — Admin edit, shown to Viewer read-only
        (Lang::En, "admin_exit_node") => "Exit node",
        (Lang::Ru, "admin_exit_node") => "Узел выхода",
        (Lang::En, "admin_exit_node_hint") => "Exit node (optional, host:port — empty = global default)",
        (Lang::Ru, "admin_exit_node_hint") => {
            "Узел выхода (необязательно, host:port — пусто = глобальный по умолчанию)"
        }

        // G-B1: exit-node picker (ComboBox sourced from GET /pool/nodes)
        (Lang::En, "admin_exit_node_default") => "(default)",
        (Lang::Ru, "admin_exit_node_default") => "(по умолчанию)",
        (Lang::En, "admin_exit_node_custom") => "Custom…",
        (Lang::Ru, "admin_exit_node_custom") => "Другой…",
        (Lang::En, "admin_exit_node_live_hint") => {
            "Per-client exit node applies live, no reconnect needed. The global default (set on the server) only takes effect after a restart."
        }
        (Lang::Ru, "admin_exit_node_live_hint") => {
            "Персональный узел выхода клиента применяется вживую, без переподключения. Глобальный узел по умолчанию (на сервере) вступает в силу только после рестарта."
        }

        // Pool topology view (B3) — Viewer + Admin
        (Lang::En, "admin_pool_section") => "Pool topology",
        (Lang::Ru, "admin_pool_section") => "Топология пула",
        (Lang::En, "admin_pool_transport") => "Transport",
        (Lang::Ru, "admin_pool_transport") => "Транспорт",
        (Lang::En, "admin_pool_connected") => "Connected",
        (Lang::Ru, "admin_pool_connected") => "Подключено",
        (Lang::En, "admin_pool_converged") => "Converged",
        (Lang::Ru, "admin_pool_converged") => "Синхронизировано",
        (Lang::En, "admin_pool_no_nodes") => "No pool nodes",
        (Lang::Ru, "admin_pool_no_nodes") => "Узлы пула отсутствуют",
        (Lang::En, "admin_pool_verified") => "verified",
        (Lang::Ru, "admin_pool_verified") => "подтверждён",
        (Lang::En, "admin_pool_revoked") => "revoked",
        (Lang::Ru, "admin_pool_revoked") => "отозван",
        (Lang::En, "admin_pool_last_seen") => "Last seen",
        (Lang::Ru, "admin_pool_last_seen") => "Последний раз в сети",
        (Lang::En, "admin_device_bound") => "Device binding enabled",
        (Lang::Ru, "admin_device_bound") => "Включена привязка к устройству",
        (Lang::En, "admin_pool_diverged") => "Pool databases have diverged",
        (Lang::Ru, "admin_pool_diverged") => "Базы узлов пула различаются",
        (Lang::En, "admin_pool_partition_conflict") => {
            "⚠ Partition conflict: a peer claims the same VPN-IP partition as this node"
        }
        (Lang::Ru, "admin_pool_partition_conflict") => {
            "⚠ Конфликт партиции: пир заявляет ту же партицию VPN-IP, что и этот узел"
        }
        (Lang::En, "admin_pool_subnet_mismatch") => {
            "⚠ Subnet mismatch: a peer disagrees on the VPN subnet"
        }
        (Lang::Ru, "admin_pool_subnet_mismatch") => {
            "⚠ Несовпадение подсети: пир не согласен с VPN-подсетью"
        }

        // G-A3: Server Settings (Admin only) — apply-with-rollback for the
        // active mask (per-client) and the global default exit node.
        (Lang::En, "admin_settings_panel") => "Server Settings",
        (Lang::Ru, "admin_settings_panel") => "Настройки сервера",
        (Lang::En, "admin_settings_mask_section") => "Active mask",
        (Lang::Ru, "admin_settings_mask_section") => "Активная маска",
        (Lang::En, "admin_settings_mask_client_label") => "Client",
        (Lang::Ru, "admin_settings_mask_client_label") => "Клиент",
        (Lang::En, "admin_settings_mask_no_clients") => {
            "No clients loaded — refresh the client list above first"
        }
        (Lang::Ru, "admin_settings_mask_no_clients") => {
            "Клиенты не загружены — сначала обновите список клиентов выше"
        }
        (Lang::En, "admin_settings_mask_id_label") => "Mask ID",
        (Lang::Ru, "admin_settings_mask_id_label") => "ID маски",
        (Lang::En, "admin_settings_mask_id_hint") => "e.g. webrtc_zoom_v3",
        (Lang::Ru, "admin_settings_mask_id_hint") => "напр. webrtc_zoom_v3",
        (Lang::En, "admin_settings_exit_section") => "Global exit node (pool default)",
        (Lang::Ru, "admin_settings_exit_section") => "Глобальный узел выхода (по умолчанию)",
        (Lang::En, "admin_settings_exit_restart_hint") => {
            "Applies after the server process restarts — not live."
        }
        (Lang::Ru, "admin_settings_exit_restart_hint") => {
            "Применяется после рестарта процесса сервера — не вживую."
        }
        (Lang::En, "admin_settings_exit_none") => "(none)",
        (Lang::Ru, "admin_settings_exit_none") => "(нет)",
        (Lang::En, "admin_settings_apply") => "Apply",
        (Lang::Ru, "admin_settings_apply") => "Применить",
        (Lang::En, "admin_settings_confirm") => "Confirm",
        (Lang::Ru, "admin_settings_confirm") => "Подтвердить",
        (Lang::En, "admin_settings_pending_banner") => {
            "Confirm within the time shown or this change is rolled back automatically"
        }
        (Lang::Ru, "admin_settings_pending_banner") => {
            "Подтвердите за отведённое время, иначе изменение будет автоматически откачено"
        }
        (Lang::En, "admin_settings_rolled_back") => {
            "Not confirmed in time — the change was rolled back."
        }
        (Lang::Ru, "admin_settings_rolled_back") => {
            "Не подтверждено вовремя — изменение откачено."
        }

        // C3: SSH server-install wizard — entry point + form + progress
        (Lang::En, "ssh_wizard_open_btn") => "Install server via SSH",
        (Lang::Ru, "ssh_wizard_open_btn") => "Установить сервер по SSH",
        (Lang::En, "ssh_wizard_title") => "SSH server install",
        (Lang::Ru, "ssh_wizard_title") => "Установка сервера по SSH",
        (Lang::En, "ssh_host") => "Host",
        (Lang::Ru, "ssh_host") => "Хост",
        (Lang::En, "ssh_port") => "Port",
        (Lang::Ru, "ssh_port") => "Порт",
        (Lang::En, "ssh_user") => "User",
        (Lang::Ru, "ssh_user") => "Пользователь",
        (Lang::En, "ssh_auth_password") => "Password",
        (Lang::Ru, "ssh_auth_password") => "Пароль",
        (Lang::En, "ssh_auth_key") => "Private key",
        (Lang::Ru, "ssh_auth_key") => "Приватный ключ",
        (Lang::En, "ssh_password") => "SSH password",
        (Lang::Ru, "ssh_password") => "Пароль SSH",
        (Lang::En, "ssh_key_path") => "Key file path",
        (Lang::Ru, "ssh_key_path") => "Путь к файлу ключа",
        (Lang::En, "ssh_key_passphrase") => "Key passphrase (optional)",
        (Lang::Ru, "ssh_key_passphrase") => "Пароль ключа (необязательно)",
        (Lang::En, "ssh_mode_docker") => "Install via Docker (default: systemd)",
        (Lang::Ru, "ssh_mode_docker") => "Установить через Docker (по умолчанию: systemd)",
        (Lang::En, "ssh_server_ip") => "Server public IP (optional)",
        (Lang::Ru, "ssh_server_ip") => "Публичный IP сервера (необязательно)",
        (Lang::En, "ssh_server_port") => "Server port (optional)",
        (Lang::Ru, "ssh_server_port") => "Порт сервера (необязательно)",
        (Lang::En, "ssh_bind_device") => "Bind this device (create an admin client for it)",
        (Lang::Ru, "ssh_bind_device") => "Привязать это устройство (создать для него admin-клиента)",
        (Lang::En, "ssh_show_script_btn") => "Show script",
        (Lang::Ru, "ssh_show_script_btn") => "Показать скрипт",
        (Lang::En, "ssh_probe_btn") => "Connect & get fingerprint",
        (Lang::Ru, "ssh_probe_btn") => "Подключиться и получить отпечаток",
        (Lang::En, "ssh_fingerprint_label") => "Host key fingerprint:",
        (Lang::Ru, "ssh_fingerprint_label") => "Отпечаток ключа хоста:",
        (Lang::En, "ssh_trust_checkbox") => "I trust this fingerprint",
        (Lang::Ru, "ssh_trust_checkbox") => "Доверяю этому отпечатку",
        (Lang::En, "ssh_install_btn") => "Install",
        (Lang::Ru, "ssh_install_btn") => "Установить",
        (Lang::En, "ssh_installing") => "Installing…",
        (Lang::Ru, "ssh_installing") => "Установка…",
        (Lang::En, "ssh_install_done_ok") => "Install finished successfully.",
        (Lang::Ru, "ssh_install_done_ok") => "Установка успешно завершена.",
        (Lang::En, "ssh_install_done_error") => "Install failed — see the log above.",
        (Lang::Ru, "ssh_install_done_error") => "Установка завершилась с ошибкой — см. журнал выше.",
        (Lang::En, "ssh_import_profile_btn") => "Import profile",
        (Lang::Ru, "ssh_import_profile_btn") => "Импортировать профиль",
        (Lang::En, "ssh_import_profile_done") => "Profile imported automatically.",
        (Lang::Ru, "ssh_import_profile_done") => "Профиль импортирован автоматически.",
        // G-C1: shown only if the automatic import itself failed (retry path)
        (Lang::En, "ssh_import_profile_retry_hint") => {
            "Automatic import failed — you can retry it manually:"
        }
        (Lang::Ru, "ssh_import_profile_retry_hint") => {
            "Автоматический импорт не удался — можно повторить вручную:"
        }
        (Lang::En, "ssh_wizard_close_btn") => "Close",
        (Lang::Ru, "ssh_wizard_close_btn") => "Закрыть",
        (Lang::En, "ssh_script_title") => "install-server.sh",
        (Lang::Ru, "ssh_script_title") => "install-server.sh",
        (Lang::En, "ssh_script_sha256") => "SHA256:",
        (Lang::Ru, "ssh_script_sha256") => "SHA256:",

        // C3/GAP-G3: server binary source (default GitHub Releases / custom
        // URL / local file) — mirrors ssh_install_cmd.rs's RunArgs
        // --binary-file/--binary-url flags.
        (Lang::En, "ssh_binary_source_label") => "Server binary",
        (Lang::Ru, "ssh_binary_source_label") => "Бинарь сервера",
        (Lang::En, "ssh_binary_source_default") => "Default (GitHub Releases)",
        (Lang::Ru, "ssh_binary_source_default") => "По умолчанию (GitHub Releases)",
        (Lang::En, "ssh_binary_source_url") => "Custom URL",
        (Lang::Ru, "ssh_binary_source_url") => "Произвольный URL",
        (Lang::En, "ssh_binary_source_file") => "Local file",
        (Lang::Ru, "ssh_binary_source_file") => "Локальный файл",
        (Lang::En, "ssh_binary_url_label") => "Binary URL",
        (Lang::Ru, "ssh_binary_url_label") => "URL бинаря",
        (Lang::En, "ssh_binary_file_label") => "Local binary path",
        (Lang::Ru, "ssh_binary_file_label") => "Путь к локальному бинарю",

        // Default fallback
        (_, _) => "???",
    }
}

#[cfg(test)]
mod appearance_settings_tests {
    use super::*;
    use crate::appearance::{ColorScheme, UiLayout};

    #[test]
    fn legacy_theme_and_network_preferences_survive_layout_migration() {
        let settings: AppSettings = serde_json::from_str(r#"{"lang":"ru","dark_mode":false,"kill_switch":true,"dns_proxy":"127.0.0.1:5353","connect_on_startup":true,"preferred_mask":"quic_https_v2"}"#).unwrap();
        assert_eq!(settings.ui_layout, UiLayout::FluentDesktop);
        assert_eq!(settings.effective_color_scheme(), ColorScheme::Light);
        assert!(settings.kill_switch && settings.connect_on_startup);
        assert_eq!(settings.dns_proxy, "127.0.0.1:5353");
        assert_eq!(settings.preferred_mask, "quic_https_v2");
    }

    #[test]
    fn unknown_appearance_does_not_discard_saved_network_settings() {
        let settings: AppSettings = serde_json::from_str(r#"{"ui_layout":"future","color_scheme":"future","lang":"ru","adaptive_level":3,"dns_proxy":"127.0.0.1:5353"}"#).unwrap();
        assert_eq!(settings.ui_layout, UiLayout::FluentDesktop);
        assert_eq!(settings.effective_color_scheme(), ColorScheme::System);
        assert_eq!(settings.adaptive_level, 3);
        assert_eq!(settings.dns_proxy, "127.0.0.1:5353");
        assert_eq!(settings.lang, Lang::Ru);
    }

    #[test]
    fn appearance_roundtrip_preserves_all_other_preferences() {
        let mut settings: AppSettings = serde_json::from_str(r#"{"lang":"ru","kill_switch":true,"adaptive_level":2,"dns_proxy":"127.0.0.1:5353","preferred_mask":"quic_https_v2","connect_on_startup":true,"bootstrap_cdn_url":"https://example.invalid/bootstrap","country_code":"RU"}"#).unwrap();
        let before = serde_json::to_value(&settings).unwrap();
        settings.ui_layout = UiLayout::Compact;
        settings.color_scheme = Some(ColorScheme::Dark);
        let bytes = serde_json::to_vec(&settings).unwrap();
        let loaded: AppSettings = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(loaded.ui_layout, UiLayout::Compact);
        assert_eq!(loaded.effective_color_scheme(), ColorScheme::Dark);
        let mut after = serde_json::to_value(loaded).unwrap();
        for field in ["ui_layout", "color_scheme"] {
            after[field] = before[field].clone();
        }
        assert_eq!(after, before);
    }
}

#[cfg(test)]
mod token_storage_tests {
    use super::*;

    #[test]
    fn unrelated_edits_preserve_unavailable_token_until_explicit_removal() {
        let path = settings_path();
        let opaque = "opaque-dpapi-fixture";
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let value = serde_json::json!({ "bootstrap_telegram_token": opaque });
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();

        let mut settings = AppSettings::load();
        assert!(settings.bootstrap_telegram_token.is_empty());
        settings.kill_switch = true;
        settings.save().unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["bootstrap_telegram_token"], opaque);
        assert_eq!(saved["kill_switch"], true);

        settings.unreadable_token = None;
        settings.save().unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(saved["bootstrap_telegram_token"], "");
    }
}

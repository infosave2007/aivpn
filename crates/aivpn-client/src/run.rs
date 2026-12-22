//! Всё, что делает клиент, без привязки к тому, какой бинарь его запустил.
//!
//! Тело жило в `main.rs` и переехало сюда без изменения поведения. Смысл
//! переезда — [`run`] принимает список транспортов, которые эта сборка умеет
//! открывать. Публичный бинарь передаёт пустой список, и тогда единственный
//! путь датаграмм — прямой UDP-сокет, как было всегда. Сборке с
//! дополнительным транспортом не нужны ни фича, ни опциональная зависимость в
//! этом крейте: она поставляет собственный бинарь, вызывающий [`run`].

use aivpn_client::bench::run_bench_with_token;
use aivpn_client::bootstrap_cache;
use aivpn_client::bootstrap_loader::{self, BootstrapConfig};
use aivpn_client::client::{base_mask_family, handshake_reject_message, ClientConfig};
use aivpn_client::mask_feedback_log::{MaskFeedbackLog, RegionalHintsStore};
use aivpn_client::server_pool::{PoolMode, ServerEntry, ServerPool};
use aivpn_client::tunnel::TunnelConfig;
use aivpn_client::AivpnClient;
#[cfg(not(feature = "production-secure"))]
use aivpn_common::mask::preset_masks;
#[cfg(not(feature = "production-secure"))]
use aivpn_common::mask::preset_masks::bootstrap_default;
use aivpn_common::mask::BootstrapDescriptor;
use aivpn_common::network_config::ClientNetworkConfig;
#[cfg(test)]
use aivpn_common::network_config::DEFAULT_VPN_MTU;
use aivpn_common::quality::AdaptiveLevel;
use base64::Engine;
use clap::Parser;
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

#[cfg(target_os = "windows")]
#[path = "panic_report.rs"]
mod panic_report;

/// §2 L3 - minimum server-reported success score for a regional hint to be
/// allowed to bias initial mask selection. Below this the bootstrap-selected
/// mask is kept, so a weak/noisy hint never displaces the default choice.
const HINT_BIAS_MIN_SCORE: f32 = 0.5;

#[cfg(test)]
use aivpn_client::reconnect::HEALTHY_CONNECTION_THRESHOLD;
use aivpn_client::reconnect::{
    should_reset_backoff, wait_reconnect_backoff, INITIAL_BACKOFF, MAX_BACKOFF,
};

/// AIVPN Client - Censorship-resistant VPN client
fn parse_preset_mask(value: &str) -> std::result::Result<String, String> {
    if aivpn_common::mask::preset_masks::ids().any(|id| id == value) {
        Ok(value.to_owned())
    } else {
        Err(format!("Неизвестная встроенная маска '{value}'"))
    }
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct ClientArgs {
    /// Локальный адрес управления; каждому экземпляру нужен отдельный порт.
    #[arg(long, global = true, env = "AIVPN_ADMIN_LISTEN", default_value = "127.0.0.1:44301", value_parser = aivpn_client::record_cmd::parse_admin_addr)]
    pub admin_listen: std::net::SocketAddrV4,

    /// Server address (e.g., 1.2.3.4:443)
    #[arg(short, long)]
    pub server: Option<String>,

    /// Server public key (base64, 32 bytes)
    #[arg(long)]
    pub server_key: Option<String>,

    /// Предварительный ключ клиента (base64, 32 байта).
    #[arg(long, env = "AIVPN_PRESHARED_KEY")]
    pub preshared_key: Option<String>,

    /// Server signing public key (base64, 32 bytes)
    #[arg(long)]
    pub server_signing_key: Option<String>,

    /// Operator mask-verifying public key (base64, 32 bytes) — verifies the
    /// embedded operator signature of masks pushed via MaskUpdate (R2 Phase B).
    /// Also sourced from the config file or the `mop` field of the connection key.
    #[arg(long)]
    pub mask_operator_pubkey: Option<String>,

    /// Mask artifact verification mode: off | warn | enforce (default: warn).
    /// warn logs failures but accepts; enforce rejects unsigned/badly-signed masks.
    #[arg(long)]
    pub mask_verify_mode: Option<String>,

    /// Connection key (aivpn://...) — contains server, key, PSK, VPN IP
    #[arg(short = 'k', long)]
    pub connection_key: Option<String>,

    /// TUN device name (random if not specified)
    #[arg(long)]
    pub tun_name: Option<String>,

    /// TUN device address
    #[arg(long, default_value = "10.0.0.2")]
    pub tun_addr: String,

    /// Route all traffic through VPN tunnel
    #[arg(long, default_value_t = false)]
    pub full_tunnel: bool,

    /// Применять сохраненные split-маршруты; false включает полный туннель.
    #[arg(long, env = "AIVPN_SPLIT_ENABLED", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    pub split_enabled: Option<bool>,

    /// Config file path (JSON)
    #[arg(long)]
    pub config: Option<String>,

    /// Passive bootstrap descriptor URL (may be repeated)
    #[arg(long)]
    pub bootstrap_descriptor_url: Vec<String>,

    /// CDN bootstrap URL (multi-channel distribution)
    #[arg(long)]
    pub bootstrap_cdn_url: Option<String>,

    /// Telegram bot token for bootstrap distribution (authenticated Bot API —
    /// required for the server's actual publish path, sendDocument, to be
    /// retrievable at all). Prefer the env var over the flag: a CLI arg is
    /// visible in /proc/<pid>/cmdline to every local user.
    #[arg(long, env = "AIVPN_BOOTSTRAP_TELEGRAM_TOKEN")]
    pub bootstrap_telegram_token: Option<String>,

    /// Telegram chat/channel ID to filter updates to (optional; if the bot
    /// is only used for bootstrap distribution, omitting this works fine)
    #[arg(long)]
    pub bootstrap_telegram_chat: Option<String>,

    /// GitHub repo for bootstrap distribution (e.g., infosave2007/aivpn)
    #[arg(long)]
    pub bootstrap_github: Option<String>,

    /// Disable built-in bootstrap fallback (production secure mode)
    #[arg(long, default_value_t = false)]
    pub no_fallback: bool,

    /// Run as SOCKS5 proxy on this address instead of a TUN device (no root required).
    /// Example: --proxy-listen 127.0.0.1:1080
    #[arg(long, value_name = "HOST:PORT")]
    pub proxy_listen: Option<String>,

    /// DNS-серверы SOCKS5 внутри VPN, до четырех IPv4-адресов.
    #[arg(long, value_delimiter = ',', default_value = "1.1.1.1,9.9.9.9")]
    pub proxy_dns: Vec<std::net::Ipv4Addr>,

    /// Path to a 104-byte mTLS client certificate (raw binary or base64-encoded).
    /// Required when the server has `mtls.required = true`.
    #[arg(long, value_name = "FILE")]
    pub mtls_cert: Option<std::path::PathBuf>,

    /// Route only these CIDRs through the VPN (comma-separated, split-tunnel mode).
    /// Example: --include-routes 10.0.0.0/8,192.168.1.0/24
    #[arg(
        long,
        value_name = "CIDR,...",
        use_value_delimiter = true,
        value_delimiter = ','
    )]
    pub include_routes: Vec<String>,

    /// Bypass the VPN for these CIDRs (comma-separated). Use with --full-tunnel to exclude subnets.
    /// Example: --exclude-routes 192.168.0.0/16,172.16.0.0/12
    #[arg(
        long,
        value_name = "CIDR,...",
        use_value_delimiter = true,
        value_delimiter = ','
    )]
    pub exclude_routes: Vec<String>,

    /// Block all non-VPN traffic while connected (kill-switch / leak protection).
    /// Rules persist after unexpected process death; run `kill-switch clear` to recover.
    #[arg(long, default_value_t = false)]
    pub kill_switch: bool,

    /// Enable adaptive mode — automatically adjusts MTU and keepalive on packet loss.
    #[arg(long, default_value_t = false)]
    pub adaptive: bool,

    /// Adaptive mode level: 0=Off, 1=Light (6s), 2=Aggressive (4s), 3=Satellite (15s).
    /// Overrides --adaptive when set. Passed by GUI clients.
    #[arg(long, value_name = "N")]
    pub adaptive_level: Option<u8>,

    /// Start a local DNS proxy on this address (e.g. 127.0.0.1:5300) that sends
    /// queries through the VPN. Useful with split tunneling: the full tunnel
    /// handles the system DNS on its own, see --tunnel-dns.
    #[arg(long, value_name = "HOST:PORT")]
    pub dns_proxy: Option<String>,

    /// Upstream DNS resolver used by --dns-proxy (default: 1.1.1.1:53).
    #[arg(long, value_name = "HOST:PORT", default_value = "1.1.1.1:53")]
    pub dns_upstream: String,

    /// DNS servers used through the VPN in full tunnel mode: IPv4 addresses
    /// separated by commas, or "system" to leave the system DNS unchanged.
    /// Default: 1.1.1.1, 8.8.8.8 and the VPN gateway.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[arg(long, value_name = "IP[,IP]|system")]
    pub tunnel_dns: Option<String>,

    /// Предпочитаемая база маски (например, webrtc_zoom_v3, quic_https_v2).
    /// Выбирается из проверенного bootstrap; если ее нет, запрашивается после PFS.
    /// Неизвестное имя отклоняется до подключения.
    #[arg(long, value_name = "NAME", value_parser = parse_preset_mask)]
    pub preferred_mask: Option<String>,

    /// Request a polymorphic (per-session perturbed) variant of the named base mask
    /// (e.g. webrtc_zoom_v3). The server derives the variant deterministically from
    /// the session's PRNG seed and pushes it back via the normal MaskUpdate channel.
    /// Неизвестное имя отклоняется до подключения.
    #[arg(long, value_name = "MASK_ID", value_parser = parse_preset_mask)]
    pub polymorphic_base: Option<String>,

    /// Opt in to sharing crowdsourced mask-blocking feedback with the server
    /// (which masks worked/failed, aggregated by coarse region). Off by default.
    #[arg(long, default_value_t = false)]
    pub share_mask_feedback: bool,

    /// Opt in to receiving server-provided "masks currently working in your
    /// region" hints. Off by default.
    #[arg(long, default_value_t = false)]
    pub receive_mask_hints: bool,

    /// Coarse region (ISO 3166-1 alpha-2, e.g. "DE") used only for crowdsourced
    /// mask feedback. No finer-grained location ever leaves the client.
    #[arg(long, value_name = "CC")]
    pub country_code: Option<String>,

    #[command(subcommand)]
    pub command: Option<ClientCommand>,
}

#[derive(clap::Subcommand, Debug)]
pub enum ClientCommand {
    /// Локальная служба split по приложениям. Аргументы передаются без shell.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[command(disable_help_flag = true)]
    App {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Recording CLI commands
    Record {
        #[command(subcommand)]
        action: RecordAction,
    },
    /// Kill-switch management
    #[command(name = "kill-switch")]
    KillSwitch {
        #[command(subcommand)]
        action: KillSwitchAction,
    },
    /// Run connection diagnostics (latency, packet loss, quality score)
    Bench {
        /// Duration of the benchmark in seconds
        #[arg(short, long, default_value_t = 10)]
        duration: u64,
        /// Output as JSON instead of human-readable text
        #[arg(long)]
        json: bool,
        #[arg(long, env = "AIVPN_ADMIN_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// P2.3-desktop: issue an in-tunnel management API call against the
    /// running client daemon, bridged over its local admin socket. This is
    /// the surface the Windows egui / Linux iced GUIs (which shell out to
    /// this binary rather than embedding the crate) use to drive in-tunnel
    /// admin/pool management. Prints the numeric HTTP-style status to
    /// stderr and the raw response body to stdout, so it composes cleanly
    /// with `jq`/pipelines.
    Mgmt {
        /// HTTP-style method the server-side management API expects.
        #[arg(long, value_enum)]
        method: MgmtMethod,
        /// Curated REST-shaped API path, e.g. /api/v1/clients
        #[arg(long)]
        path: String,
        /// File containing the raw request body (JSON, typically). Omit for
        /// an empty body.
        #[arg(long, value_name = "FILE")]
        body_file: Option<std::path::PathBuf>,
        /// Admin-socket auth token. Defaults to reading the token the
        /// running daemon wrote for this OS user (same file `record`
        /// commands use).
        #[arg(long, env = "AIVPN_ADMIN_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Admin-socket address of the running client daemon.
        #[arg(long, value_parser = aivpn_client::record_cmd::parse_admin_addr)]
        socket: Option<std::net::SocketAddrV4>,
    },
    /// P2.3-desktop: report the server-assigned role (0=User, 1=Viewer,
    /// 2=Admin) cached by the running client daemon.
    Role {
        /// Admin-socket auth token (see `mgmt --token`).
        #[arg(long, env = "AIVPN_ADMIN_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Admin-socket address of the running client daemon.
        #[arg(long, value_parser = aivpn_client::record_cmd::parse_admin_addr)]
        socket: Option<std::net::SocketAddrV4>,
    },
    /// Wave C2b-CLI: desktop bridge to the server SSH-installer
    /// (`aivpn_common::ssh_install`, re-exported as `aivpn_client::ssh_install`).
    /// Lets a GUI (or a human) drive a remote `aivpn-server` install over
    /// SSH by spawning this subcommand as a subprocess and reading its
    /// stdout — see `aivpn_client::ssh_install_cmd`'s module doc comment for
    /// the exact streaming contract. Gated behind the `ssh-install` feature
    /// so the default build never links `russh`/`russh-sftp`.
    #[cfg(feature = "ssh-install")]
    #[command(name = "ssh-install")]
    SshInstall {
        #[command(subcommand)]
        action: aivpn_client::ssh_install_cmd::SshInstallAction,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
#[value(rename_all = "UPPER")]
pub enum MgmtMethod {
    Get,
    Post,
    Patch,
    Delete,
    Put,
}

impl MgmtMethod {
    /// Wire encoding used by `ControlPayload::MgmtRequest` / the admin-socket
    /// `mgmt:` command: 0=GET, 1=POST, 2=PATCH, 3=DELETE, 4=PUT.
    fn as_u8(self) -> u8 {
        match self {
            MgmtMethod::Get => 0,
            MgmtMethod::Post => 1,
            MgmtMethod::Patch => 2,
            MgmtMethod::Delete => 3,
            MgmtMethod::Put => 4,
        }
    }
}

/// Выполняет один локальный запрос без повторной отправки при ошибке.
fn send_admin_request(socket_addr: std::net::SocketAddrV4, line: &str) -> Option<String> {
    aivpn_common::local_admin::request(socket_addr, line, std::time::Duration::from_secs(12)).ok()
}

#[derive(clap::Subcommand, Debug)]
pub enum KillSwitchAction {
    /// Снять защитные правила и маршруты AIVPN после аварийного завершения
    Clear,
}

#[derive(clap::Subcommand, Debug)]
pub enum RecordAction {
    /// Start a new traffic recording session
    Start {
        #[arg(short, long)]
        service: String,
    },
    /// Stop the current recording and generate a mask
    Stop,
    /// Show the last known recording capability/state from the running client daemon
    Status,
}

// Global shutdown flag
#[cfg(feature = "cli-runtime")]
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Default, Deserialize)]
struct ClientFileConfig {
    #[serde(flatten)]
    runtime: aivpn_common::transport::RuntimeConfig,
    server_addr: Option<String>,
    server_public_key: Option<String>,
    server_signing_public_key: Option<String>,
    mask_operator_pubkey: Option<String>,
    mask_verify_mode: Option<String>,
    preshared_key: Option<String>,
    tun_name: Option<String>,
    tun_addr: Option<String>,
    full_tunnel: Option<bool>,
    split_enabled: Option<bool>,
    network_config: Option<ClientNetworkConfig>,
    bootstrap_descriptor_urls: Option<Vec<String>>,
    bootstrap_descriptors: Option<Vec<BootstrapDescriptor>>,
    include_routes: Option<Vec<String>>,
    exclude_routes: Option<Vec<String>>,
    kill_switch: Option<bool>,
}

fn configured_split_enabled(args: &ClientArgs, config: Option<&ClientFileConfig>) -> bool {
    args.split_enabled
        .or_else(|| config.and_then(|config| config.split_enabled))
        .unwrap_or(true)
}

/// `--dns-proxy` уже выбирает сервер DNS, полный туннель использует его же.
/// Сервер на другом порту система опросить не может, тогда ее DNS не меняется.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn proxied_tunnel_dns(upstream: &str) -> Option<Vec<std::net::Ipv4Addr>> {
    match upstream.parse() {
        Ok(std::net::SocketAddr::V4(address)) if address.port() == 53 => Some(vec![*address.ip()]),
        Ok(_) => Some(Vec::new()),
        Err(_) => None,
    }
}

fn apply_split_routes(
    tunnel: &mut TunnelConfig,
    args: &ClientArgs,
    file_config: Option<&ClientFileConfig>,
) {
    if !configured_split_enabled(args, file_config) {
        tunnel.full_tunnel = true;
        tunnel.include_routes.clear();
        tunnel.exclude_routes.clear();
        return;
    }
    let mut include_routes: Vec<String> = if !args.include_routes.is_empty() {
        args.include_routes.clone()
    } else {
        file_config
            .and_then(|c| c.include_routes.clone())
            .unwrap_or_default()
    };
    // DNS-прокси использует отдельный системный сокет. Маршрут к резолверу
    // направляет его в VPN даже при включенном split без полного туннеля.
    if args.dns_proxy.is_some() {
        if let Ok(upstream) = args.dns_upstream.parse::<std::net::SocketAddr>() {
            let cidr = match upstream.ip() {
                std::net::IpAddr::V4(ip) => format!("{ip}/32"),
                std::net::IpAddr::V6(ip) => format!("{ip}/128"),
            };
            if !include_routes.iter().any(|r| r == &cidr) {
                include_routes.push(cidr);
            }
        }
    }
    let exclude_routes: Vec<String> = if !args.exclude_routes.is_empty() {
        args.exclude_routes.clone()
    } else {
        file_config
            .and_then(|c| c.exclude_routes.clone())
            .unwrap_or_default()
    };
    tunnel.include_routes = include_routes;
    tunnel.exclude_routes = exclude_routes;
}

fn load_client_file_config(path: Option<&str>) -> Result<Option<ClientFileConfig>, String> {
    path.map(|path| {
        aivpn_common::transport::read_local_config(path).map_err(|error| error.to_string())
    })
    .transpose()
}

fn decode_base64_key(label: &str, encoded: &str) -> [u8; 32] {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap_or_else(|e| {
            error!("Invalid {}: {}", label, e);
            std::process::exit(1);
        });
    if decoded.len() != 32 {
        error!("{} must be 32 bytes, got {}", label, decoded.len());
        std::process::exit(1);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    out
}

// In development mode, derive a deterministic bootstrap mask from the PSK when no cached descriptors are available.
#[cfg(not(feature = "production-secure"))]
fn bootstrap_mask_for_psk(psk: &[u8; 32]) -> aivpn_common::mask::MaskProfile {
    preset_masks::bootstrap_for_psk(Some(psk))
}

/// Режим проверки масок.
///
/// В production-secure пустое значение становится enforce. Явные off и warn
/// возвращают ошибку: сборка не должна молча ослабить проверку. Пустая строка
/// тоже ошибка, это не отсутствие поля.
fn parse_client_mask_verify_mode(
    raw: Option<&str>,
) -> Result<aivpn_common::mask::MaskVerifyMode, String> {
    #[cfg(feature = "production-secure")]
    {
        match raw {
            None => Ok(aivpn_common::mask::MaskVerifyMode::Enforce),
            Some(text) => match text.trim() {
                "" => Err("mask_verify_mode: пустое значение".to_string()),
                other => match other.parse::<aivpn_common::mask::MaskVerifyMode>() {
                    Ok(aivpn_common::mask::MaskVerifyMode::Enforce) => {
                        Ok(aivpn_common::mask::MaskVerifyMode::Enforce)
                    }
                    Ok(mode) => Err(format!(
                        "production-secure принимает только mask_verify_mode=enforce, получено '{mode:?}'"
                    )),
                    Err(e) => Err(e),
                },
            },
        }
    }
    #[cfg(not(feature = "production-secure"))]
    {
        match raw {
            None => Ok(aivpn_common::mask::MaskVerifyMode::default()),
            Some(text) => text.parse(),
        }
    }
}

#[cfg(any(feature = "production-secure", test))]
fn production_secure_client_keys_present(
    signing: Option<&[u8; 32]>,
    operator: Option<&[u8; 32]>,
) -> bool {
    signing.is_some() && operator.is_some()
}

/// Неподписанный пресет не должен вытеснять маску из проверенного дескриптора.
/// Если замены нет или текущая маска не из дескриптора, выбор пресета остается.
fn unsigned_preset_replaces_authenticated_descriptor(
    mask_id: &str,
    replacement_is_preset: bool,
) -> bool {
    replacement_is_preset && mask_id.starts_with("bootstrap:")
}

/// Точка входа клиента.
///
/// `extra` — транспорты, которые эта сборка умеет открывать сверх встроенного
/// прямого UDP. Пустой вектор — публичная сборка — означает, что открыть можно
/// только прямой UDP-сокет.
///
/// `guard` — платформенный хук, удерживающий сокеты транспорта вне туннеля.
/// Для прямого UDP достаточно [`aivpn_common::transport::no_socket_guard`]:
/// тот сокет выводится из туннеля маршрутом, а не хуком.
///
/// Функция не возвращает управление в обычной жизни клиента: как и прежний
/// `main`, она завершает процесс через `std::process::exit` на всех путях
/// выхода.
pub async fn run(
    extra: Vec<std::sync::Arc<dyn aivpn_common::transport::TransportFactory>>,
    guard: aivpn_common::transport::SharedGuard,
) {
    run_with_args(extra, guard, std::env::args_os().collect()).await;
}

/// Явные аргументы позволяют одному образу обслуживать CLI и GUI без изменения окружения.
pub async fn run_with_args(
    extra: Vec<std::sync::Arc<dyn aivpn_common::transport::TransportFactory>>,
    guard: aivpn_common::transport::SharedGuard,
    arguments: Vec<std::ffi::OsString>,
) {
    run_with_context(extra, guard, arguments, RunContext::default()).await;
}

#[derive(Default)]
pub struct RunContext {
    pub shutdown: Option<Arc<AtomicBool>>,
    pub retain_firewall: Option<Arc<AtomicBool>>,
    pub mtls_certificate: Option<Vec<u8>>,
}

/// Контекст внутреннего headless запуска не меняет публичный run API.
pub async fn run_with_context(
    extra: Vec<std::sync::Arc<dyn aivpn_common::transport::TransportFactory>>,
    guard: aivpn_common::transport::SharedGuard,
    arguments: Vec<std::ffi::OsString>,
    context: RunContext,
) {
    run_inner(extra, guard, arguments, context, None).await;
}

/// Обертка передает проверенные настройки профиля без записи ключей в окружение.
pub async fn run_with_transport_config(
    extra: Vec<Arc<dyn aivpn_common::transport::TransportFactory>>,
    guard: aivpn_common::transport::SharedGuard,
    arguments: Vec<std::ffi::OsString>,
    config: aivpn_common::transport::TransportConfig,
) {
    run_inner(extra, guard, arguments, RunContext::default(), Some(config)).await;
}

async fn run_inner(
    extra: Vec<Arc<dyn aivpn_common::transport::TransportFactory>>,
    guard: aivpn_common::transport::SharedGuard,
    arguments: Vec<std::ffi::OsString>,
    context: RunContext,
    profile_transport: Option<aivpn_common::transport::TransportConfig>,
) {
    let mut args = ClientArgs::parse_from(&arguments);
    if args.connection_key.is_none() {
        if let Ok(val) = std::env::var("AIVPN_CONNECTION_KEY") {
            args.connection_key = Some(val);
        }
    }
    std::env::remove_var("AIVPN_CONNECTION_KEY");
    // Профиль и само подключение должны использовать один ключ, в том числе при явном -k.
    let (extra, guard, profile_transport) = if profile_transport.is_none()
        && args.command.is_none()
        && std::env::var("AIVPN_TRANSPORT").as_deref() == Ok("saved-profile")
    {
        let launch = crate::profile_editor::installed()
            .zip(args.connection_key.as_deref())
            .ok_or_else(|| "Для запуска требуется подходящая сборка и выбранный ключ".to_string())
            .and_then(|(editor, key)| editor.launch(key));
        match launch {
            Ok(launch) => (vec![launch.factory], launch.guard, Some(launch.config)),
            Err(error) => {
                eprintln!("Не удалось открыть выбранный профиль: {error}");
                std::process::exit(1);
            }
        }
    } else {
        (extra, guard, profile_transport)
    };
    #[cfg(target_os = "linux")]
    let guard = match crate::network_session::delegated_guard(guard) {
        Ok(guard) => guard,
        Err(error) => {
            eprintln!("Не удалось подготовить защиту транспорта: {error}");
            std::process::exit(1);
        }
    };
    let registry = std::sync::Arc::new(transport_registry(extra));

    // On Windows, stderr inheritance via Stdio::from(File) is unreliable for
    // cross-compiled (MinGW) binaries with CREATE_NO_WINDOW. Write the log
    // directly to %LOCALAPPDATA%\AIVPN\client.log instead.
    #[cfg(target_os = "windows")]
    let _log_guard = {
        let admin_addr = args.admin_listen;
        // Решение берет уже разобранную команду, чтобы новый CLI не стирал журнал VPN.
        let is_subcommand = args.command.is_some();

        let log_path = if is_subcommand {
            None
        } else {
            std::env::var_os("LOCALAPPDATA").map(|p| {
                std::path::PathBuf::from(p).join("AIVPN").join(
                    if admin_addr == aivpn_client::record_cmd::DEFAULT_ADMIN_ADDR {
                        "client.log".to_string()
                    } else {
                        format!("client-{}.log", admin_addr.port())
                    },
                )
            })
        };

        let mut log_file = log_path
            .as_ref()
            .and_then(|path| crate::windows_log::open(path).ok());
        if let Some(file) = log_file.as_mut() {
            // В аргументах могут быть ключи VPN и учетные данные источников.
            // Truncate and write startup header so each connect starts fresh.
            let _ = std::io::Write::write_all(
                file,
                format!(
                    "=== aivpn-client started ===\nfull_tunnel: {}\n",
                    args.full_tunnel
                )
                .as_bytes(),
            );
        }

        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

        if let Some(f) = log_file {
            if let Ok(panic_file) = f.try_clone() {
                panic_report::install(panic_file);
            }
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::sync::Mutex::new(f))
                .with_ansi(false)
                .init();
        } else {
            // No log file (every subcommand — `log_path` is `None` for
            // `is_subcommand` above — and the daemon when `%LOCALAPPDATA%`
            // is unset): write to STDERR, never STDOUT. `mgmt`/`role`/
            // `ssh-install` print their machine-readable reply (mgmt JSON
            // body, role integer, `##AIVPN` markers) on STDOUT, and the
            // egui GUI parses it; a default-`info` tracing line on STDOUT
            // would corrupt that. Mirrors the non-Windows branch below.
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .init();
        }
        log_path // keep in scope so the subscriber lives for the whole process
    };

    #[cfg(not(target_os = "windows"))]
    // Initialize logging — default to INFO level when RUST_LOG is not set.
    // Writes to stderr, not stdout: `bench --json`/other structured-output
    // subcommands print their result via `println!` to stdout, and mixing
    // log lines into that stream corrupts the JSON a caller (e.g. the Linux
    // GUI's diagnostics button) tries to parse — the GUI would then silently
    // show no result at all, since serde_json::from_slice on the combined
    // buffer just fails.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    // Diagnostic for the "getcap says the capability is granted, but `ip`
    // still gets RTNETLINK EPERM" failure mode: if this process (or an
    // ancestor) has the kernel's no_new_privs bit set, file capabilities
    // granted via setcap to this binary and to `ip` are silently ignored at
    // exec time (capabilities(7); Documentation/userspace-api/no_new_privs.rst).
    // `getcap` only inspects the on-disk xattr, so it can't detect this.
    #[cfg(target_os = "linux")]
    {
        let no_new_privs = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("NoNewPrivs:"))
                    .map(|l| l.trim().to_string())
            })
            .unwrap_or_else(|| "NoNewPrivs: <unavailable>".to_string());
        info!("{no_new_privs} (1 = file capabilities granted via setcap to this binary or to `ip` are silently voided at exec time)");
    }

    // Setup Ctrl+C handler in a separate task
    #[cfg(feature = "cli-runtime")]
    let managed_shutdown = context.shutdown.is_some();
    let retain_firewall = context
        .retain_firewall
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let shutdown = context
        .shutdown
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    #[cfg(feature = "cli-runtime")]
    let shutdown_clone = shutdown.clone();
    #[cfg(feature = "cli-runtime")]
    if !managed_shutdown {
        tokio::spawn(async move {
            match tokio::signal::ctrl_c().await {
                Ok(()) => {}
                Err(e) => {
                    warn!("Ctrl+C handler error: {e}");
                    return;
                }
            }
            info!("Received Ctrl+C, shutting down...");
            shutdown_clone.store(true, Ordering::SeqCst);
            SHUTDOWN.store(true, Ordering::SeqCst);
        });
    }

    // Handle SIGTERM (sent by systemd, docker stop, kill) so the tunnel routes
    // and kill-switch firewall rules are cleaned up on graceful service stop.
    #[cfg(all(unix, feature = "cli-runtime"))]
    {
        let shutdown_sigterm = shutdown.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::terminate()) {
                Ok(mut sig) => {
                    sig.recv().await;
                    info!("Received SIGTERM, shutting down...");
                }
                Err(e) => {
                    warn!("SIGTERM handler setup failed: {e}");
                    return;
                }
            }
            shutdown_sigterm.store(true, Ordering::SeqCst);
            SHUTDOWN.store(true, Ordering::SeqCst);
        });
    }

    std::env::remove_var("AIVPN_ADMIN_TOKEN");

    // Handle subcommands
    if let Some(command) = args.command {
        match command {
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            ClientCommand::App { arguments } => {
                #[cfg(feature = "desktop-service")]
                {
                    let args = std::iter::once(std::ffi::OsString::from("aivpn app-routing"))
                        .chain(arguments.into_iter().map(std::ffi::OsString::from))
                        .collect();
                    let code = aivpn_desktop_agent::app_control::run_from(args);
                    if code != std::process::ExitCode::SUCCESS {
                        std::process::exit(1);
                    }
                    return;
                }
                #[cfg(not(feature = "desktop-service"))]
                {
                    let _ = arguments;
                    eprintln!("Split по приложениям не включен в эту сборку");
                    std::process::exit(69);
                }
            }

            ClientCommand::KillSwitch { action } => match action {
                KillSwitchAction::Clear => {
                    if let Err(error) = aivpn_client::kill_switch::KillSwitch::clear_for_operator()
                    {
                        eprintln!("Не удалось снять защиту AIVPN: {error}");
                        std::process::exit(1);
                    }
                    println!("Защитные правила и маршруты AIVPN сняты.");
                    return;
                }
            },
            ClientCommand::Bench {
                duration,
                json,
                token,
            } => {
                let result = run_bench_with_token(
                    args.admin_listen,
                    Duration::from_secs(duration),
                    token.or_else(|| {
                        aivpn_client::record_cmd::read_admin_token_at(args.admin_listen)
                    }),
                )
                .await
                .unwrap_or_else(|e| {
                    error!("Benchmark failed: {e}");
                    std::process::exit(1);
                });
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&result).unwrap_or_default()
                    );
                } else {
                    println!("═══ AIVPN Diagnostics ═══");
                    println!("Session:     {}", args.admin_listen);
                    println!("Samples:     {}", result.samples);
                    println!("Latency P50: {:.1} ms", result.latency_p50_ms);
                    println!("Latency P95: {:.1} ms", result.latency_p95_ms);
                    println!("Latency P99: {:.1} ms", result.latency_p99_ms);
                    println!("Packet loss: {:.1}%", result.packet_loss_pct);
                    println!("Upload:      {:.0} kbps", result.throughput_up_kbps);
                    println!("Download:    {:.0} kbps", result.throughput_down_kbps);
                    if result.throughput_limited
                        || result.throughput_method
                            != aivpn_common::diagnostics::MeasurementMethod::Data
                    {
                        println!("Скорость ограничена методом теста; пропускная способность канала может быть выше.");
                    }
                    println!(
                        "Quality:     {} ({})",
                        result.quality_score, result.quality_label
                    );
                }
                return;
            }
            ClientCommand::Mgmt {
                method,
                path,
                body_file,
                token,
                socket,
            } => {
                let body = match body_file {
                    Some(path) => {
                        use std::io::Read;
                        let reader: Box<dyn Read> = if path.as_os_str() == "-" {
                            Box::new(std::io::stdin())
                        } else {
                            Box::new(std::fs::File::open(&path).unwrap_or_else(|e| {
                                eprintln!("Cannot read request body: {e}");
                                std::process::exit(1);
                            }))
                        };
                        let mut bytes = Vec::new();
                        if let Err(error) = reader.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes)
                        {
                            eprintln!("Cannot read request body: {error}");
                            std::process::exit(1);
                        }
                        if bytes.len() > 4 * 1024 * 1024 {
                            eprintln!("Request body exceeds 4 MiB");
                            std::process::exit(1);
                        }
                        bytes
                    }
                    None => Vec::new(),
                };
                let socket = socket.unwrap_or(args.admin_listen);
                let token = token
                    .or_else(|| aivpn_client::record_cmd::read_admin_token_at(socket))
                    .unwrap_or_default();
                let body_b64 = aivpn_client::record_cmd::encode_body_b64(&body);
                let line = format!("{token}:mgmt:{}:{path}:{body_b64}", method.as_u8());
                match send_admin_request(socket, &line) {
                    Some(reply) => match aivpn_client::record_cmd::parse_mgmt_reply(&reply) {
                        Some((status, resp_body)) => {
                            eprintln!("{status}");
                            use std::io::Write;
                            let _ = std::io::stdout().write_all(&resp_body);
                            if status == 0 {
                                std::process::exit(1);
                            }
                        }
                        None => {
                            eprintln!("Malformed reply from daemon: {reply}");
                            std::process::exit(1);
                        }
                    },
                    None => {
                        eprintln!("No reply from daemon at {socket} (is aivpn-client running?)");
                        std::process::exit(1);
                    }
                }
                return;
            }
            ClientCommand::Role { token, socket } => {
                let socket = socket.unwrap_or(args.admin_listen);
                let token = token
                    .or_else(|| aivpn_client::record_cmd::read_admin_token_at(socket))
                    .unwrap_or_default();
                let line = format!("{token}:role");
                match send_admin_request(socket, &line) {
                    Some(reply) => println!("{reply}"),
                    None => {
                        eprintln!("No reply from daemon at {socket} (is aivpn-client running?)");
                        std::process::exit(1);
                    }
                }
                return;
            }
            #[cfg(feature = "ssh-install")]
            ClientCommand::SshInstall { action } => {
                let code = aivpn_client::ssh_install_cmd::run(action).await;
                std::process::exit(code);
            }
            ClientCommand::Record { action } => {
                let store =
                    aivpn_client::record_cmd::RecordingStatusStore::for_endpoint(args.admin_listen);
                let token = aivpn_client::record_cmd::read_admin_token_at(args.admin_listen)
                    .unwrap_or_else(|| {
                        eprintln!(
                            "No admin token at {} (is this client running?)",
                            args.admin_listen
                        );
                        std::process::exit(1);
                    });
                match action {
                    RecordAction::Start { service } => {
                        match std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| {
                            s.send_to(
                                format!("{token}:record_start:{service}").as_bytes(),
                                args.admin_listen,
                            )
                            .map(|_| s)
                        }) {
                            Ok(_) => {
                                println!("Recording start requested for '{service}'.");
                                println!("Run 'aivpn-client record status' to inspect progress.");
                            }
                            Err(e) => eprintln!("Failed to send record command: {e}"),
                        }
                    }
                    RecordAction::Stop => {
                        match std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| {
                            s.send_to(format!("{token}:record_stop").as_bytes(), args.admin_listen)
                                .map(|_| s)
                        }) {
                            Ok(_) => {}
                            Err(e) => eprintln!("Failed to send record command: {e}"),
                        }
                        println!("Recording stop requested.");
                        println!("Run 'aivpn-client record status' to inspect progress.");
                    }
                    RecordAction::Status => {
                        let before = store
                            .read_local_status()
                            .map(|status| status.updated_at_ms)
                            .unwrap_or(0);
                        if let Ok(socket) = std::net::UdpSocket::bind("127.0.0.1:0") {
                            let _ = socket.send_to(
                                format!("{token}:record_status").as_bytes(),
                                args.admin_listen,
                            );
                        }
                        let start = std::time::Instant::now();
                        let mut latest = None;
                        while start.elapsed() < std::time::Duration::from_secs(2) {
                            if let Some(status) = store.read_local_status() {
                                if status.updated_at_ms > before {
                                    latest = Some(status);
                                    break;
                                }
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                        if let Some(status) = latest.or_else(|| store.read_local_status()) {
                            aivpn_client::record_cmd::print_local_status(&status);
                        } else {
                            println!("No recording status is available yet.");
                        }
                    }
                }
                return;
            }
        }
    }

    let file_config = match load_client_file_config(args.config.as_deref()) {
        Ok(config) => config,
        Err(error) => {
            error!("локальная конфигурация: {error}");
            std::process::exit(1);
        }
    };
    let runtime = match file_config
        .as_ref()
        .map(|config| Ok(config.runtime.clone()))
        .unwrap_or_else(|| runtime_policy(None))
    {
        Ok(runtime) => runtime,
        Err(error) => {
            error!("локальная конфигурация: {error}");
            std::process::exit(1);
        }
    };
    let upload_shaping = runtime.upload_shaping;
    let local_transport = match profile_transport {
        Some(config) => Ok(Some(config.with_runtime_config(runtime))),
        None => transport_config(runtime),
    };
    let local_transport = match local_transport {
        Ok(config) => config,
        Err(error) => {
            error!("локальная конфигурация: {error}");
            std::process::exit(1);
        }
    };

    let mut transport_policy = match local_transport.as_ref() {
        Some(config) => match registry.get(config.name()) {
            Some(factory) => match factory.reconnect_policy(config) {
                Ok(policy) => policy,
                Err(error) => {
                    error!("Неверная настройка транспорта: {error}");
                    std::process::exit(1);
                }
            },
            None => {
                error!("Транспорт профиля отсутствует в этой сборке");
                std::process::exit(1);
            }
        },
        None => None,
    };

    // Parse connection key or individual args
    let (
        server_addr,
        server_key_b64,
        preshared_key,
        network_config,
        inline_descriptors,
        bootstrap_descriptor_urls,
        tun_name_fixed,
        mut full_tunnel,
    ) = if let Some(ref conn_key) = args.connection_key {
        let json = parse_connection_key(conn_key).unwrap_or_else(|error| {
            error!("{error}");
            std::process::exit(1);
        });
        let s = json["s"]
            .as_str()
            .unwrap_or_else(|| {
                error!("Connection key missing server address (\"s\")");
                std::process::exit(1);
            })
            .to_string();
        let k = json["k"]
            .as_str()
            .unwrap_or_else(|| {
                error!("Connection key missing server key (\"k\")");
                std::process::exit(1);
            })
            .to_string();
        let psk = match json.get("p") {
            Some(serde_json::Value::String(value)) => {
                Some(decode_base64_key("preshared key", value))
            }
            None | Some(serde_json::Value::Null) => None,
            Some(_) => {
                error!("Поле p в ключе подключения должно содержать ключ в base64");
                std::process::exit(1);
            }
        };
        let network_config = ClientNetworkConfig::from_profile(&json)
            .unwrap_or_else(|error| {
                error!("Некорректные параметры сети профиля: {error}");
                std::process::exit(1);
            })
            .unwrap_or_else(|| fallback_network_config(&args.tun_addr));
        let inline_descriptors = json
            .get("bd")
            .cloned()
            .and_then(|value| serde_json::from_value::<Vec<BootstrapDescriptor>>(value).ok())
            .unwrap_or_default();
        let bootstrap_descriptor_urls = json
            .get("bu")
            .cloned()
            .and_then(|value| serde_json::from_value::<Vec<String>>(value).ok())
            .unwrap_or_default();
        (
            s,
            k,
            psk,
            network_config,
            inline_descriptors,
            bootstrap_descriptor_urls,
            args.tun_name.clone(),
            args.full_tunnel,
        )
    } else {
        let server = args
            .server
            .clone()
            .or_else(|| {
                file_config
                    .as_ref()
                    .and_then(|config| config.server_addr.clone())
            })
            .unwrap_or_else(|| {
                error!("Either --connection-key or --server + --server-key required");
                std::process::exit(1);
            });
        let key = args
            .server_key
            .clone()
            .or_else(|| {
                file_config
                    .as_ref()
                    .and_then(|config| config.server_public_key.clone())
            })
            .unwrap_or_else(|| {
                error!("Either --connection-key or --server + --server-key required");
                std::process::exit(1);
            });
        let psk = args
            .preshared_key
            .as_ref()
            .or_else(|| {
                file_config
                    .as_ref()
                    .and_then(|config| config.preshared_key.as_ref())
            })
            .map(|value| decode_base64_key("preshared key", value));
        let network_config = file_config
            .as_ref()
            .and_then(|config| config.network_config.clone())
            .unwrap_or_else(|| {
                fallback_network_config(
                    file_config
                        .as_ref()
                        .and_then(|config| config.tun_addr.as_deref())
                        .unwrap_or(&args.tun_addr),
                )
            });
        let mut urls = file_config
            .as_ref()
            .and_then(|config| config.bootstrap_descriptor_urls.clone())
            .unwrap_or_default();
        urls.extend(args.bootstrap_descriptor_url.clone());
        (
            server,
            key,
            psk,
            network_config,
            file_config
                .as_ref()
                .and_then(|config| config.bootstrap_descriptors.clone())
                .unwrap_or_default(),
            urls,
            args.tun_name.clone().or_else(|| {
                file_config
                    .as_ref()
                    .and_then(|config| config.tun_name.clone())
            }),
            args.full_tunnel
                || file_config
                    .as_ref()
                    .and_then(|config| config.full_tunnel)
                    .unwrap_or(false),
        )
    };

    let split_enabled = configured_split_enabled(&args, file_config.as_ref());
    if !split_enabled {
        full_tunnel = true;
    }

    // Build server pool from optional "pool" array in the connection key.
    // Hostname endpoints are resolved here (async) via the system resolver —
    // the sync ServerPool::new would silently drop every non-"IP:port" entry,
    // leaving a hostname pool with zero nodes and failover quietly dead.
    let pool_peers = args.connection_key.as_deref().and_then(|ck| {
        let json = parse_connection_key(ck).ok()?;
        let peers: Vec<ServerEntry> = serde_json::from_value(json.get("pool")?.clone()).ok()?;
        if peers.is_empty() {
            return None;
        }
        Some(peers)
    });
    let starts_direct = local_transport.is_none()
        || transport_policy
            .as_ref()
            .is_some_and(|policy| !policy.use_registered_transport());
    let server_pool = match pool_peers.filter(|_| starts_direct) {
        Some(peers) => {
            Some(ServerPool::resolve_and_new(&server_addr, peers, PoolMode::Failover).await)
        }
        None => None,
    };
    if let Some(ref pool) = server_pool {
        info!("Server pool active: {} node(s)", pool.node_count());
    }

    // Resolve effective adaptive level: --adaptive-level N overrides bool --adaptive.
    // N is honored as the client's starting AdaptiveLevel (keepalive interval + FEC),
    // not just a hint for MTU shrinkage — the quality tracker can still raise/lower it
    // automatically from there based on observed RTT/jitter/loss.
    let initial_adaptive_level = AdaptiveLevel::from_u8(
        args.adaptive_level
            .unwrap_or(if args.adaptive { 1 } else { 0 }),
    );
    let adaptive_on = initial_adaptive_level != AdaptiveLevel::Off;

    if adaptive_on {
        info!(
            "Adaptive mode enabled at level {:?} (keepalive {}s, FEC 1/{})",
            initial_adaptive_level,
            initial_adaptive_level.keepalive_secs(),
            initial_adaptive_level.fec_n()
        );
    }
    // Lower initial MTU for restrictive mobile networks (MTS, Megafon) when adaptive is on.
    let network_config = if adaptive_on {
        aivpn_common::network_config::ClientNetworkConfig {
            mtu: network_config
                .mtu
                .min(if network_config.ipv6_address.is_some() {
                    1280
                } else {
                    1200
                }),
            ..network_config
        }
    } else {
        network_config
    };
    info!("AIVPN Client v{}", env!("CARGO_PKG_VERSION"));
    info!("Connecting to server: {}", server_addr);

    let server_public_key = decode_base64_key("server key", &server_key_b64);

    // Optional ed25519 signing key for ServerHello/MaskUpdate/BootstrapDescriptor
    // verification. Sourced (in precedence order) from --server-signing-key, the
    // config file, or the `sk` field embedded in the aivpn:// connection key — the
    // last is the default onboarding path, so verification is now active out of
    // the box for anyone who pastes a key from a server that embeds it.
    let conn_signing_key_b64: Option<String> = args.connection_key.as_deref().and_then(|ck| {
        parse_connection_key(ck)
            .ok()
            .and_then(|j| j.get("sk").and_then(|v| v.as_str().map(String::from)))
    });
    let server_signing_b64: Option<String> = args
        .server_signing_key
        .clone()
        .or_else(|| {
            file_config
                .as_ref()
                .and_then(|c| c.server_signing_public_key.clone())
        })
        .or(conn_signing_key_b64);
    let server_signing_key: Option<[u8; 32]> =
        server_signing_b64.map(|b64| decode_base64_key("server signing key", &b64));

    // R2 Phase B: operator mask-verifying public key for artifact-level mask
    // signature verification. Sourced (in precedence order) from
    // --mask-operator-pubkey, the config file, or the `mop` field embedded in
    // the aivpn:// connection key — mirroring the `sk` transport key above.
    let conn_mop_b64: Option<String> = args.connection_key.as_deref().and_then(|ck| {
        parse_connection_key(ck)
            .ok()
            .and_then(|j| j.get("mop").and_then(|v| v.as_str().map(String::from)))
    });
    let mask_operator_pubkey: Option<[u8; 32]> = args
        .mask_operator_pubkey
        .clone()
        .or_else(|| {
            file_config
                .as_ref()
                .and_then(|c| c.mask_operator_pubkey.clone())
        })
        .or(conn_mop_b64)
        .map(|b64| decode_base64_key("mask operator pubkey", &b64));
    let mask_verify_raw = args.mask_verify_mode.clone().or_else(|| {
        file_config
            .as_ref()
            .and_then(|c| c.mask_verify_mode.clone())
    });
    let mask_verify_mode = parse_client_mask_verify_mode(mask_verify_raw.as_deref())
        .unwrap_or_else(|e| {
            error!("{}", e);
            std::process::exit(1);
        });

    #[cfg(feature = "production-secure")]
    if !production_secure_client_keys_present(
        server_signing_key.as_ref(),
        mask_operator_pubkey.as_ref(),
    ) {
        error!("production-secure требует оба ключа: server signing key и mask operator pubkey");
        std::process::exit(1);
    }
    #[cfg(not(feature = "production-secure"))]
    if server_signing_key.is_none() {
        warn!("No --server-signing-key provided; bootstrap descriptors accepted without signature verification");
    }
    for descriptor in inline_descriptors {
        if let Err(e) =
            bootstrap_cache::store_verified_descriptor(descriptor, server_signing_key.as_ref())
        {
            warn!(
                "Failed to store bootstrap descriptor from config/key: {}",
                e
            );
        }
    }
    let fetched =
        bootstrap_cache::refresh_from_urls(&bootstrap_descriptor_urls, server_signing_key.as_ref())
            .await;
    if fetched > 0 {
        info!(
            "Fetched {} bootstrap descriptor(s) from passive URLs",
            fetched
        );
    }

    // Build multi-channel bootstrap configuration if any channels are specified
    let mut bootstrap_config = BootstrapConfig {
        trusted_signing_key: server_signing_key,
        ..Default::default()
    };
    if let Some(cdn_url) = &args.bootstrap_cdn_url {
        bootstrap_config = bootstrap_config.with_cdn(cdn_url, "custom");
    }
    if let Some(telegram_token) = &args.bootstrap_telegram_token {
        bootstrap_config =
            bootstrap_config.with_telegram(telegram_token, args.bootstrap_telegram_chat.clone());
    }
    if let Some(github_repo) = &args.bootstrap_github {
        bootstrap_config = bootstrap_config.with_github(github_repo, "bootstrap-");
    }

    // Load from multi-channel if configured
    if !bootstrap_config.channels.is_empty() {
        info!(
            "Loading bootstrap descriptors from {} channels",
            bootstrap_config.channels.len()
        );
        let stats = bootstrap_loader::load_multi_channel(&bootstrap_config).await;
        info!(
            "Multi-channel bootstrap: {}/{} succeeded, {} descriptors loaded in {}ms",
            stats.successful_channels,
            stats.total_channels,
            stats.total_descriptors,
            stats.elapsed_ms
        );
    }

    let no_fallback = args.no_fallback || !bootstrap_config.channels.is_empty();
    let proxy_listen = args.proxy_listen.as_ref().map(|s| {
        let addr = s.parse::<std::net::SocketAddr>().unwrap_or_else(|e| {
            error!("Invalid --proxy-listen '{}': {}", s, e);
            std::process::exit(1);
        });
        if !addr.ip().is_loopback() {
            warn!(
                "--proxy-listen {} binds to a non-loopback address; the SOCKS5 proxy has no \
                 authentication, so anyone reachable on that interface can relay traffic \
                 through the VPN tunnel",
                addr
            );
        }
        addr
    });
    let mtls_cert: Option<Vec<u8>> = context
        .mtls_certificate
        .or_else(|| {
            args.mtls_cert.as_ref().map(|path| {
                std::fs::read(path).unwrap_or_else(|e| {
                    error!("Cannot read --mtls-cert '{}': {}", path.display(), e);
                    std::process::exit(1);
                })
            })
        })
        .map(|raw| {
            // Accept raw 104-byte binary or base64-encoded text.
            if raw.len() == 104 {
                raw
            } else {
                let s = String::from_utf8_lossy(&raw);
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .unwrap_or_else(|e| {
                        error!(
                            "--mtls-cert is neither 104-byte binary nor valid base64: {}",
                            e
                        );
                        std::process::exit(1);
                    })
            }
        });
    let mut backoff = INITIAL_BACKOFF;
    let max_backoff = MAX_BACKOFF;

    // §2 crowdsourced blocking feedback — parse the coarse region once (shared
    // by every reconnect iteration). Invalid codes are dropped with a warning.
    let country_code: Option<[u8; 2]> = args.country_code.as_deref().and_then(|s| {
        let b = s.trim().as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() {
            Some([b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()])
        } else {
            warn!(
                "--country-code '{}' is not a 2-letter ISO 3166-1 code; ignoring it (mask feedback will omit region)",
                s
            );
            None
        }
    });
    // §2 L2 failure attribution — consecutive failed-attempt counts per base
    // mask family, carried across reconnect iterations. A family is only
    // recorded as a FAILURE once it has failed `report_failure_threshold`
    // consecutive times (the server-pushed noise gate), then the counter
    // resets. A successful connection clears the family's counter.
    let mut consecutive_fails: std::collections::HashMap<String, u8> =
        std::collections::HashMap::new();
    // Resilience against an unmatchable cached bootstrap descriptor: count
    // consecutive attempts that NEVER reached a connected state. A cached
    // descriptor signed by a server whose key was rotated (or an epoch the
    // current server no longer retains) yields a polymorphic handshake mask the
    // server cannot reproduce → every handshake fails with a tag mismatch and
    // the client loops forever. After this many dead handshakes we drop the
    // descriptor-derived mask for the built-in default preset, which every
    // server matches via its builtin candidate set. Reset on any real connect.
    const HANDSHAKE_FALLBACK_THRESHOLD: u32 = 3;
    let mut handshake_fail_streak: u32 = 0;
    #[cfg(target_os = "linux")]
    let _network_session = if proxy_listen.is_none()
        || (guard.routing_mark().is_some() && crate::network_session::needed())
    {
        let owner = crate::network_session::keep_alive().unwrap_or_else(|error| {
            error!("Не удалось закрепить владельца сети: {error}");
            std::process::exit(1)
        });
        match tokio::task::spawn_blocking(crate::network_session::prepare).await {
            Ok(Ok(_session)) => Some(owner),
            Ok(Err(error)) => {
                error!("Не удалось подготовить разрешение настройки сети: {error}");
                std::process::exit(1);
            }
            Err(error) => {
                error!("Задача подготовки сетевого разрешения завершилась: {error}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    // Слушатель живет между попытками подключения. Для внешнего транспорта
    // сохраняем периодическую проверку без подписки на события интерфейсов.
    let disable_netchange = std::env::var("AIVPN_DISABLE_NETCHANGE").is_ok()
        || std::env::var("AIVPN_TRANSPORT")
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
    let network_change_notify = if disable_netchange {
        None
    } else {
        aivpn_client::net_change::spawn()
    };
    // Whether the user opted in to sharing outcome data (failures + successes).
    // Recording a failure additionally requires a country code (the server
    // aggregates per region and drops feedback without one).
    let feedback_share_enabled = args.share_mask_feedback && country_code.is_some();

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let tunnel_dns = match args
        .tunnel_dns
        .as_deref()
        .map(aivpn_client::tunnel::parse_tunnel_dns)
        .transpose()
    {
        Ok(None) if args.dns_proxy.is_some() => proxied_tunnel_dns(&args.dns_upstream),
        Ok(servers) => servers,
        Err(error) => {
            error!("--tunnel-dns: {error}");
            return;
        }
    };

    if args.dns_proxy.is_some()
        && (proxy_listen.is_some() || !cfg!(any(target_os = "linux", target_os = "macos")))
    {
        error!("--dns-proxy requires a Linux/macOS TUN; SOCKS uses its own DNS through the tunnel");
        return;
    }
    // Слушатель живет между попытками, пересылка разрешена только для готового TUN.
    let dns_proxy_gate = aivpn_client::dns_proxy::DnsProxyGate::default();
    let _dns_proxy_handle = args.dns_proxy.as_deref().and_then(|bind_str| {
        // Unlike every other malformed-input path in this file
        // (--server-key, --proxy-listen, --mtls-cert, --mask-verify-mode,
        // --tun-addr all log+exit on bad input), a typo'd
        // --dns-proxy/--dns-upstream used to fail via `.ok()?` with zero
        // logging — the user's requested DNS leak protection silently never
        // starts, with nothing in the log to say why. Warn loudly instead so
        // this is at least visible, without hard-exiting the whole client
        // over a proxy that's opt-in.
        let bind_addr = match bind_str.parse::<std::net::SocketAddr>() {
            Ok(a) => a,
            Err(e) => {
                error!(
                    "--dns-proxy '{}' is not a valid address:port — DNS leak protection NOT started: {}",
                    bind_str, e
                );
                return None;
            }
        };
        let upstream_addr = match args.dns_upstream.parse::<std::net::SocketAddr>() {
            Ok(a) => a,
            Err(e) => {
                error!(
                    "--dns-upstream '{}' is not a valid address:port — DNS leak protection NOT started: {}",
                    args.dns_upstream, e
                );
                return None;
            }
        };
        Some(aivpn_client::dns_proxy::spawn_dns_proxy(
            aivpn_client::dns_proxy::DnsProxyConfig {
                listen_addr: bind_addr,
                upstream_addr,
            },
            dns_proxy_gate.clone(),
        ))
    });

    let mut physical_network =
        if transport_policy.is_some() && std::env::var_os("AIVPN_DISABLE_NETCHANGE").is_none() {
            crate::net_change::physical::monitor(&server_addr, guard.clone()).await
        } else {
            None
        };
    let mut reconnect_kill_switch: Option<aivpn_client::kill_switch::KillSwitch> = None;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            info!("Shutdown requested, stopping client loop");
            break;
        }

        if let (Some(network), Some(policy)) = (&mut physical_network, &mut transport_policy) {
            if network.has_changed().unwrap_or(false) {
                policy.on_failure(aivpn_common::transport::AttemptFailure::NetworkChanged);
                backoff = INITIAL_BACKOFF;
            }
            if !*network.borrow_and_update() {
                crate::report_status(format_args!("waiting-network"));
                tokio::select! {
                    _ = crate::net_change::physical::changed(Some(network.clone())) => {},
                    _ = wait_reconnect_backoff(Duration::from_secs(60), &shutdown) => {},
                }
                continue;
            }
        }
        // Use stable TUN name when user asked for it; otherwise generate fresh.
        // Fresh name avoids rare conflicts when previous TUN wasn't fully torn down yet.
        let tun_name = tun_name_fixed.clone().unwrap_or_else(|| {
            use rand::Rng;
            format!("tun{:04x}", rand::thread_rng().gen::<u16>())
        });

        if handshake_fail_streak >= HANDSHAKE_FALLBACK_THRESHOLD {
            bootstrap_cache::LAST_GOOD_MASK
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
        }

        // Select initial mask from cached descriptors
        // In production secure mode (no_fallback), fail if no valid descriptors are available
        let preferred_bootstrap = args
            .polymorphic_base
            .is_none()
            .then_some(args.preferred_mask.as_deref())
            .flatten();
        let preferred_attempt = if preferred_bootstrap.is_some() {
            handshake_fail_streak
        } else {
            0
        };
        let mut initial_mask = bootstrap_cache::select_initial_mask_with_preference(
            preshared_key.as_ref(),
            preferred_attempt,
            server_signing_key.as_ref(),
            preferred_bootstrap,
        );
        if initial_mask.is_none() && !bootstrap_descriptor_urls.is_empty() {
            bootstrap_cache::refresh_from_urls(
                &bootstrap_descriptor_urls,
                server_signing_key.as_ref(),
            )
            .await;
            initial_mask = bootstrap_cache::select_initial_mask_with_preference(
                preshared_key.as_ref(),
                preferred_attempt,
                server_signing_key.as_ref(),
                preferred_bootstrap,
            );
        }

        // FIX (Jul 15): sticky last-known-good mask. In AUTO mode (no explicit
        // --preferred-mask / --polymorphic-base), once a mask has carried real
        // data this process, reuse it across reconnects instead of re-deriving
        // from the churning descriptor set — which otherwise hops masks on every
        // data-watchdog reconnect and never lets the data plane settle. Yields to
        // the handshake-fallback threshold (handled below) so a no-longer-
        // matchable sticky mask cannot wedge the client. Mirrors the mobile cores.
        let initial_mask = if args.preferred_mask.is_none()
            && args.polymorphic_base.is_none()
            && handshake_fail_streak < HANDSHAKE_FALLBACK_THRESHOLD
        {
            bootstrap_cache::LAST_GOOD_MASK
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .or(initial_mask)
        } else {
            initial_mask
        };

        let initial_mask = if no_fallback {
            match initial_mask {
                Some(mask) => mask,
                None => {
                    error!(
                        "No valid bootstrap descriptors available and fallback disabled. \
                         Ensure multi-channel bootstrap is configured or descriptors are cached."
                    );
                    crate::report_status(format_args!("reconnecting"));
                    wait_reconnect_backoff(backoff, &shutdown).await;
                    backoff = std::cmp::min(backoff * 2, max_backoff);
                    continue;
                }
            }
        } else {
            // Development mode: fall back to built-in mask if no cached descriptors
            #[cfg(feature = "production-secure")]
            {
                match initial_mask {
                    Some(mask) => mask,
                    None => {
                        error!("No valid bootstrap descriptors available");
                        crate::report_status(format_args!("reconnecting"));
                        wait_reconnect_backoff(backoff, &shutdown).await;
                        backoff = std::cmp::min(backoff * 2, max_backoff);
                        continue;
                    }
                }
            }
            #[cfg(not(feature = "production-secure"))]
            {
                // psk-based fallback provides a stable development experience without requiring descriptor management, while still allowing testing of the full mask selection and rotation logic.
                match initial_mask {
                    Some(mask) => mask,
                    None => match &preshared_key {
                        Some(psk_bytes) => bootstrap_mask_for_psk(psk_bytes),
                        None => bootstrap_default(),
                    },
                }
            }
        };

        // 3c: whether THIS iteration's initial_mask came from the resilience
        // fallback below rather than normal bootstrap selection. Threaded
        // into ClientConfig so the client can surface it to file-polling
        // GUIs (Windows traffic.stats `fallback:` key); the stdout
        // AIVPN-STATUS line right below covers stdout-reading GUIs (Linux)
        // and the CLI. Declared unconditionally (defaults false) so
        // production-secure builds — which never take the branch below —
        // still have a value to put in ClientConfig. `mut` is unused (and
        // allowed) specifically in production-secure builds, where the
        // fallback branch that mutates it is compiled out entirely.
        #[allow(unused_mut)]
        let mut is_bootstrap_fallback = false;

        // Resilience net (F1): after repeated handshakes that never connected,
        // abandon the descriptor-derived mask for the built-in default preset,
        // which every server matches. Only in builds that permit the built-in
        // fallback bootstrap — a production-secure client must stay on signed
        // descriptors even at the cost of availability. An explicit
        // --preferred-mask / --polymorphic-base below still takes precedence.
        #[cfg(not(feature = "production-secure"))]
        let initial_mask = if !no_fallback
            && handshake_fail_streak >= HANDSHAKE_FALLBACK_THRESHOLD
            && !(preferred_bootstrap.is_some() && initial_mask.mask_id.starts_with("bootstrap:"))
        {
            warn!(
                "После {} неудачных handshake пробуем следующую встроенную резервную маску",
                handshake_fail_streak
            );
            // 3c: machine-readable status line (mirrors "AIVPN-STATUS
            // connected <ip>") so the CLI and stdout-reading GUIs (Linux)
            // can show a "using built-in mask (fallback)" indicator.
            crate::report_status(format_args!("bootstrap-fallback"));
            is_bootstrap_fallback = true;
            aivpn_common::mask::preset_masks::fallback_for_attempt(
                preshared_key.as_ref(),
                handshake_fail_streak,
            )
        } else {
            initial_mask
        };

        // Ошибка связи не исключает доверенный дескриптор навсегда.
        #[cfg(feature = "production-secure")]
        let initial_mask = if handshake_fail_streak >= HANDSHAKE_FALLBACK_THRESHOLD {
            if handshake_fail_streak % HANDSHAKE_FALLBACK_THRESHOLD == 0 {
                let refetched = bootstrap_cache::refresh_from_urls(
                    &bootstrap_descriptor_urls,
                    server_signing_key.as_ref(),
                )
                .await;
                if refetched > 0 {
                    info!("Обновлено bootstrap-дескрипторов: {refetched}");
                }
            }
            bootstrap_cache::select_initial_mask_with_preference(
                preshared_key.as_ref(),
                handshake_fail_streak,
                server_signing_key.as_ref(),
                preferred_bootstrap,
            )
            .unwrap_or(initial_mask)
        } else {
            initial_mask
        };

        // Honor --preferred-mask: override with a named built-in preset when
        // available. In polymorphic mode we deliberately leave the initial mask
        // as the bootstrap fallback (matching every GUI) so the opening burst
        // isn't a fingerprintable named preset — the server pushes the
        // per-session variant via MaskUpdate one RTT later. So --polymorphic-base
        // takes precedence and suppresses --preferred-mask.
        let initial_mask = if args.polymorphic_base.is_some() {
            if args.preferred_mask.is_some() {
                warn!("--polymorphic-base set; ignoring --preferred-mask for the initial mask");
            }
            initial_mask
        } else if let Some(ref name) = args.preferred_mask {
            match aivpn_common::mask::preset_masks::by_id(name.as_str()) {
                Some(m) => {
                    if unsigned_preset_replaces_authenticated_descriptor(
                        &initial_mask.mask_id,
                        true,
                    ) {
                        if aivpn_common::mask::mask_matches_preferred_base(&initial_mask, name) {
                            info!("Выбран проверенный bootstrap-кандидат базы '{}'", name);
                        } else {
                            warn!(
                                "Базы '{}' нет среди проверенных slots; opening '{}', запрос после PFS",
                                name, initial_mask.mask_id
                            );
                        }
                        initial_mask
                    } else {
                        info!("Using preferred mask '{}'", name);
                        m
                    }
                }
                None => {
                    warn!(
                        "Preferred mask '{}' not found in built-in presets, using bootstrap selection",
                        name
                    );
                    initial_mask
                }
            }
        } else {
            initial_mask
        };

        // §2 L3 — soft regional-hint bias. When the user opts in to hints and a
        // country is set, and there is NO explicit --preferred-mask /
        // --polymorphic-base override, softly steer the initial mask toward the
        // preset that the server reported working best in this region. Rules
        // that keep this SOFT and safe:
        //   - Never overrides an explicit --preferred-mask/--polymorphic-base
        //     (those branches above already produced a mask; this only runs in
        //     the plain fallthrough case).
        //   - Never runs in `no_fallback`/production-secure mode, where the
        //     opening mask MUST be a valid signed bootstrap descriptor — biasing
        //     it to a named preset would break bootstrap security.
        //   - Only applies when a hinted mask is a KNOWN built-in preset with a
        //     success score at or above `HINT_BIAS_MIN_SCORE`; otherwise the
        //     bootstrap-selected mask is kept unchanged.
        // production-secure не подменяет маску открытия региональным пресетом.
        // В обычной сборке подсказка тоже не вытесняет дескриптор bootstrap:.
        #[cfg(feature = "production-secure")]
        if args.receive_mask_hints
            && args.preferred_mask.is_none()
            && args.polymorphic_base.is_none()
        {
            warn!(
                "production-secure: региональные подсказки не заменяют маску открытия неподписанным пресетом"
            );
        }
        #[cfg(feature = "production-secure")]
        let hints_allowed = false;
        #[cfg(not(feature = "production-secure"))]
        let hints_allowed = {
            let requested = args.receive_mask_hints
                && !no_fallback
                && args.preferred_mask.is_none()
                && args.polymorphic_base.is_none();
            if requested
                && unsigned_preset_replaces_authenticated_descriptor(&initial_mask.mask_id, true)
            {
                warn!(
                    "Региональная подсказка не заменяет проверенный дескриптор '{}' неподписанным пресетом",
                    initial_mask.mask_id
                );
                false
            } else {
                requested
            }
        };
        let initial_mask = if hints_allowed {
            if let Some(cc) = country_code {
                let hints = RegionalHintsStore::load_default().for_region(cc);
                let biased = hints.into_iter().find_map(|(mask_id, score)| {
                    if score < HINT_BIAS_MIN_SCORE {
                        return None;
                    }
                    aivpn_common::mask::preset_masks::by_id(&mask_id).map(|m| (mask_id, score, m))
                });
                match biased {
                    Some((mask_id, score, mask)) => {
                        info!(
                            "Regional hint bias: using mask '{}' (score {:.2}) for region {}{}",
                            mask_id, score, cc[0] as char, cc[1] as char
                        );
                        mask
                    }
                    None => initial_mask,
                }
            } else {
                initial_mask
            }
        } else {
            initial_mask
        };
        let post_pfs_preference = aivpn_common::mask::post_pfs_mask_preference(
            args.preferred_mask.as_deref(),
            args.polymorphic_base.as_deref(),
            &initial_mask,
        );
        // Capture the attempt's base mask family for §2 failure attribution
        // before `initial_mask` is moved into ClientConfig below.
        //
        // In polymorphic mode the initial mask is deliberately the
        // bootstrap-fallback family (so the opening burst isn't a named preset),
        // but the mask the session actually runs is the server-pushed per-session
        // variant of `--polymorphic-base`. Attributing a failed attempt to the
        // fallback family would silently blame the wrong family for every §3
        // session, defeating §2. So prefer the configured polymorphic base when
        // set; otherwise fall back to the bootstrap/initial mask family. Kept
        // consistent with the success path in `client.rs`.
        let attempt_mask_family = match args.polymorphic_base.as_deref() {
            Some(base) => base_mask_family(base),
            None => base_mask_family(&initial_mask.mask_id),
        };

        let mut tun_config = TunnelConfig::from_network_config(
            tun_name.clone(),
            network_config.clone(),
            full_tunnel,
        );
        apply_split_routes(&mut tun_config, &args, file_config.as_ref());
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            tun_config.tunnel_dns.clone_from(&tunnel_dns);
        }
        tun_config.kill_switch = args.kill_switch
            || file_config
                .as_ref()
                .and_then(|c| c.kill_switch)
                .unwrap_or(false);

        // Failover: pick next healthy node from pool, or fall back to primary
        let attempt_transport = local_transport.as_ref().filter(|_| {
            transport_policy
                .as_ref()
                .is_none_or(|policy| policy.use_registered_transport())
        });
        if transport_policy.is_some() {
            crate::report_status(format_args!(
                "transport {}",
                attempt_transport.map_or("direct", |config| config.name())
            ));
        }
        let active_server_addr = if attempt_transport.is_none() {
            server_pool.as_ref().and_then(|pool| pool.next_server())
        } else {
            None
        };
        let active_server = active_server_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| server_addr.clone());

        let config = ClientConfig {
            server_addr: active_server,
            server_public_key,
            server_signing_key,
            preshared_key,
            initial_mask,
            tun_config,
            proxy_listen,
            proxy_dns: args.proxy_dns.clone(),
            mtls_cert: mtls_cert.clone(),
            initial_adaptive_level,
            polymorphic_base: post_pfs_preference,
            // §2 crowdsourced blocking feedback — opt-in, OFF unless the user
            // explicitly enables it via CLI flags (or a GUI that passes them).
            share_mask_feedback: args.share_mask_feedback,
            receive_mask_hints: args.receive_mask_hints,
            country_code,
            mask_operator_pubkey,
            mask_verify_mode,
            network_change_notify: network_change_notify.clone(),
            is_bootstrap_fallback,
            control_only: false,
            inbound_control_tap: None,
            node_identity: None,
            pool_node_id: None,
            remote_verified_node: None,
            remote_enroll_hook: None,
            transport: attempt_transport.cloned(),
        };

        match AivpnClient::new(config) {
            Ok(mut client) => {
                client.physical_network = physical_network.clone();
                client.set_upload_shaping(upload_shaping);
                client.set_dns_proxy_gate(dns_proxy_gate.clone());
                client.set_transport_registry(registry.clone(), guard.clone());
                if attempt_transport.is_none() {
                    if let Some(factory) = local_transport
                        .as_ref()
                        .and_then(|config| registry.get(config.name()))
                    {
                        client.set_direct_observer(factory.clone());
                    }
                }
                info!("Client initialized successfully (TUN: {})", tun_name);

                client.set_admin_listen(args.admin_listen);

                let connect_started = std::time::Instant::now();
                let run_result = client.run(shutdown.clone()).await;
                if matches!(&run_result, Err(aivpn_common::Error::Io(error)) if error.kind() == std::io::ErrorKind::AddrInUse)
                {
                    error!("Local address already in use; choose distinct --admin-listen and --proxy-listen ports");
                    client.deactivate_kill_switch();
                    if let Some(ks) = &mut reconnect_kill_switch {
                        ks.deactivate();
                    }
                    std::process::exit(1);
                }

                let path_failure = run_result
                    .as_ref()
                    .err()
                    .and_then(|e| client.attempt_failure(e));
                // Остановка, смена сети и сбой локального TUN ничего не говорят о маске и сервере.
                let failed_attempt = run_result.is_err()
                    && !client.terminal_rejected()
                    && !client.access_paused()
                    && !client.local_setup_failed
                    && path_failure
                        != Some(aivpn_common::transport::AttemptFailure::NetworkChanged);
                // §2 L2 failure attribution — did this attempt ever reach a
                // connected state? An attempt that never connected is evidence
                // the mask may be blocked; record it (subject to the consecutive
                // threshold) so the next successful connection reports it. A
                // successful connection clears the family's failure streak.
                // F1 resilience streak — independent of feedback opt-in. A real
                // connection clears it; a dead handshake grows it until the
                // built-in-mask fallback above kicks in.
                if client.ever_connected() {
                    handshake_fail_streak = 0;
                } else if failed_attempt {
                    handshake_fail_streak = handshake_fail_streak.saturating_add(1);
                }

                // Wire the pool's health tracking to the real connection outcome —
                // without this, `NodeState::is_healthy()` never sees a failure and
                // `next_server()` (Failover mode) retries the same dead primary
                // forever instead of advancing to a peer.
                if let (Some(pool), Some(addr)) = (server_pool.as_ref(), active_server_addr) {
                    if client.ever_connected() {
                        pool.report_success(addr);
                        let rtt = client.last_rtt_ms();
                        if rtt > 0 {
                            pool.update_rtt(addr, rtt as f64);
                        }
                    } else if failed_attempt {
                        pool.report_failure(addr);
                    }
                }

                if feedback_share_enabled {
                    if client.ever_connected() {
                        consecutive_fails.remove(&attempt_mask_family);
                    } else if failed_attempt {
                        let mut log = MaskFeedbackLog::load_default();
                        let threshold = log.failure_threshold().max(1);
                        let count = consecutive_fails
                            .entry(attempt_mask_family.clone())
                            .or_insert(0);
                        *count = count.saturating_add(1);
                        if *count >= threshold {
                            log.append(attempt_mask_family.clone(), false);
                            info!(
                                "§2 recorded mask FAILURE for family '{}' ({} consecutive failed attempts)",
                                attempt_mask_family, count
                            );
                            *count = 0;
                        }
                    }
                }

                match run_result {
                    Ok(()) => {
                        // Clean shutdown — deactivate kill-switch before exiting
                        if !retain_firewall.load(Ordering::SeqCst) {
                            client.deactivate_kill_switch();
                        }
                        break;
                    }
                    Err(e) => {
                        // Временная блокировка обрабатывается отдельно ниже.
                        if client.terminal_rejected() {
                            error!(
                                "Handshake rejected by server: {} — not retrying",
                                handshake_reject_message(client.reject_reason())
                            );
                            if !retain_firewall.load(Ordering::SeqCst) {
                                client.deactivate_kill_switch();
                            }
                            if let Some(ks) = &mut reconnect_kill_switch {
                                if !retain_firewall.load(Ordering::SeqCst) {
                                    ks.deactivate();
                                }
                            }
                            // Сохраняем rejected последним статусом для читателя stdout.
                            return;
                        }
                        // A connection that stayed up beyond the healthy threshold is
                        // treated as a genuinely established session, so its backoff
                        // resets to the initial value. Without this, a transient drop
                        // after hours of healthy uptime would inherit the grown backoff
                        // from earlier failures (up to max_backoff) and stall the first
                        // reconnect attempt for up to a full minute.
                        if let (Some(policy), Some(failure)) = (
                            transport_policy.as_mut(),
                            path_failure.filter(|_| !client.access_paused()),
                        ) {
                            policy.on_failure(failure);
                        }
                        let uptime = connect_started.elapsed();
                        if client.access_paused() {
                            backoff = backoff.max(std::time::Duration::from_secs(
                                aivpn_common::protocol::ACCESS_RETRY_SECONDS,
                            ));
                        } else if client.ever_connected() && should_reset_backoff(uptime) {
                            backoff = INITIAL_BACKOFF;
                        }
                        warn!(
                            "Client run failed after {}s: {}. Reconnecting in {}s",
                            uptime.as_secs(),
                            e,
                            backoff.as_secs()
                        );
                        if let Some(ks) = client.take_kill_switch() {
                            reconnect_kill_switch = Some(ks);
                        }
                    }
                }
            }
            Err(e) => {
                error!(
                    "Failed to create client: {}. Reconnecting in {}s",
                    e,
                    backoff.as_secs()
                );
            }
        }

        if shutdown.load(Ordering::SeqCst) {
            info!("Shutdown requested after failure");
            break;
        }

        crate::report_status(format_args!("reconnecting"));
        tokio::select! {
            _ = crate::net_change::physical::changed(physical_network.clone()) => {},
            _ = wait_reconnect_backoff(backoff, &shutdown) => {
                backoff = std::cmp::min(backoff * 2, max_backoff);
            }
        }
    }
    if let Some(ks) = &mut reconnect_kill_switch {
        if !retain_firewall.load(Ordering::SeqCst) {
            ks.deactivate();
        }
    }
    crate::report_status(format_args!("disconnected"));
}

/// Parse an `aivpn://` connection key and return the decoded JSON value.
///
/// Accepts both the full `aivpn://...` URI form and a bare base64url payload.
/// Returns an error string on any parse failure so callers can surface a
/// human-readable message without calling `std::process::exit`.
fn parse_connection_key(conn_key: &str) -> Result<serde_json::Value, String> {
    let payload = conn_key
        .trim()
        .strip_prefix("aivpn://")
        .unwrap_or(conn_key.trim());
    use base64::engine::general_purpose;
    let json_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| general_purpose::URL_SAFE.decode(payload))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(payload))
        .or_else(|_| general_purpose::STANDARD.decode(payload))
        .map_err(|e| format!("Invalid connection key base64: {}", e))?;
    serde_json::from_slice(&json_bytes).map_err(|e| format!("Malformed connection key JSON: {}", e))
}

fn fallback_network_config(tun_addr: &str) -> ClientNetworkConfig {
    let client_ip = tun_addr.parse::<Ipv4Addr>().unwrap_or_else(|_| {
        error!("Invalid TUN address '{}': expected IPv4 address", tun_addr);
        std::process::exit(1);
    });

    ClientNetworkConfig::from_legacy_address(client_ip)
}

/// Which datagram transport this run should open, if configuration names one.
///
/// Deliberately configuration-only: there is no command-line flag and no UI
/// control for this, so the choice cannot be made accidentally and does not
/// have to be represented anywhere a user can see. `AIVPN_TRANSPORT` names the
/// transport; `AIVPN_TRANSPORT_PARAMS` carries base64 parameters that are
/// passed through without being parsed here - what they mean is entirely the
/// business of whichever factory claimed the name.
///
/// `None` - the case in a build that registers nothing - is the direct UDP
/// socket the client has always used.
fn transport_config(
    runtime: aivpn_common::transport::RuntimeConfig,
) -> Result<Option<aivpn_common::transport::TransportConfig>, String> {
    let name = match std::env::var("AIVPN_TRANSPORT") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(_) => return Err("AIVPN_TRANSPORT должен быть UTF-8".into()),
    };
    let name = name.trim();
    if name.is_empty() {
        return Ok(None);
    }
    let params = match std::env::var("AIVPN_TRANSPORT_PARAMS") {
        Ok(value) => decode_transport_params(&value)?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(_) => return Err("AIVPN_TRANSPORT_PARAMS должен быть UTF-8".into()),
    };
    Ok(Some(
        aivpn_common::transport::TransportConfig::new(name, params).with_runtime_config(runtime),
    ))
}

fn decode_transport_params(value: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| "неверный AIVPN_TRANSPORT_PARAMS".into())
}

/// Политика из того же `--config`, что и остальные поля клиента, либо из
/// стандартного общего файла. Отсутствующий файл оставляет значение по
/// умолчанию. Существующий неверный файл не подменяет `false` на `true`.
fn runtime_policy(
    config_path: Option<&str>,
) -> Result<aivpn_common::transport::RuntimeConfig, String> {
    match config_path {
        Some(path) => aivpn_common::transport::RuntimeConfig::load_file(path),
        None => aivpn_common::transport::RuntimeConfig::load_default_file(
            aivpn_common::transport::default_config_path(),
        ),
    }
    .map_err(|error| error.to_string())
}

/// The transports this binary can open.
///
/// This function is the extension point: a build that plugs in additional
/// datagram transports registers them here, and nothing else in the client
/// changes - it resolves whatever `transport_config()` asks for against this
/// registry and otherwise knows nothing about what is in it. The default build
/// registers none, so the only path is the direct UDP socket.
fn transport_registry(
    extra: Vec<std::sync::Arc<dyn aivpn_common::transport::TransportFactory>>,
) -> aivpn_common::transport::TransportRegistry {
    let mut registry = aivpn_common::transport::TransportRegistry::new();
    for factory in extra {
        registry.register(factory);
    }
    registry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn proxy_upstream_becomes_the_dns_server_of_the_full_tunnel() {
        let quad9 = std::net::Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(proxied_tunnel_dns("9.9.9.9:53"), Some(vec![quad9]));
        assert_eq!(proxied_tunnel_dns("10.0.0.1:5353"), Some(Vec::new()));
        assert_eq!(proxied_tunnel_dns("[2001:db8::1]:53"), Some(Vec::new()));
        assert_eq!(proxied_tunnel_dns("dns.example"), None);
    }

    #[test]
    fn split_switch_preserves_saved_routes_and_cli_overrides_file() {
        let config: ClientFileConfig = serde_json::from_str(r#"{"split_enabled":false,"full_tunnel":false,"include_routes":["203.0.113.0/24"],"exclude_routes":["192.0.2.0/24"]}"#).unwrap();
        for (flag, enabled) in [
            (None, false),
            (Some("--split-enabled=false"), false),
            (Some("--split-enabled=true"), true),
        ] {
            let mut argv = vec!["aivpn-client", "--dns-proxy", "127.0.0.1:5300"];
            argv.extend(flag);
            let args = ClientArgs::try_parse_from(argv).unwrap();
            let mut tunnel = TunnelConfig::default();
            apply_split_routes(&mut tunnel, &args, Some(&config));
            if enabled {
                assert!(tunnel.include_routes.contains(&"203.0.113.0/24".into()));
                assert_eq!(tunnel.exclude_routes, vec!["192.0.2.0/24"]);
            } else {
                assert!(tunnel.full_tunnel);
                assert!(tunnel.include_routes.is_empty());
                assert!(tunnel.exclude_routes.is_empty());
            }
            assert_eq!(
                config.include_routes.as_ref().unwrap(),
                &vec!["203.0.113.0/24"]
            );
            assert_eq!(
                config.exclude_routes.as_ref().unwrap(),
                &vec!["192.0.2.0/24"]
            );
        }
        let legacy: ClientFileConfig =
            serde_json::from_str(r#"{"include_routes":["203.0.113.0/24"]}"#).unwrap();
        let args = ClientArgs::try_parse_from(["aivpn-client"]).unwrap();
        let mut tunnel = TunnelConfig::default();
        apply_split_routes(&mut tunnel, &args, Some(&legacy));
        assert_eq!(tunnel.include_routes, vec!["203.0.113.0/24"]);
        assert!(!tunnel.full_tunnel);
    }

    #[cfg(not(feature = "production-secure"))]
    #[test]
    fn first_cli_mask_keeps_the_shared_bootstrap_mapping_when_catalog_grows() {
        for seed in 0..=255u8 {
            let psk = [seed; 32];
            assert_eq!(
                bootstrap_mask_for_psk(&psk).mask_id,
                aivpn_common::mask::preset_masks::bootstrap_for_psk(Some(&psk)).mask_id,
                "PSK seed {seed}"
            );
        }
    }
    #[test]
    fn malformed_transport_parameters_are_not_an_empty_profile() {
        assert!(decode_transport_params("private-invalid-%").is_err());
        assert_eq!(decode_transport_params("").unwrap(), Vec::<u8>::new());
        assert_eq!(decode_transport_params("e30=").unwrap(), b"{}");
        assert!(!decode_transport_params("private-invalid-%")
            .unwrap_err()
            .contains("private-invalid"));
    }

    #[test]
    fn local_policy_remains_separate_from_connection_key_and_room() {
        let path = std::env::temp_dir().join(format!(
            "aivpn-cli-policy-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::write(
            &path,
            r#"{"server_addr":"198.51.100.8:443","traffic_adaptation":false}"#,
        )
        .unwrap();
        let key = make_conn_key(r#"{"s":"198.51.100.9:443","k":"abc"}"#);
        let parsed = parse_connection_key(&key).unwrap();
        assert_eq!(parsed["s"].as_str(), Some("198.51.100.9:443"));
        let policy = load_client_file_config(Some(path.to_str().unwrap()))
            .unwrap()
            .unwrap()
            .runtime;
        let params = br#"{"room":"north","traffic_adaptation":true}"#.to_vec();
        let cfg = aivpn_common::transport::TransportConfig::new("local", params)
            .with_runtime_config(policy);
        let _ = std::fs::remove_file(&path);
        assert!(!cfg.runtime_config().traffic_adaptation);
        assert_eq!(
            cfg.params(),
            br#"{"room":"north","traffic_adaptation":true}"#
        );
    }

    #[test]
    fn explicit_missing_policy_file_is_an_error() {
        let path = std::env::temp_dir().join(format!(
            "aivpn-cli-missing-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        assert!(runtime_policy(Some(path.to_str().unwrap())).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_interrupts_reconnect_backoff() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let task = tokio::spawn(async move {
            wait_reconnect_backoff(Duration::from_secs(60), &flag).await;
        });
        tokio::task::yield_now().await;
        shutdown.store(true, Ordering::SeqCst);
        tokio::time::advance(Duration::from_millis(101)).await;
        tokio::task::yield_now().await;
        let finished = task.is_finished();
        task.abort();
        assert!(
            finished,
            "intentional shutdown must not wait the full backoff"
        );
    }

    /// Build a valid aivpn:// connection key from a JSON object literal.
    fn make_conn_key(json: &str) -> String {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
        format!("aivpn://{}", encoded)
    }

    // ── valid key round-trip ──────────────────────────────────────────────────

    #[test]
    fn admin_endpoint_is_available_before_and_after_subcommand() {
        for argv in [
            vec![
                "aivpn-client",
                "--admin-listen",
                "127.0.0.1:44302",
                "record",
                "status",
            ],
            vec![
                "aivpn-client",
                "record",
                "status",
                "--admin-listen",
                "127.0.0.1:44302",
            ],
        ] {
            assert_eq!(
                ClientArgs::try_parse_from(argv)
                    .unwrap()
                    .admin_listen
                    .port(),
                44302
            );
        }
        let args =
            ClientArgs::try_parse_from(["aivpn-client", "role", "--socket", "127.0.0.1:44303"])
                .unwrap();
        assert!(
            matches!(args.command, Some(ClientCommand::Role { socket: Some(addr), .. }) if addr.port() == 44303)
        );
    }

    #[test]
    fn disabled_alice_cannot_be_selected_as_a_builtin_mask() {
        for argument in ["--preferred-mask", "--polymorphic-base"] {
            assert!(
                ClientArgs::try_parse_from(["aivpn-client", argument, "yandex_alice_v1"]).is_err(),
                "Отключенный профиль не должен запускать подключение"
            );
        }
    }

    #[test]
    fn mask_arguments_accept_all_assets_and_reject_unknown_names() {
        for argument in ["--preferred-mask", "--polymorphic-base"] {
            for id in aivpn_common::mask::preset_masks::ids() {
                assert!(ClientArgs::try_parse_from(["aivpn-client", argument, id]).is_ok());
            }
            assert!(ClientArgs::try_parse_from(["aivpn-client", argument, "typo_mask"]).is_err());
        }
    }

    #[test]
    fn test_parse_connection_key_valid_full() {
        // A realistic key contains server address (s), server public key (k), and PSK (p).
        let json = r#"{"s":"1.2.3.4:443","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","p":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
        let key = make_conn_key(json);
        let val = parse_connection_key(&key).expect("must parse");
        assert_eq!(val["s"].as_str().unwrap(), "1.2.3.4:443");
        assert!(val["k"].as_str().is_some());
        assert!(val["p"].as_str().is_some());
    }

    #[test]
    fn test_parse_connection_key_bare_payload_without_prefix() {
        // Bare base64url (no "aivpn://" prefix) must also be accepted.
        let json = r#"{"s":"10.0.0.1:1194","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
        let bare = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
        let val = parse_connection_key(&bare).expect("must parse bare payload");
        assert_eq!(val["s"].as_str().unwrap(), "10.0.0.1:1194");
    }

    #[test]
    fn accepts_the_same_profile_encodings_as_both_desktop_guis() {
        use base64::engine::general_purpose::*;
        let json = serde_json::json!({"s":"vpn.test:443", "name":"🔵 test"});
        for engine in [URL_SAFE, URL_SAFE_NO_PAD, STANDARD, STANDARD_NO_PAD] {
            let payload = engine.encode(json.to_string());
            assert_eq!(
                parse_connection_key(&format!(" aivpn://{payload} ")).unwrap(),
                json
            );
        }
    }

    #[test]
    fn test_parse_connection_key_optional_network_config() {
        // The "n" field carries a ClientNetworkConfig block.
        let json = r#"{"s":"1.2.3.4:443","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","n":{"client_ip":"10.8.0.2","server_vpn_ip":"10.8.0.1","prefix_len":24,"mtu":1400,"mdh_len":20}}"#;
        let key = make_conn_key(json);
        let val = parse_connection_key(&key).expect("must parse");
        assert!(
            val.get("n").is_some(),
            "network config block must survive round-trip"
        );
    }

    #[test]
    fn test_parse_connection_key_with_server_pool() {
        // The "pool" field carries a Vec<ServerEntry>.
        let json = r#"{"s":"node1.example.com:443","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","pool":[{"addr":"node2.example.com:443"},{"addr":"node3.example.com:443"}]}"#;
        let key = make_conn_key(json);
        let val = parse_connection_key(&key).expect("must parse");
        let pool = val["pool"].as_array().expect("pool must be an array");
        assert_eq!(pool.len(), 2);
    }

    // ── invalid / malformed keys ──────────────────────────────────────────────

    #[test]
    fn test_parse_connection_key_rejects_invalid_base64() {
        let err = parse_connection_key("aivpn://this is not valid base64!!!");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Invalid connection key"));
    }

    #[test]
    fn test_parse_connection_key_rejects_non_json_payload() {
        // Valid base64 but the decoded content is not JSON.
        let bad = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"not json");
        let err = parse_connection_key(&format!("aivpn://{}", bad));
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Malformed connection key"));
    }

    #[test]
    fn test_parse_connection_key_empty_object_is_valid_json() {
        // An empty JSON object parses without error (missing fields are caught
        // later by the caller — that's not the parser's job).
        let key = make_conn_key("{}");
        assert!(parse_connection_key(&key).is_ok());
    }

    // ── fallback_network_config ───────────────────────────────────────────────

    #[test]
    fn test_fallback_network_config_parses_valid_ipv4() {
        let cfg = fallback_network_config("10.0.0.5");
        assert_eq!(cfg.client_ip.to_string(), "10.0.0.5");
        assert_eq!(cfg.prefix_len, 24);
        assert_eq!(cfg.mtu, DEFAULT_VPN_MTU);
        assert_eq!(cfg.mdh_len, 20);
        assert!(cfg.keepalive_secs.is_none());
    }

    // ── decode_base64_key ────────────────────────────────────────────────────

    #[test]
    fn test_should_reset_backoff_healthy_session() {
        // A session that lasted past the healthy threshold resets the backoff.
        assert!(should_reset_backoff(HEALTHY_CONNECTION_THRESHOLD));
        assert!(should_reset_backoff(Duration::from_secs(3600)));
    }

    #[test]
    fn test_should_reset_backoff_short_session() {
        // A session that dropped quickly (e.g. failed handshake) keeps growing
        // the backoff instead of resetting it.
        assert!(!should_reset_backoff(Duration::from_secs(0)));
        assert!(!should_reset_backoff(Duration::from_secs(1)));
        assert!(!should_reset_backoff(
            HEALTHY_CONNECTION_THRESHOLD - Duration::from_millis(1)
        ));
    }

    #[test]
    fn test_decode_base64_key_valid_32_bytes() {
        // 32 zero bytes encoded in standard base64.
        let b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        let key = decode_base64_key("test key", &b64);
        assert_eq!(key, [0u8; 32]);
    }

    #[test]
    fn preset_does_not_replace_bootstrap_descriptor() {
        assert!(unsigned_preset_replaces_authenticated_descriptor(
            "bootstrap:epoch:webrtc_zoom_v3:1:aa",
            true
        ));
        assert!(!unsigned_preset_replaces_authenticated_descriptor(
            "webrtc_zoom_v3",
            true
        ));
        assert!(!unsigned_preset_replaces_authenticated_descriptor(
            "bootstrap:epoch:webrtc_zoom_v3:1:aa",
            false
        ));
        assert!(production_secure_client_keys_present(
            Some(&[1u8; 32]),
            Some(&[2u8; 32])
        ));
        assert!(!production_secure_client_keys_present(
            None,
            Some(&[2u8; 32])
        ));
        assert!(!production_secure_client_keys_present(
            Some(&[1u8; 32]),
            None
        ));
    }

    #[cfg(not(feature = "production-secure"))]
    #[test]
    fn client_verify_mode_defaults_to_warn() {
        assert_eq!(
            parse_client_mask_verify_mode(None).unwrap(),
            aivpn_common::mask::MaskVerifyMode::Warn
        );
        assert_eq!(
            parse_client_mask_verify_mode(Some("off")).unwrap(),
            aivpn_common::mask::MaskVerifyMode::Off
        );
        assert!(parse_client_mask_verify_mode(Some("nope")).is_err());
    }

    #[cfg(feature = "production-secure")]
    #[test]
    fn client_verify_mode_production_secure_enforce_only() {
        assert_eq!(
            parse_client_mask_verify_mode(None).unwrap(),
            aivpn_common::mask::MaskVerifyMode::Enforce
        );
        assert_eq!(
            parse_client_mask_verify_mode(Some("enforce")).unwrap(),
            aivpn_common::mask::MaskVerifyMode::Enforce
        );
        let off = parse_client_mask_verify_mode(Some("off")).unwrap_err();
        assert!(off.contains("production-secure"), "{off}");
        assert!(parse_client_mask_verify_mode(Some("warn")).is_err());
        assert!(parse_client_mask_verify_mode(Some("  ")).is_err());
    }
}

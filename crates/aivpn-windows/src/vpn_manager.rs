//! VPN Manager — subprocess control for aivpn-client.exe
//!
//! Launches the Rust client binary in the background (no console window),
//! monitors its process state, reads traffic stats and recording status from file.
//!
//! SECURITY NOTE: The device public key (X25519) must NEVER be shown in the UI.
//! Exposing it would allow correlation attacks linking the user's device to VPN sessions.

#[cfg(windows)]
use aivpn_client::classic_windows::ClientProcess as Child;
use base64::Engine as _;
use std::path::PathBuf;
#[cfg(not(windows))]
use std::process::Child;
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(not(windows))]
const FIREWALL_CLEAR_TIMEOUT: Duration = Duration::from_secs(15);

// Системные утилиты Windows могут писать в тот же канал в локальной кодировке.
fn read_client_statuses(mut input: impl std::io::BufRead, mut receive: impl FnMut(&str) -> bool) {
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        match input.read_until(b'\n', &mut bytes) {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
            Ok(_) => {}
        }
        // Вывод утилиты без перевода строки может оказаться перед статусом.
        const MARKER: &[u8] = b"AIVPN-STATUS ";
        let Some(offset) = bytes
            .windows(MARKER.len())
            .position(|window| window == MARKER)
        else {
            continue;
        };
        if let Ok(line) = std::str::from_utf8(&bytes[offset..]) {
            if !receive(line.trim_end_matches(['\r', '\n'])) {
                break;
            }
        }
    }
}

/// Прежние версии хранили в этом поле адрес локального DNS-прокси с портом.
/// На Windows он не поддерживался, поэтому такое значение равно пустому.
fn tunnel_dns_argument(value: Option<&str>) -> Result<Option<&str>, String> {
    let Some(value) = value
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.parse::<std::net::SocketAddr>().is_err())
    else {
        return Ok(None);
    };
    // Вне Windows эта библиотека собирается только для проверок, без клиента.
    #[cfg(windows)]
    aivpn_client::tunnel::parse_tunnel_dns(value)
        .map_err(|error| format!("Invalid DNS servers for the VPN: {error}"))?;
    Ok(Some(value))
}

#[cfg(test)]
mod connection_status_tests {
    use super::*;

    #[test]
    fn dns_setting_accepts_servers_and_ignores_the_old_proxy_address() {
        for (value, expected) in [
            (None, None),
            (Some(""), None),
            (Some(" 127.0.0.1:5353 "), None),
            (Some("system"), Some("system")),
            (Some(" 9.9.9.9, 1.1.1.1 "), Some("9.9.9.9, 1.1.1.1")),
        ] {
            assert_eq!(tunnel_dns_argument(value), Ok(expected), "{value:?}");
        }
        #[cfg(windows)]
        assert!(tunnel_dns_argument(Some("dns.example")).is_err());
    }

    #[test]
    fn localized_tool_output_does_not_close_the_status_pipe() {
        let stream = b"AIVPN-STATUS connected 10.0.0.3\r\n\x8e\xea\xa8\xa1\xaa\xa0\r\nAIVPN-STATUS \xff\n\x8e\xea\xa8 AIVPN-STATUS reconnecting\nAIVPN-STATUS connected 10.0.0.3\n";
        let mut received = Vec::new();
        read_client_statuses(&stream[..], |line| {
            received.push(line.to_owned());
            true
        });
        assert_eq!(
            received,
            [
                "AIVPN-STATUS connected 10.0.0.3",
                "AIVPN-STATUS reconnecting",
                "AIVPN-STATUS connected 10.0.0.3"
            ]
        );
    }

    #[test]
    fn child_fixture() {
        if std::env::var_os("AIVPN_TEST_WAITING_CHILD").is_some() {
            std::thread::sleep(Duration::from_secs(5));
        }
    }

    fn waiting_child() -> Child {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "vpn_manager::connection_status_tests::child_fixture",
            ])
            .env("AIVPN_TEST_WAITING_CHILD", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        return Child::spawn(&mut command, false).unwrap();
        #[cfg(not(windows))]
        command.spawn().unwrap()
    }

    #[test]
    fn live_child_without_server_confirmation_remains_connecting() {
        let mut manager = VpnManager::new();
        manager.kill_switch_active = false;
        manager.last_recording_poll = Some(Instant::now());
        manager
            .recording_refresh_in_flight
            .store(true, std::sync::atomic::Ordering::SeqCst);
        manager.child = Some(waiting_child());
        manager.state = ConnectionState::Connecting;
        manager.poll_status();
        assert_eq!(manager.state, ConnectionState::Connecting);
    }

    #[test]
    fn machine_status_reconnect_and_terminal_refusal_are_authoritative() {
        let mut manager = VpnManager::new();
        manager.kill_switch_active = false;
        manager.child = Some(waiting_child());
        manager.apply_status_line("AIVPN-STATUS connected 10.0.0.3");
        assert_eq!(manager.state, ConnectionState::Connected);
        assert_eq!(manager.stats.vpn_ip.as_deref(), Some("10.0.0.3"));
        manager.apply_status_line("AIVPN-STATUS reconnecting");
        assert_eq!(manager.state, ConnectionState::Connecting);
        manager.apply_status_line("AIVPN-STATUS rejected expired");
        assert_eq!(manager.state, ConnectionState::Disconnected);
        assert!(manager.last_error.as_deref().unwrap().contains("expired"));
        manager.apply_status_line("AIVPN-STATUS disconnected");
        assert!(manager.last_error.as_deref().unwrap().contains("expired"));
    }

    #[test]
    fn confirmed_idle_tunnel_is_not_reported_as_failed() {
        let mut manager = VpnManager::new();
        manager.kill_switch_active = false;
        manager.child = Some(waiting_child());
        manager.apply_status_line("AIVPN-STATUS connected 10.0.0.3");
        manager.poll_status_with(|manager| {
            manager.stats.bytes_sent = 0;
            manager.stats.bytes_received = 0;
        });
        assert_eq!(manager.state, ConnectionState::Connected);
        assert!(manager.last_error.is_none(), "{:?}", manager.last_error);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
}

pub struct TrafficStats {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub quality_score: u8,
    pub server_adaptive_level: u8,
    pub fec_group: Option<u8>,
    /// Client's currently-effective VPN IP, from the `ip:` key the client's
    /// stats writer adds to traffic.stats. Unlike the connection key's own
    /// (static, one-time-parsed) `vpn_ip`, this reflects a server-assigned IP
    /// after a pool re-home. `None` before the first stats write with an
    /// `ip:` field arrives, or if that field failed to parse as an IPv4
    /// address (e.g. a torn read of the non-atomic stats write).
    pub vpn_ip: Option<String>,
    /// Признак встроенной резервной маски из traffic.stats и статуса stdout.
    pub fallback: bool,
}

// ── Recording ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum RecordingState {
    Idle,
    Starting(String),
    Recording(String),
    Stopping(String),
    Analyzing(String),
    Success(String, Option<String>), // service, mask_id
    Failed(String, String),          // service, reason
}

#[derive(Debug, Clone)]
pub struct RecordingResult {
    pub succeeded: bool,
    pub details: String,
}

/// Benchmark result parsed from `aivpn-client bench --json` output.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct BenchResult {
    #[serde(default)]
    pub throughput_method: String,
    #[serde(default)]
    pub throughput_limited: bool,
    pub throughput_up_kbps: f64,
    pub throughput_down_kbps: f64,
    pub latency_p50_ms: f64,
    pub latency_p95_ms: f64,
    pub latency_p99_ms: f64,
    pub packet_loss_pct: f64,
    pub quality_score: u8,
}

/// True for a well-formed mask id. Bounded length, ASCII alphanumerics plus
/// `_ : . -`  — a superset of both the server's own on-disk filename guard
/// (`mask_store::safe_mask_path`: alnum + `_` + `-`) and the macOS helper's
/// `isAcceptableMaskId` (`^[a-z0-9_]{1,64}$`), so it accepts every id either
/// component can legitimately emit while still rejecting anything that could
/// smuggle a second argv token, a shell metacharacter, or a path-traversal
/// sequence: no whitespace, quotes, slashes, backslashes, or control chars.
/// mask_id values are server-sourced (pushed via mask_catalog.json) and reach
/// this process's argv for a connection that may run UAC-elevated
/// (full-tunnel mode) — this is the last line of defense before Command::arg.
pub fn is_acceptable_mask_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-'))
}

pub struct VpnManager {
    state: ConnectionState,
    managed_profile: Option<String>,
    #[cfg(windows)]
    managed_administration: Option<aivpn_desktop_agent::client::SessionTarget>,
    child: Option<Child>,
    status_rx: Option<std::sync::mpsc::Receiver<String>>,
    terminal_status_error: bool,
    stats: TrafficStats,
    last_poll: Option<Instant>,
    pub client_binary: PathBuf,
    /// Server address extracted from the connection key at connect time.
    pub server_addr: Option<String>,
    // Recording
    pub recording_state: RecordingState,
    pub can_record_masks: bool,
    pub recording_capability_known: bool,
    pub last_recording_result: Option<RecordingResult>,
    minimum_recording_ts: u64,
    last_recording_poll: Option<Instant>,
    pub last_error: Option<String>,
    recording_refresh_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Timestamp when we entered Connected state — used to detect a stalled tunnel
    /// (process alive but Wintun failing in its reconnect loop).
    /// Session epoch (unix ms) from the stats file's `since:` key — stamped by
    /// the client child once per session. A CHANGE here means the child
    /// silently reconnected (new session): counters legitimately reset to
    /// lower values and the displayed uptime must restart with them. None
    /// until a session's first stats write arrives (or with an old-format
    /// client binary that writes no `since`).
    session_since_ms: Option<u64>,
    /// Whether the current session was started with --kill-switch. Used to run
    /// `kill-switch clear` after TerminateProcess so firewall rules don't stay active.
    kill_switch_active: bool,
    /// Windows Job Object handle (stored as usize) created with
    /// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. The client child is assigned to it so the OS
    /// force-terminates the tunnel process if the GUI dies without running Drop (crash,
    /// abort, or Task Manager kill), preventing an orphaned client and a duplicate client
    /// on the next launch. Best-effort: None means fall back to unmanaged child spawning.
    #[cfg(windows)]
    job_handle: Option<usize>,
    /// Поток сообщает интерфейсу о завершении клиента, в том числе при скрытом окне.
    /// После аварии сетевые ограничения сохраняются до явного отключения.
    #[cfg(windows)]
    supervisor: Option<SupervisorHandle>,
    /// Wakes the egui event loop (ctx.request_repaint) from background
    /// threads. Set once by the GUI right after startup, before any connect.
    wake_cb: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

/// Shared state between VpnManager (UI thread) and its per-session child
/// supervision thread.
#[cfg(windows)]
struct SupervisorHandle {
    /// Set by the UI thread before an INTENTIONAL kill (disconnect/Drop) so
    /// the supervisor doesn't misread it as a crash.
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl Drop for SupervisorHandle {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Очистка старого firewall должна завершиться до следующего подключения.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for VpnManager {
    fn drop(&mut self) {
        // Intentional teardown — stop the supervisor before killing the child
        // so it doesn't treat the kill as a crash.
        #[cfg(windows)]
        if let Some(s) = self.supervisor.as_ref() {
            s.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(ref mut c) = self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if self.kill_switch_active {
            self.clear_kill_switch_once();
        }
    }
}

impl VpnManager {
    pub fn new() -> Self {
        let client_binary = Self::find_client_binary();
        Self {
            state: ConnectionState::Disconnected,
            managed_profile: None,
            #[cfg(windows)]
            managed_administration: None,
            child: None,
            status_rx: None,
            terminal_status_error: false,
            stats: TrafficStats {
                bytes_sent: 0,
                bytes_received: 0,
                quality_score: 0,
                server_adaptive_level: 0,
                fec_group: None,
                // Pre-existing field (`vpn_ip`) was missing from this
                // literal in the working tree before this change — a latent
                // compile error this crate can't be built to catch on a
                // non-Windows host. Filled in here alongside the new
                // `fallback` field (3c) since both are being touched.
                vpn_ip: None,
                fallback: false,
            },
            last_poll: None,
            client_binary,
            server_addr: None,
            recording_state: RecordingState::Idle,
            can_record_masks: false,
            recording_capability_known: false,
            last_recording_result: None,
            minimum_recording_ts: 0,
            last_recording_poll: None,
            last_error: None,
            recording_refresh_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                false,
            )),
            session_since_ms: None,
            kill_switch_active: Self::kill_switch_marker_path().exists(),
            #[cfg(windows)]
            job_handle: create_kill_on_close_job(),
            #[cfg(windows)]
            supervisor: None,
            wake_cb: None,
        }
    }

    /// Register the callback that wakes the egui event loop
    /// (`ctx.request_repaint()`). Called once by the GUI at startup, before
    /// any connect, so every session's supervision thread can poke the UI.
    pub fn set_wake_callback(&mut self, cb: impl Fn() + Send + Sync + 'static) {
        self.wake_cb = Some(std::sync::Arc::new(cb));
    }

    pub fn state(&self) -> ConnectionState {
        self.state
    }

    #[cfg(windows)]
    pub(crate) fn managed_profile(&self) -> Option<&str> {
        self.managed_profile.as_deref()
    }

    #[cfg(windows)]
    pub(crate) fn prepare_desktop_request(&mut self) {
        self.managed_administration = None;
        self.state = ConnectionState::Connecting;
        self.last_error = None;
        self.stats.bytes_sent = 0;
        self.stats.bytes_received = 0;
        self.stats.vpn_ip = None;
        self.stats.fallback = false;
        self.session_since_ms = None;
        self.recording_state = RecordingState::Idle;
        self.can_record_masks = false;
        self.recording_capability_known = false;
        self.last_recording_result = None;
        self.minimum_recording_ts = 0;
    }

    #[cfg(windows)]
    pub(crate) fn adopt_managed_profile(&mut self, profile: String, connection_key: &str) {
        self.managed_profile = Some(profile);
        self.server_addr = extract_server_addr(connection_key);
        self.prepare_desktop_request();
    }

    #[cfg(windows)]
    pub(crate) fn apply_managed_snapshot(
        &mut self,
        snapshot: &aivpn_desktop_agent::client::editor::Snapshot,
    ) -> Result<(), String> {
        use aivpn_desktop_agent::client::session::SessionStatus;
        let profile = self
            .managed_profile
            .as_deref()
            .ok_or("Нет профиля службы")?;
        self.state = match snapshot
            .session_status(profile)
            .map_err(|error| error.to_string())?
        {
            SessionStatus::Stopped => ConnectionState::Disconnected,
            SessionStatus::Connecting => ConnectionState::Connecting,
            SessionStatus::Connected => ConnectionState::Connected,
        };
        self.stats.vpn_ip = snapshot
            .profiles
            .iter()
            .find(|candidate| candidate.id == profile)
            .and_then(|profile| {
                profile
                    .ipv4
                    .map(|ip| ip.to_string())
                    .or_else(|| profile.ipv6.map(|ip| ip.to_string()))
            });
        self.managed_administration = snapshot.administration_target(profile).ok();
        self.last_error = None;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn release_managed_profile(&mut self) {
        self.managed_profile = None;
        self.managed_administration = None;
        self.state = ConnectionState::Disconnected;
    }

    #[cfg(windows)]
    pub(crate) fn desktop_request_failed(&mut self, error: String) {
        self.managed_administration = None;
        self.state = if self.managed_profile.is_some() {
            ConnectionState::Disconnecting
        } else {
            ConnectionState::Disconnected
        };
        self.last_error = Some(error);
    }

    pub fn kill_switch_enabled(&self) -> bool {
        self.kill_switch_active
    }

    pub(crate) fn administration_target(&self) -> crate::admin::Target {
        #[cfg(windows)]
        if self.managed_profile.is_some() {
            return crate::admin::Target::Managed(
                self.managed_administration
                    .clone()
                    .ok_or("Нет подтвержденной сессии службы".to_owned()),
            );
        }
        crate::admin::Target::Legacy(crate::admin::read_admin_token())
    }

    #[cfg(windows)]
    pub(crate) fn apply_managed_statistics(
        &mut self,
        statistics: aivpn_common::local_admin::SessionStatistics,
    ) -> bool {
        let replaced = self
            .session_since_ms
            .is_some_and(|since| since != statistics.since);
        if replaced {
            self.recording_state = RecordingState::Idle;
            self.can_record_masks = false;
            self.recording_capability_known = false;
            self.last_recording_result = None;
            self.minimum_recording_ts = 0;
        }
        self.session_since_ms = Some(statistics.since);
        self.stats.bytes_sent = statistics.sent;
        self.stats.bytes_received = statistics.received;
        self.stats.quality_score = statistics.quality;
        self.stats.server_adaptive_level = statistics.adaptive;
        self.stats.fec_group = (statistics.fec_group != 0).then_some(statistics.fec_group);
        self.stats.vpn_ip = Some(statistics.ip);
        self.stats.fallback = statistics.fallback;
        if let Some(recording) = statistics.recording {
            self.apply_recording_info(&recording);
        }
        replaced
    }

    pub fn stats(&self) -> &TrafficStats {
        &self.stats
    }

    pub fn is_connected(&self) -> bool {
        self.state == ConnectionState::Connected
    }

    pub fn is_busy(&self) -> bool {
        matches!(
            self.state,
            ConnectionState::Connecting | ConnectionState::Disconnecting
        )
    }

    /// Connect using a connection key
    pub fn connect(
        &mut self,
        connection_key: &str,
        full_tunnel: bool,
        split_enabled: bool,
        proxy_listen: Option<&str>,
        mtls_cert_path: Option<&str>,
        exclude_routes: &[String],
        include_routes: &[String],
        kill_switch: bool,
        adaptive_level: u8,
        tunnel_dns: Option<&str>,
        preferred_mask: Option<&str>,
        bootstrap_cdn_url: Option<&str>,
        bootstrap_telegram_token: Option<&str>,
        bootstrap_telegram_chat: Option<&str>,
        bootstrap_github: Option<&str>,
        server_signing_key: Option<&str>,
        polymorphic_base: Option<&str>,
        share_mask_feedback: bool,
        receive_mask_hints: bool,
        country_code: Option<&str>,
        transport: Option<&aivpn_common::transport::TransportConfig>,
    ) -> Result<(), String> {
        if self.child.is_some() {
            return Err("Already running".to_string());
        }
        self.status_rx = None;

        #[cfg(windows)]
        drop(self.supervisor.take());
        if !kill_switch && self.kill_switch_active {
            self.clear_kill_switch_once();
            if self.kill_switch_active {
                return Err("Previous kill-switch cleanup failed".into());
            }
        }

        if !self.client_binary.exists() {
            return Err(format!(
                "Client binary not found: {}",
                self.client_binary.display()
            ));
        }

        // Validate tunnel_dns before any state mutations so a bad address doesn't silently
        // wipe last_error and delete stats files when no connection is actually attempted.
        let tunnel_dns = tunnel_dns_argument(tunnel_dns)?;

        // HIGH: mask_id is server-sourced — it arrives via the client-written
        // mask_catalog.json (populated from the server's mask catalog push) and
        // the UI only offers ids read straight out of that file. Both
        // preferred_mask and polymorphic_base ultimately flow into this
        // process's argv (`--preferred-mask` / `--polymorphic-base` below), and
        // when full_tunnel is set that argv belongs to a process launched via
        // the UAC-elevated --elevated-connect hop. A hostile/MITM server could
        // otherwise hide an attacker-controlled token behind a benign-looking
        // catalog label and have it land in an elevated child's command line.
        // Reject anything outside a strict charset before it ever reaches
        // Command::arg — mirrors isAcceptableMaskId() in the macOS helper
        // (platforms/macos/aivpn-helper/main.swift), which guards the same
        // data at the same boundary. "auto"/empty are the sentinel values that
        // never reach argv at all (see the branch below), so they're exempt.
        if let Some(mask) = preferred_mask {
            if !mask.is_empty() && mask != "auto" && !is_acceptable_mask_id(mask) {
                return Err(format!("Invalid mask profile id: {mask}"));
            }
        }
        if let Some(base) = polymorphic_base {
            if !base.is_empty() && base != "auto" && !is_acceptable_mask_id(base) {
                return Err(format!("Invalid polymorphic mask base: {base}"));
            }
        }

        self.state = ConnectionState::Connecting;
        self.server_addr = extract_server_addr(connection_key);
        // Reset all per-session state on new connection
        self.last_error = None;
        self.recording_state = RecordingState::Idle;
        self.can_record_masks = false;
        self.recording_capability_known = false;
        self.last_recording_result = None;
        self.minimum_recording_ts = current_timestamp_ms();
        // Delete stale stats files so the first Connected poll reads zeros
        let _ = std::fs::remove_file(Self::stats_file_path());
        let _ = std::fs::remove_file(std::env::temp_dir().join("aivpn-traffic.stats"));
        // LOW-3: aivpn-quality.json is also per-session — a stale one from the
        // previous session would show its quality/FEC badge as current.
        let _ = std::fs::remove_file(std::env::temp_dir().join("aivpn-quality.json"));

        let mut cmd = Command::new(&self.client_binary);
        cmd.arg("cli");
        cmd.env_remove("AIVPN_ADMIN_LISTEN");
        cmd.env_remove("AIVPN_TRANSPORT");
        cmd.env_remove("AIVPN_TRANSPORT_PARAMS");
        cmd.env("AIVPN_CONNECTION_KEY", connection_key);
        // An extension may have selected an alternative transport. Pass it
        // neutrally: a name plus a base64 blob the client forwards to the
        // factory unparsed. Absent → direct UDP.
        if let Some(cfg) = transport {
            use base64::Engine as _;
            cmd.env("AIVPN_TRANSPORT", cfg.name());
            cmd.env(
                "AIVPN_TRANSPORT_PARAMS",
                base64::engine::general_purpose::STANDARD.encode(cfg.params()),
            );
        }

        if full_tunnel {
            cmd.arg("--full-tunnel");
        }

        if let Some(addr) = proxy_listen {
            cmd.arg("--proxy-listen").arg(addr);
        }

        if let Some(cert) = mtls_cert_path {
            cmd.arg("--mtls-cert").arg(cert);
        }

        cmd.arg(format!("--split-enabled={split_enabled}"));
        for route in exclude_routes {
            if !route.trim().is_empty() {
                cmd.arg("--exclude-routes").arg(route.trim());
            }
        }

        for route in include_routes {
            if !route.trim().is_empty() {
                cmd.arg("--include-routes").arg(route.trim());
            }
        }

        if kill_switch {
            cmd.arg("--kill-switch");
        }

        if adaptive_level > 0 {
            cmd.arg("--adaptive-level").arg(adaptive_level.to_string());
        }

        if let Some(servers) = tunnel_dns {
            cmd.arg("--tunnel-dns").arg(servers);
        }

        // Polymorphic per-session mask variant takes precedence over the plain
        // preferred-mask selection: when a concrete preset is chosen and the
        // polymorphic toggle is on, request a per-session perturbed variant of
        // it instead of the static preset.
        let polymorphic_active = polymorphic_base
            .map(|m| !m.is_empty() && m != "auto")
            .unwrap_or(false);
        if polymorphic_active {
            cmd.arg("--polymorphic-base").arg(polymorphic_base.unwrap());
        } else if let Some(mask) = preferred_mask {
            if !mask.is_empty() && mask != "auto" {
                cmd.arg("--preferred-mask").arg(mask);
            }
        }

        // §2 crowdsourced mask feedback opt-ins
        if share_mask_feedback {
            cmd.arg("--share-mask-feedback");
        }
        if receive_mask_hints {
            cmd.arg("--receive-mask-hints");
        }
        if let Some(cc) = country_code {
            if !cc.is_empty() {
                cmd.arg("--country-code").arg(cc);
            }
        }

        if let Some(url) = bootstrap_cdn_url {
            if !url.is_empty() {
                cmd.arg("--bootstrap-cdn-url").arg(url);
            }
        }

        if let Some(token) = bootstrap_telegram_token {
            if !token.is_empty() {
                // Via env, not argv — the token is a real credential and the
                // command line is visible to other users (Process Explorer /
                // Task Manager "Command line" column). Matches the connection-key.
                cmd.env("AIVPN_BOOTSTRAP_TELEGRAM_TOKEN", token);
            }
        }

        if let Some(chat) = bootstrap_telegram_chat {
            if !chat.is_empty() {
                cmd.arg("--bootstrap-telegram-chat").arg(chat);
            }
        }

        if let Some(repo) = bootstrap_github {
            if !repo.is_empty() {
                cmd.arg("--bootstrap-github").arg(repo);
            }
        }

        if let Some(key) = server_signing_key {
            if !key.is_empty() {
                cmd.arg("--server-signing-key").arg(key);
            }
        }

        // Run from the directory containing the client binary so wintun.dll is found
        // via the default relative path ("wintun.dll") used by the tun crate.
        if let Some(dir) = self.client_binary.parent() {
            if dir != std::path::Path::new("") {
                cmd.current_dir(dir);
            }
        }

        // The client binary writes its log directly to %LOCALAPPDATA%\AIVPN\client.log
        // (tracing_subscriber opened from inside the process). Stderr redirect via
        // Stdio::from(File) is unreliable for MinGW cross-compiled binaries with
        // CREATE_NO_WINDOW — we no longer rely on it.
        cmd.env("RUST_LOG", "info");
        cmd.stderr(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());

        // Hide console window on Windows
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        #[cfg(windows)]
        let spawned =
            aivpn_client::classic_windows::ClientProcess::spawn(&mut cmd, proxy_listen.is_none());
        #[cfg(not(windows))]
        let spawned = cmd.spawn();
        match spawned {
            Ok(mut child) => {
                let child_pid = child.id();
                self.terminal_status_error = false;
                let (tx, rx) = std::sync::mpsc::sync_channel(64);
                self.status_rx = Some(rx);
                if let Some(stdout) = child.stdout.take() {
                    let wake = self.wake_cb.clone();
                    std::thread::spawn(move || {
                        read_client_statuses(std::io::BufReader::new(stdout), |line| {
                            if tx.send(line.to_owned()).is_err() {
                                return false;
                            }
                            if let Some(wake) = &wake {
                                wake();
                            }
                            true
                        });
                    });
                }
                // Повышенный процесс завершает сеть через канал владельца. Job нужен
                // только обычному дочернему процессу, иначе он прервет эту очистку.
                #[cfg(windows)]
                if let Some(job) = self.job_handle.filter(|_| !child.is_elevated_child()) {
                    use std::os::windows::io::AsRawHandle;
                    use winapi::um::jobapi2::AssignProcessToJobObject;
                    let h = child.as_raw_handle();
                    if unsafe { AssignProcessToJobObject(job as _, h as _) } == 0 {
                        gui_log(
                            "job: AssignProcessToJobObject failed; client will not be \
                             auto-killed if the GUI crashes",
                        );
                    }
                }
                self.child = Some(child);
                self.kill_switch_active = kill_switch;
                if kill_switch {
                    // Маркер сохраняет состояние защиты после перезапуска интерфейса.
                    let marker = Self::kill_switch_marker_path();
                    if let Some(dir) = marker.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    let _ = std::fs::write(&marker, child_pid.to_string());
                }
                #[cfg(windows)]
                self.spawn_child_supervisor(child_pid, kill_switch);
                // Connected подтверждает только статус после ServerHello.
                self.stats.bytes_sent = 0;
                self.stats.bytes_received = 0;
                self.stats.vpn_ip = None;
                self.stats.fallback = false;
                self.session_since_ms = None;
                // Request initial recording status
                self.request_recording_status_refresh();
                Ok(())
            }
            Err(e) => {
                self.state = ConnectionState::Disconnected;
                Err(format!("Failed to start client: {}", e))
            }
        }
    }

    /// Очистка идет в фоне, чтобы не блокировать интерфейс. Маркер сохраняется
    /// до успешного завершения команды для повторной попытки после сбоя.
    #[cfg(windows)]
    fn run_kill_switch_clear(binary: &std::path::Path) -> bool {
        let marker = Self::kill_switch_marker_path();
        let owner = std::fs::read(&marker).ok();
        match aivpn_client::classic_windows::clear(binary)
            .and_then(|()| remove_matching_marker(&marker, owner.as_deref()))
        {
            Ok(()) => true,
            Err(error) => {
                gui_log(&format!("kill-switch clear failed: {error}"));
                false
            }
        }
    }

    #[cfg(not(windows))]
    fn run_kill_switch_clear(binary: &std::path::Path) -> bool {
        let mut cmd = std::process::Command::new(binary);
        cmd.env_remove("AIVPN_ADMIN_LISTEN");
        cmd.args(["cli", "kill-switch", "clear"]);
        let marker = Self::kill_switch_marker_path();
        if let Err(error) = clear_firewall_and_marker(&mut cmd, &marker, FIREWALL_CLEAR_TIMEOUT) {
            gui_log(&format!("kill-switch clear failed: {error}"));
            return false;
        }
        true
    }

    /// Очистка вызывается только при намеренном отключении.
    fn clear_kill_switch_once(&mut self) {
        if Self::run_kill_switch_clear(&self.client_binary) {
            self.kill_switch_active = false;
        }
    }

    /// PID владельца правил. Удаляется после успешной очистки, оставшийся
    /// маркер запускает восстановление при следующем старте приложения.
    fn kill_switch_marker_path() -> PathBuf {
        crate::local_data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AIVPN")
            .join("kill-switch.active")
    }

    /// Ожидание завершения клиента независимо от цикла обновления окна.
    #[cfg(windows)]
    fn spawn_child_supervisor(&mut self, pid: u32, _kill_switch: bool) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        // connect() rejects while a child exists, so any previous supervisor
        // is already gone — belt and braces.
        if let Some(prev) = self.supervisor.take() {
            prev.shutdown.store(true, Ordering::SeqCst);
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut supervisor = SupervisorHandle {
            shutdown: Arc::clone(&shutdown),
            thread: None,
        };
        let wake = self.wake_cb.clone();
        supervisor.thread = Some(std::thread::spawn(move || {
            use winapi::shared::winerror::WAIT_TIMEOUT;
            use winapi::um::handleapi::CloseHandle;
            use winapi::um::processthreadsapi::OpenProcess;
            use winapi::um::synchapi::WaitForSingleObject;
            use winapi::um::winbase::WAIT_OBJECT_0;
            use winapi::um::winnt::SYNCHRONIZE;
            let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
            if handle.is_null() {
                gui_log(
                    "supervisor: OpenProcess failed — hidden-window crash detection \
                     disabled for this session",
                );
                return;
            }
            loop {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let r = unsafe { WaitForSingleObject(handle, 1000) };
                if r == WAIT_TIMEOUT {
                    continue;
                }
                if r == WAIT_OBJECT_0 && !shutdown.load(Ordering::SeqCst) {
                    // После аварии фильтры сохраняются до явного отключения.
                    if let Some(w) = &wake {
                        w();
                    }
                }
                break;
            }
            unsafe { CloseHandle(handle) };
        }));
        self.supervisor = Some(supervisor);
    }

    /// Disconnect — kill the client process
    pub fn disconnect(&mut self) {
        #[cfg(windows)]
        if let Some(profile) = &self.managed_profile {
            use aivpn_desktop_agent::{
                client::call,
                protocol::{Command, Reply},
            };
            match call(Command::StopProfile {
                profile: profile.clone(),
            }) {
                Ok(Reply::Done {}) => self.state = ConnectionState::Disconnected,
                Ok(_) => self.last_error = Some("Неожиданный ответ службы маршрутизации".into()),
                Err(error) => self.last_error = Some(error.to_string()),
            }
            return;
        }
        self.state = ConnectionState::Disconnecting;

        // Intentional kill — signal the supervision thread BEFORE killing so
        // it doesn't misread the exit as a crash and double-handle it.
        #[cfg(windows)]
        if let Some(s) = self.supervisor.as_ref() {
            s.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        if let Some(ref mut child) = self.child {
            if let Err(error) = child.kill() {
                self.last_error = Some(format!("Не подтверждена остановка клиента: {error}"));
                return;
            }
            match child.wait() {
                Ok(status) if status.success() => {
                    self.kill_switch_active = false;
                    if let Err(error) = remove_matching_marker(
                        &Self::kill_switch_marker_path(),
                        Some(child.id().to_string().as_bytes()),
                    ) {
                        gui_log(&format!("kill-switch marker cleanup failed: {error}"));
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    self.last_error = Some(format!("Не подтверждена остановка клиента: {error}"));
                    return;
                }
            }
        }
        self.child = None;
        self.status_rx = None;

        // child.kill() on Windows calls TerminateProcess which bypasses KillSwitch::deactivate()
        // in the client. Run `kill-switch clear` explicitly so the user is not left without
        // internet access after clicking Disconnect while kill-switch was enabled.
        if self.kill_switch_active {
            self.clear_kill_switch_once();
        }
        #[cfg(windows)]
        {
            self.supervisor = None;
        }

        self.state = ConnectionState::Disconnected;
        self.stats.bytes_sent = 0;
        self.stats.bytes_received = 0;
        self.stats.vpn_ip = None;
        self.stats.fallback = false;
        self.session_since_ms = None;
        self.last_error = self
            .kill_switch_active
            .then(|| "Kill-switch cleanup failed; protection remains active".into());
        // Reset recording
        self.recording_state = RecordingState::Idle;
        self.can_record_masks = false;
        self.recording_capability_known = false;
        self.last_recording_result = None;
        self.minimum_recording_ts = 0;
    }

    /// Диагностика текущей сессии с реквизитами, сохраненными до запуска потока.
    pub fn run_bench_blocking(target: crate::admin::Target) -> Option<BenchResult> {
        let reply = target
            .execute("bench:10", Duration::from_secs(26))
            .map_err(|error| gui_log(&format!("bench: {error}")))
            .ok()?;
        serde_json::from_str(&reply)
            .map_err(|error| gui_log(&format!("bench: {error}")))
            .ok()
    }

    /// Return the current server address (set when connect() was called).
    pub fn server_addr(&self) -> Option<&str> {
        self.server_addr.as_deref()
    }

    /// Poll process status and read traffic stats
    pub fn poll_status(&mut self) {
        if self.managed_profile.is_some() {
            return;
        }
        self.poll_status_with(|manager| {
            manager.read_traffic_stats();
            manager.poll_recording_status();
        });
    }

    fn poll_status_with(&mut self, refresh_stats: impl FnOnce(&mut Self)) {
        // Only poll every 500ms
        if let Some(last) = self.last_poll {
            if last.elapsed() < std::time::Duration::from_millis(500) {
                return;
            }
        }
        self.last_poll = Some(Instant::now());
        let lines: Vec<String> = self
            .status_rx
            .as_ref()
            .map(|rx| rx.try_iter().collect())
            .unwrap_or_default();
        for line in lines {
            self.apply_status_line(&line);
        }

        // Check if process is still alive
        if let Some(ref mut child) = self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    // All exits seen by poll_status() are unexpected — intentional disconnects
                    // go through disconnect() which kills and waits before returning, so child
                    // is already None by the time poll_status() runs.
                    let detail = Self::read_last_log_line(status.code() == Some(101))
                        .map(|l| format!(": {l}"))
                        .unwrap_or_default();
                    if self.terminal_status_error {
                        // Причина отказа из stdout точнее последней строки журнала.
                    } else if status.success() {
                        self.last_error =
                            Some(format!("Client disconnected unexpectedly{}", detail));
                    } else {
                        self.last_error = Some(format!("Client exited ({}){}", status, detail));
                    }
                    self.child = None;
                    #[cfg(windows)]
                    if let Some(s) = self.supervisor.take() {
                        s.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    self.state = ConnectionState::Disconnected;
                    self.stats.bytes_sent = 0;
                    self.stats.bytes_received = 0;
                    self.stats.vpn_ip = None;
                    self.stats.fallback = false;
                    self.session_since_ms = None;
                    return;
                }
                Ok(None) => {}
                Err(e) => {
                    self.last_error = Some(format!("Connection lost (OS error): {e}"));
                    self.child = None;
                    #[cfg(windows)]
                    if let Some(s) = self.supervisor.take() {
                        s.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    self.state = ConnectionState::Disconnected;
                    // LOW-4: mirror the Ok(Some) reset — otherwise stale
                    // counters and a stale session epoch survive into the
                    // next session's display.
                    self.stats.bytes_sent = 0;
                    self.stats.bytes_received = 0;
                    self.stats.vpn_ip = None;
                    self.stats.fallback = false;
                    self.session_since_ms = None;
                    return;
                }
            }
        }

        // Read traffic stats from file
        if self.state == ConnectionState::Connected {
            refresh_stats(self);

            // Once traffic is flowing, a previous stall error is no longer relevant.
            if self.stats.bytes_sent > 0 || self.stats.bytes_received > 0 {
                self.last_error = None;
            }
        }
    }

    fn apply_status_line(&mut self, line: &str) {
        let Some(payload) = line.trim().strip_prefix("AIVPN-STATUS ") else {
            return;
        };
        let mut parts = payload.split_whitespace();
        match parts.next() {
            Some("connected") => {
                if self.child.is_none() {
                    return;
                }
                self.state = ConnectionState::Connected;
                self.stats.vpn_ip = parts
                    .next()
                    .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
                    .map(str::to_owned);
                self.last_error = None;
            }
            Some("reconnecting") => {
                if self.child.is_none() {
                    return;
                }
                self.state = ConnectionState::Connecting;
                self.session_since_ms = None;
                self.stats.bytes_sent = 0;
                self.stats.bytes_received = 0;
            }
            Some("disconnected") => {
                self.state = ConnectionState::Disconnected;
            }
            Some("rejected") => {
                self.state = ConnectionState::Disconnected;
                self.terminal_status_error = true;
                self.last_error = Some(
                    match parts.next() {
                        Some("revoked") => "Server: access revoked",
                        Some("one_time_used") => "Server: one-time key already used",
                        Some("expired") => "Server: client expired",
                        Some("disabled") => "Server: client disabled",
                        Some("certificate") => "Server: mTLS certificate rejected",
                        _ => "Server: connection refused",
                    }
                    .to_owned(),
                );
            }
            Some("bootstrap-fallback") => {
                self.stats.fallback = true;
            }
            _ => {}
        }
    }

    // ── Recording ───────────────────────────────────────────────────────

    /// Start mask recording for a given service name
    pub fn start_recording(&mut self, service_name: &str) {
        let service = service_name.trim().to_string();
        if service.is_empty() {
            return;
        }
        self.minimum_recording_ts = current_timestamp_ms();
        self.last_recording_result = None;
        self.recording_state = RecordingState::Starting(service.clone());

        // Run: aivpn-client record start --service <name>
        self.run_client_subcommand(&["record", "start", "--service", &service]);
    }

    /// Stop current mask recording
    pub fn stop_recording(&mut self) {
        let current_service = match &self.recording_state {
            RecordingState::Recording(s) | RecordingState::Starting(s) => s.clone(),
            _ => return,
        };
        self.minimum_recording_ts = current_timestamp_ms();
        self.recording_state = RecordingState::Stopping(current_service);

        // Run: aivpn-client record stop
        self.run_client_subcommand(&["record", "stop"]);
    }

    /// Clear the result banner
    pub fn clear_recording_result(&mut self) {
        self.last_recording_result = None;
    }

    /// Whether the record button should be disabled
    pub fn recording_button_disabled(&self) -> bool {
        matches!(
            self.recording_state,
            RecordingState::Stopping(_) | RecordingState::Analyzing(_)
        )
    }

    /// Whether we're actively recording or starting
    pub fn is_recording(&self) -> bool {
        matches!(
            self.recording_state,
            RecordingState::Recording(_) | RecordingState::Starting(_)
        )
    }

    /// Run a subcommand via the client binary in the background
    fn run_client_subcommand(&self, args: &[&str]) {
        #[cfg(windows)]
        if self.managed_profile.is_some() {
            let command = match args {
                ["record", "start", "--service", service] => format!("record_start:{service}"),
                ["record", "stop"] => "record_stop".into(),
                _ => return,
            };
            let target = self.administration_target();
            std::thread::spawn(move || {
                if let Err(error) = target.execute(&command, Duration::from_secs(12)) {
                    gui_log(&format!("Запись маски не запущена: {error}"));
                }
            });
            return;
        }
        let binary = self.client_binary.clone();
        let args_owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        std::thread::spawn(move || {
            let mut cmd = Command::new(&binary);
            cmd.arg("cli");
            cmd.env_remove("AIVPN_ADMIN_LISTEN");
            for arg in &args_owned {
                cmd.arg(arg);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            match cmd.output() {
                Ok(out) if !out.status.success() => {
                    gui_log(&format!(
                        "record subcommand failed (exit {}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
                Err(e) => {
                    gui_log(&format!("record subcommand spawn error: {e}"));
                }
                _ => {}
            }
        });
    }

    /// Ask the client to refresh the recording status file (at most one subprocess at a time)
    fn request_recording_status_refresh(&self) {
        use std::sync::atomic::Ordering;
        if self
            .recording_refresh_in_flight
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return; // previous refresh still running
        }
        let flag = std::sync::Arc::clone(&self.recording_refresh_in_flight);
        let binary = self.client_binary.clone();
        std::thread::spawn(move || {
            let mut cmd = std::process::Command::new(&binary);
            cmd.arg("cli");
            cmd.env_remove("AIVPN_ADMIN_LISTEN");
            cmd.args(["record", "status"]);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = cmd.output();
            flag.store(false, Ordering::Release);
        });
    }

    /// Poll recording status from the status file on disk
    fn poll_recording_status(&mut self) {
        // Only poll every 2 seconds
        if let Some(last) = self.last_recording_poll {
            if last.elapsed() < std::time::Duration::from_secs(2) {
                return;
            }
        }
        self.last_recording_poll = Some(Instant::now());

        if let Some(snapshot) = self.load_recording_status() {
            let applied = self.apply_recording_info(&snapshot);
            if !applied || snapshot.can_record.is_none() {
                self.request_recording_status_refresh();
            }
        } else {
            self.request_recording_status_refresh();
        }
    }

    fn recording_status_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(local_app) = crate::local_data_dir() {
            paths.push(local_app.join("AIVPN").join("recording.status"));
        }
        paths.push(std::env::temp_dir().join("aivpn-recording.status"));
        paths
    }

    fn load_recording_status(&self) -> Option<RecordingSnapshot> {
        for path in Self::recording_status_paths() {
            if let Ok(data) = std::fs::read(&path) {
                if let Ok(snapshot) = serde_json::from_slice::<RecordingSnapshot>(&data) {
                    return Some(snapshot);
                }
            }
        }
        None
    }

    fn apply_recording_info(&mut self, snapshot: &RecordingSnapshot) -> bool {
        if snapshot.updated_at_ms < self.minimum_recording_ts {
            return false;
        }

        self.minimum_recording_ts = snapshot.updated_at_ms;
        self.recording_capability_known = snapshot.can_record.is_some();
        self.can_record_masks = snapshot.can_record.unwrap_or(false);

        let service = snapshot
            .service
            .clone()
            .unwrap_or_else(|| "mask".to_string());
        match snapshot.state.as_str() {
            "recording" => {
                self.recording_state = RecordingState::Recording(service);
            }
            "stopping" => {
                self.recording_state = RecordingState::Stopping(service);
            }
            "analyzing" => {
                self.recording_state = RecordingState::Analyzing(service);
            }
            "success" => {
                self.recording_state = RecordingState::Success(service, snapshot.mask_id.clone());
                let details = if let Some(ref mask_id) = snapshot.mask_id {
                    format!("Mask saved. ID: {}", mask_id)
                } else {
                    "Mask saved successfully.".to_string()
                };
                self.last_recording_result = Some(RecordingResult {
                    succeeded: true,
                    details,
                });
            }
            "failed" => {
                let reason = snapshot
                    .message
                    .clone()
                    .unwrap_or_else(|| "Recording failed".to_string());
                self.recording_state = RecordingState::Failed(service, reason.clone());
                self.last_recording_result = Some(RecordingResult {
                    succeeded: false,
                    details: reason,
                });
            }
            _ => {
                self.recording_state = RecordingState::Idle;
            }
        }

        true
    }

    // ── Traffic stats ───────────────────────────────────────────────────

    fn read_traffic_stats(&mut self) {
        // Try standard path first, then fallback
        let paths = [
            Self::stats_file_path(),
            std::env::temp_dir().join("aivpn-traffic.stats"),
        ];

        for path in &paths {
            if let Ok(content) = std::fs::read_to_string(path) {
                if let Some((sent, recv, since, ip, fallback)) = Self::parse_stats(&content) {
                    // 3c: direct overwrite, no monotonic/plausibility gate —
                    // this is a live boolean flag (like `ip` above), not a
                    // counter; a rare torn-read misfire self-corrects within
                    // one more 500ms poll tick. Absent key (old client
                    // binary, or a not-currently-falling-back session) reads
                    // as `false`.
                    self.stats.fallback = fallback;
                    // Plausibility gate (torn-read hardening, mirrors the
                    // `since` gate below): only accept an `ip` that parses as
                    // IPv4 — a partial/interleaved read of the non-atomic
                    // stats write could otherwise surface truncated garbage.
                    // Never clear a previously-good value on a bad read; the
                    // 4 explicit reset sites (connect/disconnect/exit) own
                    // clearing it back to None.
                    if let Some(ip) = ip.filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok()) {
                        self.stats.vpn_ip = Some(ip);
                    }
                    // Plausibility gate (MEDIUM-2, torn-read hardening): the
                    // client's stats write is not atomic, so a partial read
                    // can yield a truncated/garbage `since` that would fake a
                    // session change — flashing an absurd uptime and
                    // re-arming the stall window. Accept the epoch only if
                    // it is a sane wall-clock value: after ~Sep 2020
                    // (1.6e12 ms) and at most 60 s in the future.
                    let since = since.filter(|&s| {
                        s > 1_600_000_000_000 && s <= current_timestamp_ms().saturating_add(60_000)
                    });
                    match since {
                        Some(s) if self.session_since_ms != Some(s) => {
                            // The `since` epoch appeared or changed: the client
                            // child started a NEW session (silent in-process
                            // reconnect). Accept the lower counters — the old
                            // monotonic guard would freeze the display at the
                            // previous session's totals, masking a dead tunnel
                            // from the 2 s stall heuristic in poll_status().
                            self.session_since_ms = Some(s);
                            self.stats.bytes_sent = sent;
                            self.stats.bytes_received = recv;
                        }
                        _ => {
                            // Same session — or an old-format file with no
                            // `since` (backward compat): keep the monotonic
                            // guard so a stale/partial read can't jump the
                            // display down.
                            if sent >= self.stats.bytes_sent || self.stats.bytes_sent == 0 {
                                self.stats.bytes_sent = sent;
                            }
                            if recv >= self.stats.bytes_received || self.stats.bytes_received == 0 {
                                self.stats.bytes_received = recv;
                            }
                        }
                    }
                    let (qs, sal, fec) = Self::read_quality_json();
                    self.stats.quality_score = qs;
                    self.stats.server_adaptive_level = sal;
                    self.stats.fec_group = fec;
                    return;
                }
            }
        }
    }

    /// Session epoch (unix ms) of the client child's CURRENT session, parsed
    /// from the stats file. The GUI derives displayed uptime from this
    /// (wall-clock now − since) so the timer resets together with the
    /// per-session counters on a silent reconnect.
    pub fn session_since_ms(&self) -> Option<u64> {
        self.session_since_ms
    }

    fn read_quality_json() -> (u8, u8, Option<u8>) {
        let path = std::env::temp_dir().join("aivpn-quality.json");
        let content = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, 0, None),
            Err(e) => {
                gui_log(&format!("read_quality_json: {e}"));
                return (0, 0, None);
            }
        };
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
            let quality = v["quality"].as_u64().unwrap_or(0) as u8;
            let adaptive = v["adaptive"].as_u64().unwrap_or(0) as u8;
            return (
                quality,
                adaptive,
                v["fec_group"]
                    .as_u64()
                    .and_then(|value| u8::try_from(value).ok()),
            );
        }
        (0, 0, None)
    }

    fn parse_stats(content: &str) -> Option<(u64, u64, Option<u64>, Option<String>, bool)> {
        // Format: "sent:12345,received:67890[,since:<unix-ms>][,ip:<vpn-ip>][,fallback:0|1]"
        // — `since` is the session epoch, absent in pre-session zero-writes
        // and in files from old client binaries. `ip` is the client's
        // currently-effective VPN IP (HIGH #2, client parity): absent in the
        // same cases as `since`, and re-written on every tick so a pool
        // re-home to a different server-assigned IP shows up here even
        // though the GUI's own child stdout is piped to Stdio::null(). `fallback`
        // (3c) is 1 while this session is running on the built-in default
        // mask (bootstrap resilience fallback); absent/anything-but-"1"
        // reads as not-falling-back — same absent-key backward compat as
        // `since`/`ip`.
        let content = content.trim();
        let mut sent = None;
        let mut recv = None;
        let mut since = None;
        let mut ip = None;
        let mut fallback = false;

        for part in content.split(',') {
            let mut kv = part.splitn(2, ':');
            match (kv.next(), kv.next()) {
                (Some("sent"), Some(v)) => sent = v.trim().parse().ok(),
                (Some("received"), Some(v)) => recv = v.trim().parse().ok(),
                (Some("since"), Some(v)) => since = v.trim().parse().ok(),
                (Some("ip"), Some(v)) => ip = Some(v.trim().to_string()),
                (Some("fallback"), Some(v)) => fallback = v.trim() == "1",
                _ => {}
            }
        }

        match (sent, recv) {
            (Some(s), Some(r)) => Some((s, r, since, ip, fallback)),
            _ => None,
        }
    }

    fn client_log_path() -> PathBuf {
        crate::local_data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AIVPN")
            .join("client.log")
    }

    /// Причина panic важнее последующей очистки адаптера.
    fn read_last_log_line(panicked: bool) -> Option<String> {
        crate::client_log::read_failure(&Self::client_log_path(), panicked)
    }

    fn stats_file_path() -> PathBuf {
        if cfg!(windows) {
            crate::local_data_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("AIVPN")
                .join("traffic.stats")
        } else {
            PathBuf::from("/var/run/aivpn/traffic.stats")
        }
    }

    fn find_client_binary() -> PathBuf {
        std::env::current_exe().unwrap_or_else(|_| {
            if cfg!(windows) {
                PathBuf::from(r"C:\Program Files\AIVPN\aivpn.exe")
            } else {
                PathBuf::from("/nonexistent/aivpn")
            }
        })
    }
}

// ── Recording status file format (matches aivpn-client record_cmd.rs) ───

type RecordingSnapshot = aivpn_common::local_admin::RecordingStatus;

/// Extract the server address from an `aivpn://` connection key.
/// Connection key format: `aivpn://` + base64url(JSON) where JSON["s"] = "host:port".
fn extract_server_addr(key: &str) -> Option<String> {
    let b64 = key.strip_prefix("aivpn://")?;
    // Try multiple Base64 formats just in case padding or standard charset is used
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(b64))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64))
        .ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    json["s"].as_str().map(|s| s.to_string())
}

/// Create a Windows Job Object configured to terminate all assigned processes when the
/// job handle closes. The GUI process holds this handle for its whole lifetime, so if it
/// exits for any reason (including a crash that skips Drop) the OS closes the handle and
/// kills the assigned client. Returns None on any failure (caller falls back gracefully).
#[cfg(windows)]
fn create_kill_on_close_job() -> Option<usize> {
    use std::{mem, ptr};
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::jobapi2::{CreateJobObjectW, SetInformationJobObject};
    use winapi::um::winnt::{
        JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    unsafe {
        let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut _,
            mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return None;
        }
        Some(job as usize)
    }
}

/// Log a GUI-side diagnostic line (LOW-5). `eprintln!` alone is invisible
/// under `windows_subsystem = "windows"` (there is no console), so every
/// message is also appended to %LOCALAPPDATA%\AIVPN\gui.log where it can
/// actually be read. Truncates the log when it grows past ~1 MB.
pub fn gui_log(msg: &str) {
    eprintln!("{msg}");
    if let Some(dir) = crate::local_data_dir() {
        use std::io::Write;
        let dir = dir.join("AIVPN");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("gui.log");
        let too_big = std::fs::metadata(&path)
            .map(|m| m.len() > 1_000_000)
            .unwrap_or(false);
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true);
        if too_big {
            opts.write(true).truncate(true);
        } else {
            opts.append(true);
        }
        if let Ok(mut f) = opts.open(&path) {
            let _ = writeln!(f, "{msg}");
        }
    }
}

fn current_timestamp_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Format byte count for display
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

/// За время ожидания завершения процесса маркер мог перейти новому клиенту.
fn remove_matching_marker(marker: &std::path::Path, owner: Option<&[u8]>) -> std::io::Result<()> {
    let Some(owner) = owner else { return Ok(()) };
    match std::fs::read(marker) {
        Ok(current) if current == owner => std::fs::remove_file(marker),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Удаляем маркер только после подтвержденной очистки. Таймаут сохраняет его для восстановления.
#[cfg(not(windows))]
fn clear_firewall_and_marker(
    command: &mut Command,
    marker: &std::path::Path,
    timeout: Duration,
) -> std::io::Result<()> {
    let previous_marker = std::fs::read(marker).ok();
    let mut child = command.spawn()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return remove_matching_marker(marker, previous_marker.as_deref());
            }
            Ok(Some(status)) => return Err(std::io::Error::other(format!("exit {status}"))),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20))
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result.err().unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "firewall cleanup timed out")
                }));
            }
        }
    }
}

#[test]
fn successful_exit_keeps_the_marker_of_another_client() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("active");
    std::fs::write(&marker, b"102").unwrap();
    remove_matching_marker(&marker, Some(b"101")).unwrap();
    remove_matching_marker(&marker, None).unwrap();
    assert_eq!(std::fs::read(&marker).unwrap(), b"102");
    remove_matching_marker(&marker, Some(b"102")).unwrap();
    assert!(!marker.exists());
    remove_matching_marker(&marker, Some(b"102")).unwrap();
}

#[cfg(all(test, unix))]
mod firewall_cleanup_tests {
    use super::*;

    #[test]
    fn cleanup_success_failure_timeout_and_marker_ownership() {
        let root = std::env::temp_dir().join(format!("aivpn-firewall-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let marker = root.join("active");
        for (script, succeeds) in [
            ("exit 0", true),
            ("exit 1", false),
            ("exec sleep 10", false),
        ] {
            std::fs::write(&marker, "old-session").unwrap();
            let result = clear_firewall_and_marker(
                Command::new("sh").args(["-c", script]),
                &marker,
                Duration::from_millis(100),
            );
            assert_eq!(result.is_ok(), succeeds);
            assert_eq!(marker.exists(), !succeeds);
        }
        std::fs::write(&marker, "old-session").unwrap();
        clear_firewall_and_marker(
            Command::new("sh")
                .args(["-c", "printf new-session > \"$1\"", "sh"])
                .arg(&marker),
            &marker,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "new-session");
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, windows))]
impl VpnManager {
    pub(crate) fn connected_ui_fixture() -> Self {
        let mut manager = Self::new();
        manager.kill_switch_active = false;
        manager.state = ConnectionState::Connected;
        manager.session_since_ms = Some(1_000_000);
        manager.stats.bytes_received = 12_345_678;
        manager.stats.bytes_sent = 2_345_678;
        manager
    }
}

#[cfg(all(test, windows))]
impl VpnManager {
    pub(crate) fn set_ui_test_kill_switch(&mut self, active: bool) {
        self.kill_switch_active = active;
    }
}

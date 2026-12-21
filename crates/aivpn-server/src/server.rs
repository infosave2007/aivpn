//! AIVPN Server
//!
//! Main server entry point

use std::sync::Arc;

use tracing_subscriber::{self, EnvFilter};

use clap::Parser;

use crate::gateway::{Gateway, GatewayConfig};
use aivpn_common::error::Result;

/// AIVPN Server - Censorship-resistant VPN gateway
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct ServerArgs {
    /// Адрес приема host:port. Явный флаг важнее env и server.json.
    #[arg(short, long, default_value = "0.0.0.0:443")]
    pub listen: String,

    /// TUN device name (random if not specified — avoids fingerprinting)
    #[arg(long)]
    pub tun_name: Option<String>,

    /// Path to 32-byte server private key file
    #[arg(long)]
    pub key_file: Option<String>,

    /// Config file path
    #[arg(short, long)]
    pub config: Option<String>,

    /// Path to clients database file
    #[arg(long, default_value = "/etc/aivpn/clients.json")]
    pub clients_db: String,

    /// Add a new client with the given name and print config
    #[arg(long, value_name = "NAME")]
    pub add_client: Option<String>,

    /// Remove a client by ID
    #[arg(long, value_name = "ID")]
    pub remove_client: Option<String>,

    /// List all registered clients with stats
    #[arg(long)]
    pub list_clients: bool,

    /// Show client config by ID (for QR / import)
    #[arg(long, value_name = "ID")]
    pub show_client: Option<String>,

    /// Add a new one-time enrollment client (0.9.0+).
    /// The first device to connect will have its static X25519 key bound automatically.
    /// Subsequent connects require the same device key.
    #[arg(long, value_name = "NAME")]
    pub add_client_one_time: Option<String>,

    /// Reset device binding for a client by name or ID (0.9.0+).
    /// Clears the bound device key and re-enables one-time enrollment.
    #[arg(long, value_name = "NAME_OR_ID")]
    pub reset_device: Option<String>,

    /// Роль нового клиента при --add-client или --add-client-one-time.
    /// По умолчанию user. Для viewer и admin нужен --device-pubkey.
    #[arg(long, value_name = "ROLE")]
    pub role: Option<String>,

    /// Base64-encoded 32-byte X25519 device public key to bind at creation
    /// time, used with `--add-client` (and `--add-client-one-time`). When
    /// given, the new client is created device-bound immediately, so it can
    /// be combined with `--role admin` (or `--role viewer`) to create a
    /// fully elevated client in one shot — no separate enrollment step.
    /// Same base64 alphabet/padding as `device_pubkey` in clients.json
    /// (standard base64, not URL-safe).
    #[arg(long, value_name = "BASE64")]
    pub device_pubkey: Option<String>,

    /// Public IP of this server (embedded into connection keys).
    /// Required when using --add-client or --show-client to generate connection keys.
    #[arg(long, alias = "public-endpoint")]
    pub server_ip: Option<String>,

    /// Пакетов UDP в секунду с одного IP до подтвержденного QUIC admission.
    #[arg(long, default_value_t = 5000)]
    pub per_ip_pps_limit: u64,

    /// Пакетов UDP в секунду с одного IP для активного QUIC после PSK/PFS.
    #[arg(long, default_value_t = 100_000)]
    pub per_ip_authenticated_pps_limit: u64,

    /// Directory for mask file storage.
    /// Resolved in order: CLI flag → env AIVPN_MASK_DIR → server.json "mask_dir" → default.
    #[arg(long)]
    pub mask_dir: Option<String>,

    /// Unix socket path for the management HTTP API.
    /// If not specified, the management API is disabled.
    /// Example: /run/aivpn/api.sock
    #[cfg(all(feature = "management-api", unix))]
    #[arg(long)]
    pub management_socket: Option<String>,

    /// Validate a mask JSON file and print a quality report.
    /// Exits 0 on pass, 1 on structural errors.
    #[arg(long, value_name = "PATH")]
    pub validate_mask: Option<String>,

    /// List all pool nodes bound in the node identity registry
    /// (`pool_nodes.json`, sibling to --clients-db), one node_id + base64
    /// pubkey per line. These are the crypto-proven identities (via
    /// NodeEnrollment) that site-to-site RouteSync authorization trusts.
    #[arg(long)]
    pub list_nodes: bool,

    /// Revoke a bound pool node's identity by node_id, removing it from the
    /// node registry (`pool_nodes.json`, sibling to --clients-db). A
    /// revoked node must re-bind (TOFU, if still allowed) before its
    /// RouteSync adverts are trusted again.
    #[arg(long, value_name = "NODE_ID")]
    pub revoke_node: Option<String>,

    // ── Pool ─────────────────────────────────────────────────────────────────
    /// Pool configuration JSON file path.
    /// Contains: {"peers": ["host:port", ...], "sync_port": 444, "sync_key": "hex"}
    #[arg(long)]
    pub pool_config: Option<String>,

    // ── Backup / Restore ───────────────────────────────────────────────────────
    /// Export server state (clients DB, masks, config) to a tar.gz archive.
    #[arg(long, value_name = "OUTPUT_PATH")]
    pub export: Option<String>,

    /// Import server state from a tar.gz archive created by --export.
    #[arg(long, value_name = "ARCHIVE_PATH")]
    pub import: Option<String>,

    /// Dry-run mode for --import: print what would change without writing files.
    #[arg(long)]
    pub dry_run: bool,

    // ── Per-client QoS ─────────────────────────────────────────────────────────
    /// Изменить указанные параметры QoS клиента. Ноль снимает лимит скорости,
    /// --dscp off отключает маркировку. Остальные настройки сохраняются.
    #[arg(long, value_name = "NAME_OR_ID")]
    pub set_client_qos: Option<String>,

    /// Upstream (client→server) bandwidth limit. Example: 10M, 512K, 1G.
    #[arg(long, value_name = "BANDWIDTH")]
    pub bw_up: Option<String>,

    /// Downstream (server→client) bandwidth limit. Example: 50M, 1G.
    #[arg(long, value_name = "BANDWIDTH")]
    pub bw_down: Option<String>,

    /// Класс DSCP (EF, AF41, CS1, BE, 0-63) или off.
    #[arg(long, value_name = "CLASS")]
    pub dscp: Option<String>,

    /// Приоритет TUN для --set-client-qos. Обычный (0), высокий (1), низкий (2).
    #[arg(long, value_name = "0-2", value_parser = clap::value_parser!(u8).range(0..=2))]
    pub priority: Option<u8>,

    // ── Per-client management (enable/disable/rename/expiry) ───────────────────
    /// Enable an existing client (by name or ID).
    #[arg(long, value_name = "NAME_OR_ID")]
    pub enable_client: Option<String>,

    /// Disable an existing client (by name or ID). Disabled clients are
    /// rejected at handshake but keep their record (unlike --remove-client).
    #[arg(long, value_name = "NAME_OR_ID")]
    pub disable_client: Option<String>,

    /// Rename an existing client (by name or ID). Use with --new-name.
    #[arg(long, value_name = "NAME_OR_ID")]
    pub set_client_name: Option<String>,

    /// New name to apply with --set-client-name.
    #[arg(long, value_name = "NAME")]
    pub new_name: Option<String>,

    /// Set or clear an existing client's expiry (by name or ID). Use with --expiry.
    #[arg(long, value_name = "NAME_OR_ID")]
    pub set_client_expiry: Option<String>,

    /// Expiry timestamp in RFC3339 (e.g. 2026-12-31T00:00:00Z) for --set-client-expiry.
    /// Pass an empty string to clear an existing expiry.
    #[arg(long, value_name = "RFC3339-OR-EMPTY")]
    pub expiry: Option<String>,

    // ── Audit Log ──────────────────────────────────────────────────────────────
    /// Path to the append-only admin audit log (JSONL format).
    #[arg(long, default_value = "/var/log/aivpn/audit.log")]
    pub audit_log: String,

    // ── mTLS CA management ─────────────────────────────────────────────────────
    /// Generate a new ed25519 CA key pair for mTLS client cert signing.
    /// Prints ca_public_key_hex and ca_private_key_hex to stdout, then exits.
    #[arg(long)]
    pub gen_ca: bool,

    /// Sign a client public key with the CA private key and print the cert hex.
    /// Expects a 64-hex-char (32-byte) X25519 public key.
    /// Requires --ca-key.
    #[arg(long, value_name = "PUBKEY_HEX")]
    pub issue_cert: Option<String>,

    /// CA private key hex string (64 hex chars = 32 bytes) for --issue-cert.
    #[arg(long, value_name = "HEX")]
    pub ca_key: Option<String>,

    /// Certificate validity in days (default: 365). Used with --issue-cert.
    #[arg(long, default_value_t = 365)]
    pub days: u64,

    /// Allow direct routing between VPN clients (client-to-client relay, 0.9.0+).
    /// When enabled, packets from one VPN client destined for another VPN IP are
    /// forwarded directly without leaving the server. Disabled by default.
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true", require_equals = true, default_value_t = false)]
    pub allow_peer_routing: bool,

    // ── Mask management ────────────────────────────────────────────────────────
    /// List all mask profiles available in the mask directory.
    #[arg(long)]
    pub list_masks: bool,

    /// Set the preferred mask for a client (by name or ID). Use with --mask-name.
    #[arg(long, value_name = "NAME_OR_ID")]
    pub set_mask: Option<String>,

    /// Mask name to use with --set-mask (e.g. webrtc_zoom_v3, quic_https_v2).
    #[arg(long, value_name = "MASK_NAME")]
    pub mask_name: Option<String>,

    // ── Mask signing / verification (R2 Phase B) ───────────────────────────────
    /// Path to the operator Ed25519 mask-signing PRIVATE key (32-byte seed,
    /// raw or base64). When set, auto-generated masks are signed after the KS
    /// self-test passes. Keep this key SEPARATE from --key-file: it should
    /// live on the signing/operator host, not on every edge node.
    #[arg(long, value_name = "PATH")]
    pub mask_signing_key: Option<String>,

    /// Operator Ed25519 mask-verifying PUBLIC key (base64, 32 bytes) used to
    /// verify the embedded signature of masks loaded from --mask-dir.
    /// Derived automatically from --mask-signing-key when omitted.
    #[arg(long, value_name = "BASE64")]
    pub mask_operator_pubkey: Option<String>,

    /// Mask signature verification mode on disk load: off | warn | enforce.
    /// warn (default) logs failures but accepts; enforce rejects unsigned or
    /// badly-signed masks. Overrides server.json "mask_verify_mode".
    #[arg(long, value_name = "MODE")]
    pub mask_verify_mode: Option<String>,

    /// Generate a new operator Ed25519 mask-signing key: writes the base64
    /// seed to the given path (0600) and prints the base64 PUBLIC key to
    /// distribute to servers/clients, then exits.
    #[arg(long, value_name = "PATH")]
    pub gen_mask_signing_key: Option<String>,

    /// R2 Phase B: sign every mask JSON in this directory IN PLACE with the
    /// operator key from --mask-signing-key (or config), then exit. Run once
    /// over your mask corpus before turning on mask_verify_mode=enforce.
    #[arg(long, value_name = "DIR")]
    pub sign_mask_dir: Option<String>,

    // ── Bootstrap descriptor distribution ──────────────────────────────────────
    /// Print the current signed bootstrap descriptors (previous/current/next
    /// epoch) as a JSON array, for manual publishing to a CDN/GitHub/Telegram/
    /// other channel. Requires --key-file (an ephemeral server key cannot be
    /// used — nobody's client would trust a descriptor signed by it).
    #[arg(long)]
    pub export_bootstrap_descriptor: bool,

    /// Write --export-bootstrap-descriptor output to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub bootstrap_output: Option<String>,

    /// Паузы и padding нисходящих данных: adaptive | full | strict | light | off.
    /// full сохраняет padding без IP-пауз; strict добавляет интервалы профиля.
    /// По умолчанию adaptive. Переопределяет downlink_shaping из server.json.
    #[arg(long, value_name = "LEVEL")]
    pub shaping_level: Option<String>,

    /// Фильтр журналирования tracing, например info,aivpn_server=debug.
    #[arg(long)]
    pub log_level: Option<String>,
}

/// AIVPN Server instance
pub struct AivpnServer {
    gateway: Gateway,
}

impl AivpnServer {
    pub fn mask_store(&self) -> Option<Arc<crate::mask_store::MaskStore>> {
        self.gateway.mask_store()
    }

    /// Create new server instance
    pub fn new(config: GatewayConfig) -> Result<Self> {
        let gateway = Gateway::new(config)?;
        Ok(Self { gateway })
    }

    /// Return a shared reference to the session manager (for pool sync setup).
    pub fn session_manager(&self) -> Arc<crate::session::SessionManager> {
        self.gateway.session_manager()
    }

    /// Return the default MDH bytes from the mask catalog (for pool sync packets).
    pub fn catalog_mdh(&self) -> Vec<u8> {
        self.gateway.catalog_mdh()
    }

    /// Return a live reference to the mask catalog so pool sync reads MDH after rotation.
    pub fn mask_catalog(&self) -> &std::sync::Arc<crate::gateway::MaskCatalog> {
        self.gateway.mask_catalog()
    }

    /// Return a shared handle to the live bootstrap descriptors, kept fresh
    /// by the gateway's rotation task — for the management API's export
    /// endpoint. Must be called before `run()` consumes the gateway.
    pub fn bootstrap_descriptors(
        &self,
    ) -> Arc<parking_lot::RwLock<Vec<aivpn_common::mask::BootstrapDescriptor>>> {
        self.gateway.bootstrap_descriptors()
    }

    /// Return a shared handle to the P1.5 apply-with-rollback tracker, kept
    /// swept by the gateway's periodic cleanup task — for the management
    /// API's `POST /api/v1/config/apply` / `/config/confirm` handlers to
    /// share the SAME `PendingConfigManager` the tunnel path uses. Mirrors
    /// `bootstrap_descriptors()`: must be called before `run()` consumes
    /// the gateway.
    pub fn pending_config(&self) -> Arc<crate::pending_config::PendingConfigManager> {
        self.gateway.pending_config()
    }

    /// B2b (per-client exit routing): shared handle to the gateway's
    /// exit-resolution cache, for callers outside `Gateway`/`AivpnServer`
    /// (`main.rs`'s SIGHUP client-DB-reload handler) that need to
    /// invalidate it after an out-of-band DB change. See
    /// `Gateway::exit_route_cache`'s doc comment.
    pub fn exit_route_cache(&self) -> Arc<dashmap::DashMap<std::net::Ipv4Addr, Option<String>>> {
        self.gateway.exit_route_cache()
    }

    /// P1 REST parity fix: shared handle to the gateway's live
    /// `masked_exit_addr` cell, for `main.rs`'s REST `ServeConfig` — see
    /// `Gateway::masked_exit_addr`'s doc comment. Mirrors
    /// `exit_route_cache()`'s existing sharing pattern.
    pub fn masked_exit_addr(&self) -> Arc<parking_lot::RwLock<Option<String>>> {
        self.gateway.masked_exit_addr()
    }

    /// API и шлюз работают с одной таблицей сессий.
    #[cfg(all(feature = "management-api", unix))]
    pub fn set_management_api(&mut self, config: crate::management_api::ServeConfig) {
        self.gateway.management_api = Some(config);
    }

    /// Шлюз запустит прокси после назначения адреса туннелю.
    #[cfg(feature = "dns")]
    pub fn set_dns_proxy(&mut self, config: crate::dns_proxy::DnsProxyConfig) {
        self.gateway.dns_config = Some(config);
    }

    /// PHASE 3 (exit / chain-forward over masked transport): wire the
    /// masked pool-client exit route in place of the legacy chain forwarder.
    /// Must be called before `run()`. See `Gateway::set_masked_exit`.
    pub fn set_masked_exit(
        &mut self,
        dialer: Arc<crate::pool_dialer::PoolDialer>,
        exit_addr: String,
    ) {
        self.gateway.set_masked_exit(dialer, exit_addr);
    }

    /// P1.3 (priority pool beacon): install a `PoolDialer` handle for the
    /// admin-revoke immediate beacon, independent of whether this node
    /// dials an exit. See `Gateway::set_pool_dialer`. Must be called
    /// before `run()`.
    pub fn set_pool_dialer(&mut self, dialer: Arc<crate::pool_dialer::PoolDialer>) {
        self.gateway.set_pool_dialer(dialer);
    }

    /// PHASE 4 (reverse chain-forward): hand out a clone of the sender an
    /// exit node's reverse-direction `ChainForward` reply should be pushed
    /// into on this (entry) node. See `Gateway::chain_reverse_downlink_sender`.
    pub fn chain_reverse_downlink_sender(&self) -> tokio::sync::mpsc::Sender<Vec<u8>> {
        self.gateway.chain_reverse_downlink_sender()
    }

    pub fn add_masked_peer_key(
        &mut self,
        keypair: aivpn_common::crypto::KeyPair,
        psk: [u8; 32],
        node_id: String,
    ) -> Result<()> {
        self.gateway.add_masked_peer_key(keypair, psk, node_id)
    }

    pub fn set_local_node_identity(&mut self, key: ed25519_dalek::SigningKey, node_id: String) {
        self.gateway.set_local_node_identity(key, node_id);
    }

    pub fn site_data_sender(&self) -> tokio::sync::mpsc::Sender<Vec<u8>> {
        self.gateway.site_data_sender()
    }

    /// PHASE 4 (per-node identity): install the pool-node identity registry.
    /// Must be called before `run()`. See `Gateway::set_node_registry`.
    pub fn set_node_registry(&mut self, registry: Arc<crate::node_registry::NodeRegistry>) {
        self.gateway.set_node_registry(registry);
    }

    /// D1 (Phase 4): enforce crypto-proven node identity in route
    /// authorization (`pool.require_node_enrollment`). See
    /// `Gateway::set_require_node_enrollment`.
    pub fn set_require_node_enrollment(&mut self, require: bool) {
        self.gateway.set_require_node_enrollment(require);
    }

    /// Return a shared handle to the live Prometheus metrics collector, for
    /// the management API's SSE `state` event enrichment. Always
    /// constructible: `MetricsCollector` degrades to a no-op when the crate
    /// is built without the `metrics` feature, so callers on that side don't
    /// need to cfg-gate this accessor — only whether they *use* the values.
    pub fn metrics(&self) -> Arc<crate::metrics::MetricsCollector> {
        self.gateway.metrics().clone()
    }

    /// Run the server
    pub async fn run(self) -> Result<()> {
        self.gateway.run().await
    }

    /// При остановке дожидается снятия правил и записи статистики.
    pub async fn run_until(self, stop: impl std::future::Future<Output = ()>) -> Result<()> {
        self.gateway.run_until(stop).await
    }
}

/// Initialize logging
fn logging_filter(value: Option<&str>) -> EnvFilter {
    EnvFilter::builder()
        .with_default_directive(tracing::Level::INFO.into())
        .parse_lossy(value.unwrap_or(""))
}

pub fn init_logging() {
    init_logging_with_level(std::env::var("RUST_LOG").ok().as_deref());
}

/// Настройка уже разрешена с приоритетом CLI, env и JSON. Без нее действует INFO.
pub fn init_logging_with_level(level: Option<&str>) {
    tracing_subscriber::fmt()
        .with_env_filter(logging_filter(level))
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_ingress_defaults_and_cli_overrides_are_independent() {
        let defaults = ServerArgs::try_parse_from(["aivpn-server"]).unwrap();
        assert_eq!(defaults.per_ip_pps_limit, 5000);
        assert_eq!(defaults.per_ip_authenticated_pps_limit, 100_000);
        for (value, expected) in [("120000", 120_000), ("0", 0)] {
            let args = ServerArgs::try_parse_from([
                "aivpn-server",
                "--per-ip-pps-limit",
                "4000",
                "--per-ip-authenticated-pps-limit",
                value,
            ])
            .unwrap();
            assert_eq!(args.per_ip_pps_limit, 4000);
            assert_eq!(args.per_ip_authenticated_pps_limit, expected);
        }
    }

    #[test]
    fn default_logging_does_not_enable_packet_debug() {
        use tracing_subscriber::prelude::*;
        let subscriber = tracing_subscriber::registry().with(logging_filter(None));
        tracing::subscriber::with_default(subscriber, || {
            assert!(!tracing::enabled!(target: "aivpn_server", tracing::Level::DEBUG));
            assert!(tracing::enabled!(target: "aivpn_server", tracing::Level::INFO));
        });
    }

    #[test]
    fn explicit_logging_level_is_not_overridden() {
        use tracing_subscriber::prelude::*;
        let subscriber = tracing_subscriber::registry().with(logging_filter(Some("warn")));
        tracing::subscriber::with_default(subscriber, || {
            assert!(!tracing::enabled!(target: "aivpn_server", tracing::Level::DEBUG));
            assert!(!tracing::enabled!(target: "aivpn_common", tracing::Level::INFO));
            assert!(tracing::enabled!(target: "aivpn_common", tracing::Level::WARN));
        });
    }

    #[test]
    fn test_server_creation() {
        // Create temp mask dir with a preset mask for the test
        let temp = tempfile::tempdir().unwrap();
        let mask_dir = temp.path().join("masks");
        let _ = std::fs::create_dir_all(&mask_dir);
        let mut mask = aivpn_common::mask::preset_masks::webrtc_zoom_v3();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[72; 32]);
        crate::test_masks::sign(&mut mask, &signing_key);
        let json = serde_json::to_string_pretty(&mask).unwrap();
        std::fs::write(mask_dir.join(format!("{}.json", mask.mask_id)), &json).unwrap();
        std::fs::write(mask_dir.join(format!("{}.stats", mask.mask_id)), "{}").unwrap();

        let mut config = GatewayConfig::default();
        config.client_db = Some(Arc::new(
            crate::client_db::ClientDatabase::load(
                &temp.path().join("clients.json"),
                config.network_config.clone(),
            )
            .unwrap(),
        ));
        config.mask_dir = mask_dir;
        config.mask_signing_key = Some([72; 32]);
        let server = AivpnServer::new(config);
        assert!(server.is_ok());
    }
}

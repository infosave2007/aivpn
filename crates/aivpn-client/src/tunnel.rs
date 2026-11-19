//! Tunnel Module - Cross-platform TUN Device Integration
//!
//! Supports Linux, macOS and Windows.
//! Handles TUN device creation, packet capture, and routing.

use std::io;
use tokio::io::AsyncWriteExt;
use tracing::{debug, error, info, warn};

use crate::kill_switch::KillSwitch;
use aivpn_common::error::{Error, Result};
use aivpn_common::network_config::{ClientNetworkConfig, VpnNetworkConfig, LEGACY_SERVER_VPN_IP};

#[cfg(all(test, target_os = "windows"))]
#[path = "tunnel/windows_split_tests.rs"]
mod windows_split_tests;

#[cfg(target_os = "windows")]
mod windows_routes;

// Real worst-case outer overhead per packet:
//   TAG(8) + MDH(varies, default 20) + pad_len(2) + inner_hdr(4) + random_padding(≤24) + Poly1305(16) ≈ 74 bytes.
// Вмещает DATA и FEC во все встроенные носители при переключении масок.
const WAN_SAFE_TUN_MTU: u16 = aivpn_common::network_config::DEFAULT_VPN_MTU;

/// Whether the current process has an elevated (Administrator) token.
/// Creating a Wintun adapter always requires this on Windows — there is no
/// capability-based model like Linux's CAP_NET_ADMIN to scope it down to.
/// Checked before attempting adapter creation so a non-admin run fails with
/// a clear, actionable message instead of the underlying `tun` crate's raw
/// `WintunCreateAdapter failed "No inner logs"` (the OS often doesn't give
/// the driver a more specific reason for this particular failure mode).
#[cfg(target_os = "windows")]
fn is_elevated() -> bool {
    use std::mem;
    use std::ptr;
    use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
    use winapi::um::securitybaseapi::GetTokenInformation;
    use winapi::um::winnt::{TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};

    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            // Can't even query — assume not elevated rather than risk a
            // false "you're fine" that masks the real WintunCreateAdapter
            // error later.
            return false;
        }

        let mut elevation: TOKEN_ELEVATION = mem::zeroed();
        let mut ret_size: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut winapi::ctypes::c_void,
            mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_size,
        );
        winapi::um::handleapi::CloseHandle(token);

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Tunnel configuration
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub tun_name: String,
    pub tun_addr: String,
    pub server_vpn_ip: String,
    pub tun_netmask: String,
    pub prefix_len: u8,
    pub ipv6: Option<(std::net::Ipv6Addr, u8)>,
    pub mtu: u16,
    /// Route all traffic through VPN (full tunnel mode)
    pub full_tunnel: bool,
    /// MDH (mask-defined header) byte count for the initial mask.
    /// Must match the server's active mask to avoid packet decode failures on connect.
    pub mdh_len: u16,
    /// CIDRs to route through VPN in split mode (e.g. "10.0.0.0/8,192.168.1.0/24")
    pub include_routes: Vec<String>,
    /// CIDRs to bypass the VPN even in full-tunnel mode
    pub exclude_routes: Vec<String>,
    /// Block all non-VPN traffic while the tunnel is up (kill-switch)
    pub kill_switch: bool,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        use rand::Rng;
        Self {
            tun_name: format!("tun{:04x}", rand::thread_rng().gen::<u16>()),
            tun_addr: "10.0.0.2".to_string(),
            server_vpn_ip: LEGACY_SERVER_VPN_IP.to_string(),
            tun_netmask: "255.255.255.0".to_string(),
            prefix_len: 24,
            ipv6: None,
            mtu: WAN_SAFE_TUN_MTU,
            full_tunnel: false,
            mdh_len: 20u16,
            include_routes: Vec::new(),
            exclude_routes: Vec::new(),
            kill_switch: false,
        }
    }
}

impl TunnelConfig {
    pub fn from_network_config(
        tun_name: String,
        network_config: ClientNetworkConfig,
        full_tunnel: bool,
    ) -> Self {
        // Назначение сервера и ключ подключения не могут увеличить MTU
        // сверх бюджета носителя. Это также меньше буфера FEC на 1500 байт.
        let mtu = network_config
            .mtu
            .min(aivpn_common::network_config::MAX_MASK_TUN_MTU);
        Self {
            tun_name,
            tun_addr: network_config.client_ip.to_string(),
            server_vpn_ip: network_config.server_vpn_ip.to_string(),
            tun_netmask: network_config.netmask_string(),
            prefix_len: network_config.prefix_len,
            ipv6: network_config.client_ipv6().ok().flatten(),
            mtu,
            full_tunnel,
            mdh_len: network_config.mdh_len,
            include_routes: Vec::new(),
            exclude_routes: Vec::new(),
            kill_switch: false,
        }
    }

    pub(crate) fn apply_network_assignment(&mut self, network: &ClientNetworkConfig) -> Result<()> {
        network.validate()?;
        let ipv6 = network.client_ipv6()?;
        self.tun_addr = network.client_ip.to_string();
        self.server_vpn_ip = network.server_vpn_ip.to_string();
        self.tun_netmask = network.netmask_string();
        self.prefix_len = network.prefix_len;
        self.mtu = network
            .mtu
            .min(aivpn_common::network_config::MAX_MASK_TUN_MTU);
        self.mdh_len = network.mdh_len;
        self.ipv6 = ipv6;
        Ok(())
    }

    pub fn client_network_config(&self) -> Result<ClientNetworkConfig> {
        let client_ip = self.configured_client_ip()?;
        let server_vpn_ip = self.configured_server_vpn_ip()?;
        let network_config = ClientNetworkConfig {
            client_ip,
            server_vpn_ip,
            prefix_len: self.prefix_len,
            mtu: self.mtu,
            mdh_len: self.mdh_len,
            keepalive_secs: None,
            ipv6_address: self.ipv6.map(|(address, _)| address.to_string()),
            ipv6_prefix_len: self.ipv6.map(|(_, prefix)| prefix),
        };
        network_config.validate()?;
        Ok(network_config)
    }

    fn configured_client_ip(&self) -> Result<std::net::Ipv4Addr> {
        self.tun_addr.parse().map_err(|e| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid configured client IP {}: {}", self.tun_addr, e),
            ))
        })
    }

    fn configured_server_vpn_ip(&self) -> Result<std::net::Ipv4Addr> {
        self.server_vpn_ip.parse().map_err(|e| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Invalid configured server VPN IP {}: {}",
                    self.server_vpn_ip, e
                ),
            ))
        })
    }

    fn vpn_network_config(&self) -> Result<VpnNetworkConfig> {
        let network_config = VpnNetworkConfig {
            server_vpn_ip: self.configured_server_vpn_ip()?,
            prefix_len: self.prefix_len,
            mtu: self.mtu,
            keepalive_secs: None,
            ipv6_enabled: false,
            ipv6_prefix: "fd10:cafe::/48".to_string(),
        };
        network_config.validate()?;
        Ok(network_config)
    }
}

/// TUN Tunnel for packet capture
pub struct Tunnel {
    config: TunnelConfig,
    reader: Option<tun::DeviceReader>,
    writer: Option<tun::DeviceWriter>,
    /// Saved default gateway for full-tunnel restore
    saved_default_gw: Option<String>,
    full_tunnel_routes_active: bool,
    /// Server IP for bypass route cleanup
    server_ip: Option<String>,
    /// Windows: wintun adapter interface index for explicit route binding.
    /// Without this, `route add` may bind VPN routes to the physical NIC.
    /// Only read in Windows-gated code paths; allow(dead_code) silences Linux/macOS build warnings.
    #[allow(dead_code)]
    wintun_if_index: Option<String>,
    /// CIDRs added by apply_split_routes — removed on Drop.
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    split_routes_applied: Vec<String>,
    #[cfg(target_os = "windows")]
    owned_windows_split_routes: windows_routes::OwnedSplitRoutes,
    #[cfg(target_os = "windows")]
    owned_windows_tunnel_routes: windows_routes::OwnedSplitRoutes,
    #[cfg(target_os = "windows")]
    owned_windows_ipv4_addresses: windows_routes::OwnedIpv4Addresses,
    #[cfg(target_os = "linux")]
    owned_split_routes: Vec<Vec<String>>,
    #[cfg(not(target_os = "linux"))]
    ipv6_routes_added: bool,
    #[cfg(target_os = "linux")]
    owned_ipv6_routes: Vec<Vec<String>>,
    #[cfg(target_os = "linux")]
    owned_ipv6_bypass: Option<Vec<String>>,
    ipv6_server_bypass: Option<(String, String)>,
    transport_mark: Option<u32>,
    #[cfg(any(target_os = "macos", windows))]
    transport_guard: Option<aivpn_common::transport::SharedGuard>,
    #[cfg(target_os = "linux")]
    transport_routes: Option<crate::transport_routes::TransportRoutes>,
    ipv6_address_applied: Option<(std::net::Ipv6Addr, u8)>,
    /// Active kill-switch instance; deactivated on graceful Drop.
    kill_switch_state: Option<KillSwitch>,
    #[cfg(target_os = "linux")]
    helper_tun: Option<crate::network_session::TunLease>,
}

/// PID of a currently in-flight `pkexec` child spawned by
/// `Tunnel::run_via_pkexec_stdin`, if any (0 = none). Tracked so the client
/// can attempt to kill it from its own shutdown/Drop path —
/// `Tunnel::drop()` calls `kill_orphaned_pkexec_child()` — instead of
/// leaving it reparented to init (and the polkit auth dialog still showing)
/// if this process is killed/crashes while the dialog is up.
///
/// This is necessarily a best-effort, PARTIAL mitigation, not a full fix:
/// `pkexec` is normally installed setuid-root, so it runs with euid 0 from
/// the instant of its own `exec()` — before the auth dialog even appears.
/// An unprivileged client cannot `kill()` a process it doesn't own (EPERM);
/// the same setuid-exec rule is also why `PR_SET_PDEATHSIG` doesn't help
/// here (the kernel clears it on any setuid/capability-bearing exec). So
/// this fully closes the orphan window only when the client itself runs as
/// root (a supported/documented mode — see vpn_manager.rs); for an
/// unprivileged client it's a harmless no-op attempt, no worse than the
/// prior status quo, and still covers the actual reachable case of a clean
/// disconnect/reconnect/panic-unwind racing an open auth dialog (Drop runs
/// on all of those, just not on SIGKILL of this process).
#[cfg(target_os = "linux")]
static ACTIVE_PKEXEC_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Best-effort kill of a tracked in-flight `pkexec` child. See
/// `ACTIVE_PKEXEC_PID` for why this can't be a complete fix.
#[cfg(target_os = "linux")]
fn kill_orphaned_pkexec_child() {
    let pid = ACTIVE_PKEXEC_PID.swap(0, std::sync::atomic::Ordering::SeqCst);
    if pid != 0 {
        // SAFETY: FFI call to kill(2) with a pid we obtained from our own
        // Child::id() and an integer signal constant — no pointers involved.
        // A permission failure (pid already root-owned) or a stale pid
        // (process already exited) both just return an ignored errno; this
        // is best-effort cleanup, not a correctness-critical path.
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
}

impl Tunnel {
    pub fn new(mut config: TunnelConfig) -> Self {
        config.mtu = config
            .mtu
            .min(aivpn_common::network_config::MAX_MASK_TUN_MTU);
        if config.ipv6.is_some() {
            config.mtu = config.mtu.max(1280);
        }
        Self {
            config,
            reader: None,
            writer: None,
            saved_default_gw: None,
            full_tunnel_routes_active: false,
            server_ip: None,
            wintun_if_index: None,
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            split_routes_applied: Vec::new(),
            #[cfg(target_os = "windows")]
            owned_windows_split_routes: windows_routes::OwnedSplitRoutes::default(),
            #[cfg(target_os = "windows")]
            owned_windows_tunnel_routes: windows_routes::OwnedSplitRoutes::default(),
            #[cfg(target_os = "windows")]
            owned_windows_ipv4_addresses: windows_routes::OwnedIpv4Addresses::default(),
            #[cfg(target_os = "linux")]
            owned_split_routes: Vec::new(),
            #[cfg(not(target_os = "linux"))]
            ipv6_routes_added: false,
            #[cfg(target_os = "linux")]
            owned_ipv6_routes: Vec::new(),
            #[cfg(target_os = "linux")]
            owned_ipv6_bypass: None,
            ipv6_server_bypass: None,
            transport_mark: None,
            #[cfg(any(target_os = "macos", windows))]
            transport_guard: None,
            #[cfg(target_os = "linux")]
            transport_routes: None,
            ipv6_address_applied: None,
            kill_switch_state: None,
            #[cfg(target_os = "linux")]
            helper_tun: None,
        }
    }

    #[cfg(target_os = "windows")]
    fn windows_command_output(output: &std::process::Output) -> String {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        match (stdout.is_empty(), stderr.is_empty()) {
            (false, false) => format!("{} | {}", stdout, stderr),
            (false, true) => stdout,
            (true, false) => stderr,
            (true, true) => format!("route exited with status {}", output.status),
        }
    }

    #[cfg(target_os = "windows")]
    fn run_windows_route(args: &[&str], context: &str) -> Result<std::process::Output> {
        std::process::Command::new("route")
            .args(args)
            .output()
            .map_err(|e| {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to run route for {}: {}", context, e),
                ))
            })
    }

    #[cfg(target_os = "windows")]
    fn add_windows_route_with_retry(
        &self,
        add_args: &[&str],
        delete_args: &[&str],
        success_message: &str,
        context: &str,
    ) -> Result<()> {
        let first_attempt = Self::run_windows_route(add_args, context)?;
        if first_attempt.status.success() {
            info!("{}", success_message);
            return Ok(());
        }

        let first_error = Self::windows_command_output(&first_attempt);
        debug!("Initial route add failed for {}: {}", context, first_error);

        let delete_attempt = Self::run_windows_route(delete_args, context)?;
        if !delete_attempt.status.success() {
            debug!(
                "Route delete before retry failed for {}: {}",
                context,
                Self::windows_command_output(&delete_attempt)
            );
        }

        let retry_attempt = Self::run_windows_route(add_args, context)?;
        if retry_attempt.status.success() {
            info!("{}", success_message);
            return Ok(());
        }

        Err(Error::Io(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "Failed to configure {} after retry: {}",
                context,
                Self::windows_command_output(&retry_attempt)
            ),
        )))
    }

    /// Create TUN device (works on Linux, macOS, Windows)
    pub async fn create(&mut self) -> Result<()> {
        let mut config_builder = tun::Configuration::default();

        config_builder
            .address(&self.config.tun_addr)
            .netmask(&self.config.tun_netmask)
            .up();

        // Windows: skip MTU via tun config — SetIpInterfaceEntry called by the tun crate
        // immediately after adapter creation races with Windows IP stack initialization and
        // returns ERROR_INVALID_PARAMETER (os error 87). MTU is set via netsh in configure_windows().
        #[cfg(not(target_os = "windows"))]
        config_builder.mtu(self.config.mtu);

        #[cfg(target_os = "macos")]
        {
            // Disable tun crate's automatic routing — it generates invalid CIDR
            // notation (e.g. "route -n add -net 10.0.0.4/24") which macOS route(8)
            // does not support.  We handle routing ourselves in configure_macos()
            // using the correct "-netmask" syntax.
            config_builder.platform_config(|config| {
                config.enable_routing(false);
                // Keep packet-information handling inside `tun`. Its macOS
                // reader strips the 4-byte AF_INET/AF_INET6 prefix and its
                // writer adds it back. Adding the prefix again in our write
                // path makes DeviceWriter inspect the leading zero byte as an
                // IP header and fail every downlink with "IP version 0".
                config.packet_information(true);
            });
        }

        #[cfg(target_os = "linux")]
        {
            config_builder.tun_name(&self.config.tun_name);
            config_builder.platform_config(|config| {
                config.ensure_root_privileges(true);
            });
        }

        #[cfg(target_os = "windows")]
        {
            // Stable adapter name so reconnects reuse the existing adapter via WintunOpenAdapter
            // instead of recreating it, which avoids a race where the Windows IP stack hasn't
            // finished initializing the new adapter when we call GetIpInterfaceEntry.
            config_builder.tun_name("AIVPN");
            config_builder.platform_config(|config| {
                config.device_guid(9099482345783245345u128);
            });
        }

        #[cfg(target_os = "windows")]
        if !is_elevated() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Creating the network adapter requires Administrator rights on Windows \
                 (there is no scoped-down capability model like Linux's CAP_NET_ADMIN — \
                 it's all-or-nothing). Restart AIVPN as Administrator, or use \
                 --proxy-listen for a SOCKS5-proxy mode that doesn't need a TUN device \
                 at all.",
            )));
        }

        #[cfg(target_os = "linux")]
        let helper_tun = if crate::network_session::needed() {
            use std::os::fd::IntoRawFd;
            let (descriptor, lease) = crate::network_session::create_tun(
                &self.config.tun_name,
                self.config.client_network_config()?,
            )?;
            config_builder = tun::Configuration::default();
            config_builder
                .raw_fd(descriptor.into_raw_fd())
                .tun_name(&self.config.tun_name)
                .mtu(self.config.mtu);
            Some(lease)
        } else {
            None
        };

        let dev = tun::create_as_async(&config_builder).map_err(|e| {
            let msg = e.to_string();
            #[cfg(target_os = "windows")]
            {
                // is_elevated() above already covers the common case; this
                // is a fallback for whatever WintunCreateAdapter failure
                // mode doesn't hinge on elevation (a stale adapter left by
                // an earlier crashed run, a conflicting GUID, the Wintun
                // driver itself not installed/loaded, etc.) — still worth
                // pointing at, since none of that is obvious from the raw
                // "WintunCreateAdapter failed" text alone.
                return Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!(
                        "{msg} (if this persists even when running as Administrator, try \
                         removing any stale AIVPN adapter in Device Manager, or reinstalling \
                         the Wintun driver)"
                    ),
                ));
            }
            #[cfg(not(target_os = "windows"))]
            Error::Io(io::Error::other(msg))
        })?;

        // Get actual device name before split (on macOS, name is assigned by kernel as utunN)
        if let Ok(actual_name) = tun::AbstractDevice::tun_name(&*dev) {
            self.config.tun_name = actual_name;
        }

        // Split into independent reader/writer — no Mutex needed for concurrent I/O
        let (writer, reader) = dev.split().map_err(Error::Io)?;
        self.reader = Some(reader);
        self.writer = Some(writer);

        info!(
            "Created TUN device: {} ({}/{})",
            self.config.tun_name, self.config.tun_addr, self.config.tun_netmask
        );

        // Claim this device with the native network-change listener BEFORE any
        // configuration below touches it. Everything `configure_linux()` and
        // the later `apply_network_config()` do emits netlink LINK/IFADDR
        // events on exactly this interface; without the claim the listener
        // reports them as "the network moved" and the session is torn down
        // moments after it establishes. Registering first closes the window in
        // which our own setup events could still be misread.
        //
        // Resolution failure is non-fatal: index 0 means "nothing registered",
        // so the listener falls back to reporting every event — the pre-filter
        // behavior — rather than going silent.
        //
        // Linux получает индекс через if_nametoindex. Windows регистрирует
        // индекс ниже, после настройки Wintun.
        #[cfg(target_os = "linux")]
        {
            let ifindex = std::ffi::CString::new(self.config.tun_name.as_str())
                .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                .unwrap_or(0);
            if ifindex == 0 {
                debug!(
                    "net_change: could not resolve ifindex for {} — network-change \
                     events will not be filtered for this session",
                    self.config.tun_name
                );
            }
            crate::net_change::set_own_tun_ifindex(ifindex);
        }

        #[cfg(target_os = "linux")]
        if let Some(lease) = helper_tun {
            lease.configure()?;
            self.helper_tun = Some(lease);
        }

        // Platform-specific post-creation configuration
        #[cfg(target_os = "macos")]
        self.configure_macos().await?;

        #[cfg(target_os = "linux")]
        self.configure_linux()?;

        #[cfg(target_os = "windows")]
        {
            // The Windows IP stack can take a moment to finish initializing a
            // freshly-created adapter, so `netsh interface ipv4 show interfaces`
            // may not list it yet on the first attempt — retry briefly instead
            // of failing the whole connection on a transient race.
            self.wintun_if_index = self.find_wintun_interface_index();
            for _ in 0..4 {
                if self.wintun_if_index.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                self.wintun_if_index = self.find_wintun_interface_index();
            }
            if let Some(ref idx) = self.wintun_if_index {
                info!("Wintun interface index: {}", idx);
                if let Ok(ifindex) = idx.parse::<u32>() {
                    crate::net_change::set_own_tun_ifindex(ifindex);
                } else {
                    debug!("net_change: Wintun interface index is not numeric; events will not be filtered");
                }
            } else {
                // Without the interface index, configure_windows() would add VPN routes
                // bound to the default gateway NIC instead of the wintun adapter, silently
                // routing all traffic outside the tunnel. Fail hard so the user sees a
                // clear error rather than a "connected" tunnel that leaks all traffic.
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "Could not determine wintun interface index — cannot add routes safely. \
                     Ensure Wintun is installed and the adapter name matches the config.",
                )));
            }
            let index = self
                .windows_interface_index()?
                .parse::<u32>()
                .map_err(io::Error::other)?;
            let network = self.config.vpn_network_config()?;
            self.owned_windows_ipv4_addresses.adopt_initial(
                index,
                self.config.tun_addr.parse().map_err(io::Error::other)?,
                network.prefix_len,
            )?;
            self.configure_windows()?;
        }

        self.configure_ipv6()?;
        Ok(())
    }

    pub async fn apply_network_config(
        &mut self,
        mut network_config: ClientNetworkConfig,
    ) -> Result<()> {
        network_config.validate()?;
        // Live override соблюдает тот же бюджет, что и начальный TUN.
        network_config.mtu = network_config
            .mtu
            .min(aivpn_common::network_config::MAX_MASK_TUN_MTU);
        // Remember the address the device carried BEFORE this override: on
        // Linux `ip addr replace <new>` with a different IP ADDS it as a
        // secondary address, the old one stays primary and keeps winning
        // source selection — so the server's anti-spoof check would still see
        // the stale IP and drop every data packet. The old CIDR must be
        // deleted explicitly.
        #[cfg(target_os = "linux")]
        let stale_cidr = self
            .config
            .client_network_config()
            .ok()
            .map(|c| c.cidr_string());
        self.config.apply_network_assignment(&network_config)?;

        if self.reader.is_none() && self.writer.is_none() {
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        {
            self.configure_macos().await?;
            // configure_macos() only installs the VPN subnet route.  If full-tunnel
            // mode was already active (saved_default_gw is set), the 0/1 + 128/1
            // default-route overrides were wiped by the ifconfig/route cleanup above.
            // Re-install them so internet traffic keeps flowing through the tunnel
            // after a server-pushed network-config update (ServerHello override).
            if self.config.full_tunnel && self.full_tunnel_routes_active {
                self.enable_full_tunnel()?;
            }
        }

        #[cfg(target_os = "linux")]
        {
            if self.config.ipv6.is_none() {
                self.configure_ipv6()?;
            }
            self.configure_linux()?;
            let new_cidr = self.config.client_network_config()?.cidr_string();
            if let Some(stale) = stale_cidr.filter(|old| *old != new_cidr) {
                self.remove_stale_linux_addr(&stale);
            }
        }

        #[cfg(target_os = "windows")]
        {
            self.configure_windows()?;
            if self.full_tunnel_routes_active {
                self.configure_windows_full_routes()?;
            }
        }

        self.configure_ipv6()?;
        #[cfg(target_os = "windows")]
        if self.owned_windows_split_routes.is_applied() {
            self.apply_split_routes()?;
        }
        Ok(())
    }

    /// Delete a stale IPv4 address left on the TUN device after a
    /// server-pushed network override changed the client IP (see
    /// `apply_network_config`). Best-effort: the new address is already
    /// installed, so a failure here only risks the kernel still preferring
    /// the old source IP.
    #[cfg(target_os = "linux")]
    fn remove_stale_linux_addr(&self, stale_cidr: &str) {
        let tun_name = &self.config.tun_name;
        match Self::run_ip_batch_privileged(&[(
            "addr_del",
            &["addr", "del", stale_cidr, "dev", tun_name],
        )]) {
            Ok(results)
                if results
                    .iter()
                    .any(|(name, code)| name == "addr_del" && *code == 0) =>
            {
                info!("Removed stale tunnel address {}", stale_cidr);
            }
            Ok(_) => warn!(
                "Could not remove stale tunnel address {} — outgoing packets may keep \
                 the old source IP until reconnect",
                stale_cidr
            ),
            Err(e) => warn!("Stale address cleanup failed: {}", e),
        }
    }

    // ──────────────────── macOS ────────────────────

    /// Configure TUN device on macOS (ifconfig + route)
    #[cfg(target_os = "macos")]
    async fn configure_macos(&mut self) -> Result<()> {
        use std::process::Command;

        let tun_name = &self.config.tun_name;
        let tun_addr = &self.config.tun_addr;
        let peer_addr = &self.config.server_vpn_ip;
        let vpn_network = self.config.vpn_network_config()?;
        let vpn_network_addr = vpn_network.network_addr().to_string();
        let tun_netmask = self.config.tun_netmask.clone();

        // Set point-to-point addresses with explicit netmask
        let status = Command::new("/sbin/ifconfig")
            .args([
                tun_name,
                "inet",
                tun_addr,
                peer_addr,
                "netmask",
                &tun_netmask,
                "mtu",
                &self.config.mtu.to_string(),
                "up",
            ])
            .status()
            .map_err(|e| {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to run ifconfig: {}", e),
                ))
            })?;

        if !status.success() {
            error!("ifconfig failed with status: {}", status);
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::Other,
                format!("ifconfig failed: {}", status),
            )));
        } else {
            info!(
                "Configured {} with {} -> {} (netmask {})",
                tun_name, tun_addr, peer_addr, tun_netmask
            );
        }

        // Delete any stale routes to prevent conflicts
        info!("Cleaning up stale routes...");
        let _ = Command::new("/sbin/route")
            .args(["-n", "delete", "-host", peer_addr])
            .status();
        let _ = Command::new("/sbin/route")
            .args([
                "-n",
                "delete",
                "-net",
                &vpn_network_addr,
                "-netmask",
                &tun_netmask,
            ])
            .status();

        // Yield for 100 ms to let macOS finish tearing down stale routes before
        // re-adding them. Using tokio::time::sleep avoids blocking the async executor.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Add host route for the peer (10.0.0.1) - REQUIRED for point-to-point
        info!("Adding host route for peer {} via {}", peer_addr, tun_name);
        let status = Command::new("/sbin/route")
            .args(["-n", "add", "-host", peer_addr, "-interface", tun_name])
            .status()
            .map_err(|e| {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to add host route: {}", e),
                ))
            })?;

        if !status.success() {
            error!(
                "route add -host {} failed with status: {}",
                peer_addr, status
            );
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to add host route: {}", status),
            )));
        } else {
            info!("✓ Added host route {} via {}", peer_addr, tun_name);
        }

        // Add subnet route for 10.0.0.0/24
        // Must use -interface <tun_name> on a P2P TUN; passing the client IP as
        // a gateway produces "not in table" / silent failure on macOS because the
        // kernel has no ARP resolution path for a TUN peer address.
        info!(
            "Adding subnet route {}/{} via interface {}",
            vpn_network_addr, self.config.prefix_len, tun_name
        );
        let status = Command::new("/sbin/route")
            .args([
                "-n",
                "add",
                "-net",
                &vpn_network_addr,
                "-netmask",
                &tun_netmask,
                "-interface",
                tun_name,
            ])
            .status()
            .map_err(|e| {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to add subnet route: {}", e),
                ))
            })?;

        if !status.success() {
            error!(
                "route add -net {}/{} failed with status: {}",
                vpn_network_addr, self.config.prefix_len, status
            );
            // Don't fail completely - host route is more important
            debug!("Subnet route may already exist or not be needed");
        } else {
            info!(
                "Added subnet route {}/{} via interface {}",
                vpn_network_addr, self.config.prefix_len, tun_name
            );
        }

        // Verify routes — diagnostic-only (just logs which routes are
        // present). Best-effort: this must never fail the whole connect
        // attempt just because `netstat` couldn't exec (missing from PATH,
        // sandboxed environment, transient ENOMEM/EMFILE) — that would abort
        // an otherwise fully working `configure_macos()` → `create()` →
        // `connect()` over a logging command.
        info!("Verifying routes...");
        if let Ok(output) = Command::new("netstat").args(["-rn", "-f", "inet"]).output() {
            let routes = String::from_utf8_lossy(&output.stdout);
            if routes.contains(&vpn_network_addr) {
                info!("Routes verified:");
                for line in routes.lines().filter(|l| l.contains(&vpn_network_addr)) {
                    debug!("  {}", line.trim());
                }
            }
        } else {
            warn!("Failed to run netstat for route verification (diagnostic-only, continuing)");
        }

        Ok(())
    }

    // ──────────────────── Linux ────────────────────

    /// Run `ip <args>`, falling back to `pkexec ip <args>` if the direct
    /// invocation is rejected by the kernel with a permission error.
    ///
    /// Returns the command's plain shell exit code (0 = success) — NOT a
    /// raw wait status; callers must compare `code == 0` rather than going
    /// anywhere near `ExitStatus::from_raw` (which expects `code << 8` and
    /// would classify exit code 128 as a success).
    ///
    /// Сетевые команды выполняются через помощник с авторизацией polkit,
    /// если у самого процесса нет необходимых прав. Системный ip не получает
    /// постоянных привилегий от установщика приложения.
    #[cfg(target_os = "linux")]
    pub(crate) fn run_ip_privileged(args: &[&str]) -> io::Result<i32> {
        Ok(Self::run_ip_batch_privileged(&[("cmd", args)])?
            .into_iter()
            .next()
            .expect("run_ip_batch_privileged returns one entry per input command")
            .1)
    }

    /// Shell-quote a single argument for safe interpolation into a script
    /// string (wraps in single quotes, escaping any embedded single quote).
    /// Every `ip` argument that flows into `run_ip_batch_privileged`'s
    /// generated script goes through this — required since the whole batch
    /// is executed as one `sh -c "..."`/`pkexec sh -c "..."` invocation, and
    /// several call sites interpolate values sourced from `ip route show
    /// default`'s own output (gateway/device names).
    #[cfg(target_os = "linux")]
    fn shell_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r"'\''"))
    }

    /// Fixed, system-wide path of the privileged network helper installed
    /// by aivpn-linux's one-time setup (see `ensure_capable_binary` in
    /// `crates/aivpn-linux/src/app.rs`), together with a polkit `.policy`
    /// action binding `pkexec <this-exact-path>` to `auth_admin_keep`.
    ///
    /// This is a FIXED system path — `/usr/local/libexec/aivpn/`, root-owned
    /// — rather than anything under the invoking user's home directory.
    /// That matters for two reasons: (1) it lets the polkit action's
    /// `org.freedesktop.policykit.exec.path` annotation be a hardcoded
    /// string shared by every user on the machine, with no per-user
    /// template substitution; and (2) unlike a per-user path, whose parent
    /// directory is necessarily writable by that same user (making the
    /// installed file swappable even though the file itself is root-owned
    /// — directory write permission governs unlink/replace, not file
    /// ownership), this path's entire directory chain is root-owned and
    /// not group/other-writable, so no unprivileged process can plant a
    /// substitute file here.
    ///
    /// Also works correctly when aivpn-client runs standalone (no GUI setup
    /// ever ran): the path just won't exist, and the caller falls back to
    /// `pkexec sh -c "..."` (see `run_ip_batch_privileged`).
    #[cfg(target_os = "linux")]
    fn ip_helper_path() -> std::path::PathBuf {
        std::path::PathBuf::from(crate::network_session::IMAGE)
    }

    /// Refuse to treat a file at the helper path as trustworthy unless it's
    /// root-owned and not group/other-writable. Belt-and-suspenders: pkexec
    /// itself doesn't care who owns the program it's asked to run (that's
    /// not what makes root grant privilege — the polkit authorization is),
    /// but if this ever finds something other than the aivpn-linux-installed
    /// helper, we'd rather fall back to the known-safe `pkexec sh -c "..."`
    /// path than hand root a script via an unverified binary.
    #[cfg(target_os = "linux")]
    fn is_trusted_root_binary(path: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        // В user namespace владелец системного корня может отображаться как
        // unmapped UID. Требуем единого владельца всей цепочки от корня.
        let Ok(root) = std::fs::metadata("/") else {
            return false;
        };
        canonical.is_file()
            && canonical.ancestors().all(|ancestor| {
                std::fs::symlink_metadata(ancestor).is_ok_and(|meta| {
                    meta.uid() == root.uid()
                        && meta.mode() & 0o022 == 0
                        && !meta.file_type().is_symlink()
                })
            })
    }

    /// Translate one `(name, ip-args)` pair — exactly the shapes already
    /// constructed by `configure_linux` / `enable_full_tunnel` /
    /// `apply_split_routes` below — into a single line of the
    /// `aivpn-ip-helper` wire protocol:
    ///
    /// ```text
    /// <name>\t<verb>\t<field>\t<field>...
    /// ```
    ///
    /// Returns `None` for any args shape that isn't one of the helper's
    /// whitelisted verbs (see `crates/aivpn-client/src/bin/aivpn-ip-helper.rs`)
    /// — callers treat that as "can't use the helper for this batch, fall
    /// back to `pkexec sh -c \"...\"`" rather than silently dropping a
    /// command. Also rejects (returns `None` for) any field containing a
    /// tab or newline, since those are the wire protocol's own field/line
    /// separators — defense in depth on top of the `ip route show
    /// default`-sourced values already being whitespace-split tokens that
    /// can't contain either.
    #[cfg(target_os = "linux")]
    fn helper_line_for(name: &str, args: &[&str]) -> Option<String> {
        if name.is_empty()
            || name.contains(':')
            || name.contains('\t')
            || name.contains('\n')
            || args
                .iter()
                .any(|a| a.is_empty() || a.contains('\t') || a.contains('\n'))
        {
            return None;
        }
        match args {
            ["-6", "route", action @ ("add" | "del"), "blackhole", prefix @ ("::/1" | "8000::/1"), "proto", "242", "metric", "1"] =>
            {
                return Some(format!("{name}\troute6_owned_block_{action}\t{prefix}"));
            }
            ["-6", "route", action @ ("add" | "del"), prefix @ ("::/1" | "8000::/1"), "dev", device, "proto", "242", "metric", "2"] =>
            {
                return Some(format!(
                    "{name}\troute6_owned_tun_{action}\t{prefix}\t{device}"
                ));
            }
            ["-6", "route", action @ ("add" | "del"), cidr, "dev", device, "proto", "242", "metric", "1"]
                if cidr
                    .strip_suffix("/128")
                    .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok()) =>
            {
                return Some(format!(
                    "{name}\troute6_owned_bypass_{action}\t{cidr}\t{device}\t-"
                ));
            }
            ["-6", "route", action @ ("add" | "del"), cidr, "dev", device, "via", gateway, "proto", "242", "metric", "1"]
                if cidr
                    .strip_suffix("/128")
                    .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
                    && gateway.parse::<std::net::Ipv6Addr>().is_ok() =>
            {
                return Some(format!(
                    "{name}\troute6_owned_bypass_{action}\t{cidr}\t{device}\t{gateway}"
                ));
            }
            _ => {}
        }
        let owned = args.strip_prefix(&["-6"]).unwrap_or(args);
        match owned {
            ["route", action @ ("add" | "del"), cidr, "dev", device, "proto", "242"] => {
                return Some(format!("{name}\tsplit_{action}\t{cidr}\t{device}\t-"));
            }
            ["route", action @ ("add" | "del"), cidr, "via", gateway, "dev", device, "proto", "242"] =>
            {
                return Some(format!(
                    "{name}\tsplit_{action}\t{cidr}\t{device}\t{gateway}"
                ));
            }
            _ => {}
        }
        match args {
            ["link", "set", "dev", iface, "mtu", mtu] => {
                Some(format!("{name}\tlink_mtu\t{iface}\t{mtu}"))
            }
            ["-6", "addr", action @ ("replace" | "del"), cidr, "dev", iface] => {
                Some(format!("{name}\taddr6_{action}\t{cidr}\t{iface}"))
            }
            ["-6", "route", action @ ("replace" | "del" | "add"), cidr, "dev", iface] => {
                Some(format!("{name}\troute6_{action}\t{cidr}\t{iface}"))
            }
            ["-6", "route", "add", cidr, "dev", iface, "via", gateway] => Some(format!(
                "{name}\troute6_add_via\t{cidr}\t{iface}\t{gateway}"
            )),
            ["route", "replace", "0.0.0.0/1", "dev", iface] => {
                Some(format!("{name}\troute_replace_fulltunnel_lower\t{iface}"))
            }
            ["route", "replace", "128.0.0.0/1", "dev", iface] => {
                Some(format!("{name}\troute_replace_fulltunnel_upper\t{iface}"))
            }
            ["-6", "route", "replace", "blackhole", "default"] => {
                Some(format!("{name}\troute_replace_ipv6_blackhole"))
            }
            ["addr", "replace", cidr, "dev", iface] => {
                Some(format!("{name}\taddr_replace\t{cidr}\t{iface}"))
            }
            ["addr", "del", cidr, "dev", iface] => {
                Some(format!("{name}\taddr_del\t{cidr}\t{iface}"))
            }
            ["route", "replace", cidr, "dev", iface] => {
                Some(format!("{name}\troute_replace_dev\t{cidr}\t{iface}"))
            }
            ["route", "replace", ip, "via", gw, "dev", iface, "onlink"] => Some(format!(
                "{name}\troute_replace_via_dev_onlink\t{ip}\t{gw}\t{iface}"
            )),
            ["route", "replace", ip, "via", gw, "dev", iface] => Some(format!(
                "{name}\troute_replace_via_dev\t{ip}\t{gw}\t{iface}"
            )),
            ["route", "replace", gw, "dev", iface, "scope", "link"] => {
                Some(format!("{name}\troute_replace_gw_link\t{gw}\t{iface}"))
            }
            ["route", "replace", cidr, "via", gw] => {
                Some(format!("{name}\troute_replace_via\t{cidr}\t{gw}"))
            }
            ["route", "del", cidr] => Some(format!("{name}\troute_del\t{cidr}")),
            ["route", "add", "default", "via", gw] => {
                Some(format!("{name}\troute_add_default_via\t{gw}"))
            }
            ["route", "add", "default", "via", gw, "dev", iface] => {
                Some(format!("{name}\troute_add_default_via_dev\t{gw}\t{iface}"))
            }
            ["-6", "route", "del", "blackhole", "default"] => {
                Some(format!("{name}\troute_del_ipv6_blackhole"))
            }
            ["-6", "route", "del", "::/0"] => Some(format!("{name}\troute_del_ipv6_default")),
            _ => None,
        }
    }

    /// Build the full `aivpn-ip-helper` wire-protocol payload for a whole
    /// batch, or `None` if any command in it doesn't map to one of the
    /// helper's whitelisted verbs (in which case the caller falls back to
    /// `pkexec sh -c "..."` for the entire batch — no partial helper use).
    #[cfg(target_os = "linux")]
    fn build_helper_wire(commands: &[(&str, &[&str])]) -> Option<String> {
        let mut lines = Vec::with_capacity(commands.len());
        for (name, args) in commands {
            lines.push(Self::helper_line_for(name, args)?);
        }
        Some(lines.join("\n"))
    }

    /// Parse `aivpn-ip-helper`'s `<name>:<exit_code>` output lines — the
    /// shell-free equivalent of `parse_marker_statuses`'s
    /// `__AIVPN_STATUS:<name>:<code>` markers used by the `pkexec sh -c
    /// "..."` fallback path.
    ///
    /// The code is the command's plain shell exit code (0-255), NOT a raw
    /// wait status: `ExitStatus::from_raw(code)` would misclassify e.g. 128
    /// as success (`from_raw` expects `code << 8`). Keep it an `i32` and
    /// compare `== 0` at call sites.
    #[cfg(target_os = "linux")]
    fn parse_helper_statuses(stdout: &[u8]) -> Vec<(String, i32)> {
        String::from_utf8_lossy(stdout)
            .lines()
            .filter_map(|line| {
                let (name, code) = line.rsplit_once(':')?;
                let code: i32 = code.trim().parse().ok()?;
                Some((name.to_string(), code))
            })
            .collect()
    }

    /// Run `pkexec <program>`, feeding `input` to the program's stdin and
    /// closing it, then collecting output the same way `Command::output()`
    /// would. Used for the `aivpn-ip-helper` path: the helper reads its
    /// whole command batch from stdin (rather than argv) so the batch text
    /// — which can embed VPN gateway/interface names sourced from `ip
    /// route show default` — never shows up in `ps` output.
    #[cfg(target_os = "linux")]
    fn run_via_pkexec_stdin(
        program: &std::path::Path,
        input: &str,
    ) -> io::Result<std::process::Output> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new("pkexec")
            .arg(program)
            .arg(crate::network_session::HELPER_ROLE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        ACTIVE_PKEXEC_PID.store(child.id(), std::sync::atomic::Ordering::SeqCst);
        // Guard clears the tracked PID on every exit path (normal return,
        // `?`-early-return doesn't apply here, but future edits might add
        // one) so a completed/reaped child is never mistakenly signaled by
        // `kill_orphaned_pkexec_child()` later.
        struct ClearPidOnDrop;
        impl Drop for ClearPidOnDrop {
            fn drop(&mut self) {
                ACTIVE_PKEXEC_PID.store(0, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _clear_guard = ClearPidOnDrop;

        if let Some(mut stdin) = child.stdin.take() {
            // Best-effort: if the helper (or pkexec itself) exits early —
            // e.g. the user cancels the auth dialog — the write can fail
            // with EPIPE. That's not a new failure mode of ours; the
            // eventual wait_with_output() below still reports the real
            // process outcome either way.
            let _ = stdin.write_all(input.as_bytes());
        }

        child.wait_with_output()
    }

    /// Даже пустой capability xattr сбрасывает ambient-права при exec.
    /// Чужие права системного файла не меняем: используем помощник polkit.
    #[cfg(target_os = "linux")]
    fn can_inherit_net_admin(path: &std::path::Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        if unsafe { libc::geteuid() } == 0 {
            return true;
        }
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let result = unsafe {
            libc::getxattr(
                path.as_ptr(),
                c"security.capability".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        result < 0
            && matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENODATA | libc::ENOTSUP)
            )
    }

    /// Команды firewall тоже получают имеющийся CAP_NET_ADMIN клиента.
    /// Не передаем право исполняемым файлам из доступных пользователю каталогов.
    #[cfg(target_os = "linux")]
    pub(crate) fn net_admin_command(program: &str) -> std::process::Command {
        use std::os::unix::process::CommandExt;
        let resolved = std::env::var_os("PATH")
            .and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|directory| directory.join(program))
                    .find(|path| {
                        use std::os::unix::fs::PermissionsExt;
                        path.metadata().is_ok_and(|meta| {
                            meta.is_file() && meta.permissions().mode() & 0o111 != 0
                        })
                    })
            })
            .and_then(|path| path.canonicalize().ok());
        let mut command = std::process::Command::new(
            resolved
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new(program)),
        );
        // Multicall выбирает iptables/ip6tables по argv[0], а не по пути exec.
        command.arg0(program);
        if resolved.as_deref().is_some_and(|path| {
            Self::is_trusted_root_binary(path) && Self::can_inherit_net_admin(path)
        }) {
            Self::inherit_net_admin(&mut command);
        }
        command
    }

    /// Передаем уже имеющееся право дочерней команде без изменения файла ip.
    /// Вызывается только для проверенного системного исполняемого файла.
    #[cfg(target_os = "linux")]
    fn inherit_net_admin(command: &mut std::process::Command) {
        use std::os::unix::process::CommandExt;
        #[repr(C)]
        struct Header {
            version: u32,
            pid: i32,
        }
        #[derive(Clone, Copy, Default)]
        #[repr(C)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        // После fork разрешены только системные вызовы, без выделения памяти.
        unsafe {
            command.pre_exec(|| {
                let mut header = Header {
                    version: 0x2008_0522,
                    pid: 0,
                };
                let mut data = [Data::default(); 2];
                let bit = 1 << 12;
                if libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) == 0
                    && data[0].permitted & bit != 0
                {
                    data[0].inheritable |= bit;
                    if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) == 0 {
                        libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, 12, 0, 0);
                    }
                }
                Ok(())
            });
        }
    }

    /// Run a batch of named `ip <args>` invocations as ONE shell script,
    /// falling back to a SINGLE `pkexec sh -c ...` prompt for the whole
    /// batch if (and only if) any of them hits what looks like a permission
    /// error when tried directly first.
    ///
    /// Before this, each `ip` call that needed escalation triggered its own
    /// separate `pkexec` invocation — with file capabilities not reliably
    /// taking effect on some systems (see `run_ip_privileged`'s doc comment;
    /// root cause still unconfirmed, `NoNewPrivs=0` was observed on one
    /// affected machine, ruling out that theory too), a single connection
    /// attempt could need address, route, bypass-route, and full-tunnel-trick
    /// escalation all in the same attempt — up to 7 separate polkit password
    /// prompts for one `Connect` click, live-reported as unusable UX. Each
    /// command's actual exit status is captured via an echoed marker in the
    /// script (`__AIVPN_STATUS:<name>:<code>`) rather than relying on the
    /// combined script's own exit code, so callers get the exact same
    /// per-command success/failure information as before — this is a pure
    /// prompt-count optimization, not a change in what counts as success.
    ///
    /// The returned codes are plain shell exit codes (0 = success), NOT raw
    /// wait statuses — compare `code == 0` at call sites; `ExitStatus::
    /// from_raw(code)` would misclassify e.g. 128 as success.
    #[cfg(target_os = "linux")]
    fn run_ip_batch_privileged(commands: &[(&str, &[&str])]) -> io::Result<Vec<(String, i32)>> {
        if let Some(session) = crate::network_session::current() {
            let batch = Self::build_helper_wire(commands).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Команда не входит в ограниченный протокол сетевого помощника",
                )
            })?;
            return session
                .request(crate::network_session::Request::Ip { batch })
                .map(|(reply, _)| reply.statuses);
        }
        use std::process::Command;

        let script: String = commands
            .iter()
            .map(|(name, args)| {
                let mut parts = vec!["ip".to_string()];
                parts.extend(args.iter().map(|a| Self::shell_quote(a)));
                format!("{}; echo \"__AIVPN_STATUS:{}:$?\"", parts.join(" "), name)
            })
            .collect::<Vec<_>>()
            .join("\n");

        let parse_marker_statuses = |stdout: &[u8]| -> Vec<(String, i32)> {
            String::from_utf8_lossy(stdout)
                .lines()
                .filter_map(|line| line.strip_prefix("__AIVPN_STATUS:"))
                .filter_map(|rest| {
                    let (name, code) = rest.rsplit_once(':')?;
                    let code: i32 = code.trim().parse().ok()?;
                    Some((name.to_string(), code))
                })
                .collect()
        };

        let trusted: Vec<_> = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]
            .into_iter()
            .map(std::path::Path::new)
            .filter(|path| Self::is_trusted_root_binary(path))
            .collect();
        if trusted.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Не найден системный ip",
            ));
        }
        let ip = trusted
            .into_iter()
            .find(|path| Self::can_inherit_net_admin(path));
        let mut direct_results = Vec::with_capacity(commands.len());
        let mut stderr_bytes = Vec::new();
        if let Some(ip) = ip {
            for (name, args) in commands {
                let mut command = Command::new(ip);
                command.args(*args).env("LC_ALL", "C");
                Self::inherit_net_admin(&mut command);
                let output = command.output()?;
                direct_results.push(((*name).to_owned(), output.status.code().unwrap_or(1)));
                stderr_bytes.extend_from_slice(&output.stderr);
            }
        }
        // Every command must have produced a marker line, and every one of
        // those must itself have succeeded, for the batch to count as fully
        // resolved without escalation.
        if direct_results.len() == commands.len() && direct_results.iter().all(|(_, c)| *c == 0) {
            return Ok(direct_results);
        }

        let stderr = String::from_utf8_lossy(&stderr_bytes);
        // "No such process" (ESRCH) from `ip route del` means the route was
        // already gone — the desired end state for a delete, not an error
        // worth echoing to the user's terminal on every disconnect.
        let stderr_noteworthy: Vec<&str> = stderr
            .lines()
            .filter(|l| !l.contains("No such process"))
            .collect();
        if !stderr_noteworthy.is_empty() {
            eprintln!("{}", stderr_noteworthy.join("\n"));
        }

        let looks_like_permission_denied =
            ip.is_none() || stderr.contains("Operation not permitted");
        if !looks_like_permission_denied {
            // Some non-permission failure (e.g. "File exists" for a route
            // that's already there) — return what we have; pkexec would
            // just fail the same way and cost the user a prompt for nothing.
            return Ok(direct_results);
        }

        debug!(
            "ip batch [{}] requires authorization through polkit",
            commands
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        );

        // Prefer `pkexec <aivpn-ip-helper>` over `pkexec sh -c "..."` when
        // aivpn-linux's one-time setup has installed the helper at its
        // fixed system path (see `ip_helper_path`) AND it passes the trust
        // check: pkexec resolves the program's exact path and, since a
        // polkit action annotates that exact path via
        // org.freedesktop.policykit.exec.path (see
        // platforms/linux/polkit/com.aivpn.client.policy), uses that
        // action's auth level instead of the generic
        // org.freedesktop.policykit.exec one. That action grants
        // auth_admin_keep, so a disconnect→reconnect within the polkit
        // session's cache window (~5 min by default) needs no further
        // prompt. This is a single up-front decision (helper installed +
        // trusted + every command maps to a whitelisted verb), not a
        // try-then-retry — so a cancelled/failed helper auth never costs a
        // second prompt via the sh -c fallback below.
        let helper_path = Self::ip_helper_path();
        if Self::is_trusted_root_binary(&helper_path) {
            if let Some(wire) = Self::build_helper_wire(commands) {
                let output = Self::run_via_pkexec_stdin(&helper_path, &wire)?;
                return Ok(Self::parse_helper_statuses(&output.stdout));
            }
        }

        let output = Command::new("pkexec")
            .arg("sh")
            .arg("-c")
            .arg(&script)
            .output()?;
        Ok(parse_marker_statuses(&output.stdout))
    }

    /// Configure TUN device on Linux (ip route). Both the address and route
    /// mutation run in a single privileged batch (at most one pkexec prompt
    /// for this whole function, not one per `ip` call — see
    /// `run_ip_batch_privileged`).
    #[cfg(target_os = "linux")]
    fn configure_linux(&self) -> Result<()> {
        let tun_name = &self.config.tun_name;
        let cidr = self.config.client_network_config()?.cidr_string();
        let vpn_cidr = self.config.vpn_network_config()?.cidr_string();

        let mtu = self.config.mtu.to_string();
        let results = Self::run_ip_batch_privileged(&[
            ("mtu", &["link", "set", "dev", tun_name, "mtu", &mtu]),
            ("addr", &["addr", "replace", &cidr, "dev", tun_name]),
            ("route", &["route", "replace", &vpn_cidr, "dev", tun_name]),
        ])
        .map_err(|e| {
            Error::Io(io::Error::other(format!(
                "Failed to configure tunnel: {}",
                e
            )))
        })?;

        if !results
            .iter()
            .any(|(name, code)| name == "mtu" && *code == 0)
        {
            return Err(Error::Io(io::Error::other("Failed to apply tunnel MTU")));
        }
        let addr_ok = results
            .iter()
            .find(|(name, _)| name == "addr")
            .is_some_and(|(_, c)| *c == 0);
        if !addr_ok {
            return Err(Error::Io(io::Error::other(format!(
                "Failed to configure tunnel address {} on {}",
                cidr, tun_name
            ))));
        }

        let route_ok = results
            .iter()
            .find(|(name, _)| name == "route")
            .is_some_and(|(_, c)| *c == 0);
        if route_ok {
            info!("Added route {} via {}", vpn_cidr, tun_name);
        } else {
            debug!("ip route add {} failed (may already exist)", vpn_cidr);
        }

        Ok(())
    }

    // ──────────────────── Windows ────────────────────

    /// Найти индекс по точному alias созданного Wintun.
    #[cfg(target_os = "windows")]
    fn find_wintun_interface_index(&self) -> Option<String> {
        windows_routes::interface_index(&self.config.tun_name)
            .ok()
            .map(|index| index.to_string())
    }

    #[cfg(target_os = "windows")]
    fn windows_interface_index(&self) -> Result<&str> {
        let index = self
            .wintun_if_index
            .as_deref()
            .ok_or_else(|| Error::Io(io::Error::other("Не найден индекс интерфейса Wintun")))?;
        let actual = windows_routes::interface_index(&self.config.tun_name)?;
        if index.parse::<u32>().ok() != Some(actual) {
            return Err(Error::Io(io::Error::other(
                "Индекс не принадлежит интерфейсу Wintun",
            )));
        }
        Ok(index)
    }

    #[cfg(target_os = "windows")]
    fn run_windows_netsh(args: &[&str]) -> Result<()> {
        let output = std::process::Command::new("netsh").args(args).output()?;
        if !output.status.success() {
            return Err(Error::Io(io::Error::other(format!(
                "Не удалось настроить Wintun: {}",
                Self::windows_command_output(&output)
            ))));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn configure_windows_full_routes(&mut self) -> Result<()> {
        let index = self
            .windows_interface_index()?
            .parse::<u32>()
            .map_err(io::Error::other)?;
        self.configure_windows_tunnel_routes(index)
    }

    #[cfg(target_os = "windows")]
    fn configure_windows_tunnel_routes(&mut self, index: u32) -> Result<()> {
        let network = self.config.vpn_network_config()?;
        let mut prefixes = vec![format!("{}/{}", network.network_addr(), network.prefix_len)];
        if self.full_tunnel_routes_active {
            prefixes.extend(["0.0.0.0/1".into(), "128.0.0.0/1".into()]);
        }
        self.owned_windows_tunnel_routes.apply_ipv4(
            index,
            self.config.configured_server_vpn_ip()?,
            &prefixes,
        )?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn configure_windows_point_to_point(&self, family: &str) -> Result<()> {
        // Адреса этого Wintun назначает сервер. DAD на виртуальном канале
        // оставляет их tentative и дает 10065 уже после подтверждения VPN.
        Self::run_windows_netsh(&[
            "interface",
            family,
            "set",
            "interface",
            self.windows_interface_index()?,
            "dadtransmits=0",
            "store=active",
        ])
    }

    #[cfg(target_os = "windows")]
    fn configure_windows(&mut self) -> Result<()> {
        let index = self.windows_interface_index()?.to_string();
        let idx = index.as_str();
        self.configure_windows_point_to_point("ipv4")?;
        let index = idx.parse::<u32>().map_err(io::Error::other)?;
        let network = self.config.vpn_network_config()?;
        let prepared = self.owned_windows_ipv4_addresses.prepare(
            index,
            self.config.tun_addr.parse().map_err(io::Error::other)?,
            network.prefix_len,
        )?;
        let routes = self
            .owned_windows_ipv4_addresses
            .wait_ready(&prepared)
            .map_err(Error::Io)
            .and_then(|_| self.configure_windows_tunnel_routes(index));
        if let Err(error) = routes {
            if let Err(rollback) = self.owned_windows_ipv4_addresses.rollback(&prepared) {
                warn!("Не удалось отменить новый собственный адрес Wintun: {rollback}");
            }
            return Err(error);
        }
        self.owned_windows_ipv4_addresses
            .finish(&prepared, &self.owned_windows_tunnel_routes)?;
        Self::run_windows_netsh(&[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            idx,
            &format!("mtu={}", self.config.mtu),
            "store=active",
        ])
    }

    /// Настроить обход до открытия сокетов альтернативного транспорта.
    pub fn set_transport_guard(
        &mut self,
        guard: aivpn_common::transport::SharedGuard,
    ) -> Result<()> {
        self.set_transport_mark(guard.routing_mark())?;
        #[cfg(any(target_os = "macos", windows))]
        {
            if self.config.kill_switch {
                KillSwitch::prepare_transport_guard(&guard)?;
            }
            self.transport_guard = Some(guard);
        }
        Ok(())
    }

    /// Настроить отдельную таблицу маршрутов для помеченных сокетов.
    pub fn set_transport_mark(&mut self, mark: Option<u32>) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.transport_routes = None;
            if let Some(helper) = crate::network_session::current() {
                helper.request(crate::network_session::Request::Transport { mark })?;
            } else if let Some(mark) = mark {
                self.transport_routes =
                    Some(crate::transport_routes::TransportRoutes::install(mark)?);
            }
        }
        self.transport_mark = mark;
        Ok(())
    }

    /// Set VPN server IP (call before enable_full_tunnel)
    pub fn set_server_ip(&mut self, server_ip: String) {
        self.server_ip = Some(server_ip);
    }

    /// Enable full-tunnel mode: route all traffic through VPN
    #[cfg(target_os = "macos")]
    pub fn enable_full_tunnel(&mut self) -> Result<()> {
        use std::process::Command;

        let tun_name = &self.config.tun_name;

        // 1. Get current default gateway
        let output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .map_err(|e| {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to get default route: {}", e),
                ))
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let default_gw = stdout
            .lines()
            .find(|l| l.trim().starts_with("gateway:"))
            .and_then(|l| l.split(':').nth(1))
            .map(|s| s.trim().to_string());

        let gw = match default_gw {
            Some(g) => g,
            None if self.server_ip.as_ref().is_some_and(|ip| ip.contains(':')) => String::new(),
            None => {
                error!("Could not determine default gateway");
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    "Could not determine default gateway",
                )));
            }
        };

        info!("Current default gateway: {}", gw);
        self.saved_default_gw = (!gw.is_empty()).then(|| gw.clone());
        self.full_tunnel_routes_active = true;

        // 2. Add bypass route for VPN server IP via original gateway
        if let Some(server_ip) = self.server_ip.as_ref().filter(|ip| !ip.contains(':')) {
            let _ = Command::new("route")
                .args(["-n", "delete", "-host", server_ip])
                .status();
            let status = Command::new("route")
                .args(["-n", "add", "-host", server_ip, &gw])
                .status()
                .map_err(|e| {
                    Error::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Failed to add server bypass route: {}", e),
                    ))
                })?;
            if status.success() {
                info!("Added bypass route: {} via {}", server_ip, gw);
            } else {
                return Err(Error::Io(io::Error::other(format!(
                    "Не удалось добавить обходной маршрут для {server_ip}"
                ))));
            }
        }

        // 3. Route all traffic through TUN using 0/1 + 128/1 trick
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new("route")
                .args(["-n", "delete", "-net", net])
                .status();
            let status = Command::new("route")
                .args(["-n", "add", "-net", net, "-interface", tun_name])
                .status()
                .map_err(|e| {
                    Error::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Failed to add full-tunnel route {}: {}", net, e),
                    ))
                })?;
            if status.success() {
                info!("Added full-tunnel route: {} via {}", net, tun_name);
            } else {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!(
                        "route add -net {} -interface {} failed (exit {:?})",
                        net,
                        tun_name,
                        status.code()
                    ),
                )));
            }
        }

        self.configure_ipv6()?;
        info!("Full tunnel mode enabled — all traffic routed through VPN");
        Ok(())
    }

    /// Enable full-tunnel mode on Linux
    #[cfg(target_os = "linux")]
    pub fn enable_full_tunnel(&mut self) -> Result<()> {
        use std::process::Command;

        let tun_name = &self.config.tun_name;

        // 1. Get current default gateway
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .map_err(|e| {
                Error::Io(io::Error::other(format!(
                    "Failed to get default route: {}",
                    e
                )))
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let route_fields: Vec<&str> = stdout.split_whitespace().collect();
        let default_gw = route_fields
            .windows(2)
            .find(|window| window[0] == "via")
            .map(|window| window[1].to_string());
        let default_dev = route_fields
            .windows(2)
            .find(|window| window[0] == "dev")
            .map(|window| window[1].to_string());
        let default_onlink = route_fields.contains(&"onlink");

        let (gw, default_dev) = match (default_gw, default_dev) {
            (Some(gw), Some(default_dev)) => (gw, default_dev),
            _ if self.server_ip.as_ref().is_some_and(|ip| ip.contains(':')) => {
                (String::new(), String::new())
            }
            _ => {
                error!("Could not determine default gateway/interface");
                return Err(Error::Io(io::Error::other(
                    "Could not determine default gateway/interface",
                )));
            }
        };

        info!(
            "Current default gateway: {} via {}{}",
            gw,
            default_dev,
            if default_onlink { " onlink" } else { "" }
        );
        self.saved_default_gw = (!gw.is_empty()).then(|| gw.clone());
        self.full_tunnel_routes_active = true;

        // 2 & 3. Bypass route for the VPN server IP + the 0/1+128/1
        // full-tunnel trick, all issued as ONE privileged batch (at most one
        // pkexec prompt for this whole function). All the bypass-route
        // variants are safe to attempt unconditionally in the same batch:
        // `ip route replace` only touches the routing table on success, so
        // an invalid variant for this network topology (e.g. non-onlink when
        // the gateway needs onlink) just fails without disturbing whatever
        // the valid variant already installed — order doesn't matter, only
        // "did at least one succeed".
        let mut batch: Vec<(&str, Vec<&str>)> = Vec::new();
        if let Some(server_ip) = self.server_ip.as_ref().filter(|ip| !ip.contains(':')) {
            if default_onlink {
                batch.push((
                    "bypass_onlink",
                    vec![
                        "route",
                        "replace",
                        server_ip.as_str(),
                        "via",
                        gw.as_str(),
                        "dev",
                        default_dev.as_str(),
                        "onlink",
                    ],
                ));
            }
            batch.push((
                "bypass_plain",
                vec![
                    "route",
                    "replace",
                    server_ip.as_str(),
                    "via",
                    gw.as_str(),
                    "dev",
                    default_dev.as_str(),
                ],
            ));
            if !default_onlink {
                batch.push((
                    "bypass_onlink",
                    vec![
                        "route",
                        "replace",
                        server_ip.as_str(),
                        "via",
                        gw.as_str(),
                        "dev",
                        default_dev.as_str(),
                        "onlink",
                    ],
                ));
            }
            // Fallback path: a host route for the gateway itself (harmless
            // to add even if a bypass variant above already succeeded), then
            // one more bypass attempt that can now rely on it.
            batch.push((
                "gw_link",
                vec![
                    "route",
                    "replace",
                    gw.as_str(),
                    "dev",
                    default_dev.as_str(),
                    "scope",
                    "link",
                ],
            ));
            batch.push((
                "bypass_after_gw_link",
                vec![
                    "route",
                    "replace",
                    server_ip.as_str(),
                    "via",
                    gw.as_str(),
                    "dev",
                    default_dev.as_str(),
                ],
            ));
        }
        batch.push((
            "ft_0",
            vec!["route", "replace", "0.0.0.0/1", "dev", tun_name],
        ));
        batch.push((
            "ft_1",
            vec!["route", "replace", "128.0.0.0/1", "dev", tun_name],
        ));
        let named_args: Vec<(&str, &[&str])> = batch
            .iter()
            .map(|(name, args)| (*name, args.as_slice()))
            .collect();
        let results = Self::run_ip_batch_privileged(&named_args).map_err(|e| {
            Error::Io(io::Error::other(format!(
                "Failed to configure full-tunnel routes: {}",
                e
            )))
        })?;

        let succeeded = |name: &str| results.iter().any(|(n, c)| n == name && *c == 0);

        if self.server_ip.as_ref().is_some_and(|ip| !ip.contains(':')) {
            let bypass_added = succeeded("bypass_onlink")
                || succeeded("bypass_plain")
                || succeeded("bypass_after_gw_link");
            if !bypass_added {
                return Err(Error::Io(io::Error::other(format!(
                    "Failed to add bypass route for {} via {} dev {}",
                    self.server_ip.as_deref().unwrap_or(""),
                    gw,
                    default_dev
                ))));
            }
            info!(
                "Added bypass route: {} via {} dev {}",
                self.server_ip.as_deref().unwrap_or(""),
                gw,
                default_dev
            );
        }

        if !succeeded("ft_0") || !succeeded("ft_1") {
            return Err(Error::Io(io::Error::other(
                "Failed to add full-tunnel 0.0.0.0/1 + 128.0.0.0/1 routes",
            )));
        }
        info!(
            "Added full-tunnel routes: 0.0.0.0/1 + 128.0.0.0/1 via {}",
            tun_name
        );

        self.configure_ipv6()?;
        info!("Full tunnel mode enabled — all traffic routed through VPN");
        Ok(())
    }

    /// Enable full-tunnel mode on Windows
    #[cfg(target_os = "windows")]
    pub fn enable_full_tunnel(&mut self) -> Result<()> {
        use std::process::Command;

        // 1. Get current default gateway via powershell
        let output = Command::new("powershell")
            .args([
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop",
            ])
            .output()
            .map_err(|e| {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to get default route: {}", e),
                ))
            })?;

        let gw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if gw.is_empty() && !self.server_ip.as_ref().is_some_and(|ip| ip.contains(':')) {
            error!("Could not determine default gateway");
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::Other,
                "Could not determine default gateway",
            )));
        }

        info!("Current default gateway: {}", gw);
        self.saved_default_gw = (!gw.is_empty()).then(|| gw.clone());
        self.full_tunnel_routes_active = true;

        // 2. Add bypass route for VPN server IP via original gateway
        if let Some(server_ip) = self.server_ip.as_ref().filter(|ip| !ip.contains(':')) {
            let success_message = format!("Added bypass route: {} via {}", server_ip, gw);
            let add_args = [
                "add",
                server_ip.as_str(),
                "mask",
                "255.255.255.255",
                gw.as_str(),
            ];
            let delete_args = ["delete", server_ip.as_str(), "mask", "255.255.255.255"];
            self.add_windows_route_with_retry(
                &add_args,
                &delete_args,
                &success_message,
                &format!("server bypass route {}", server_ip),
            )?;
        }

        self.configure_windows_full_routes()?;

        self.configure_ipv6()?;
        info!("Full tunnel mode enabled — all traffic routed through VPN");
        Ok(())
    }

    /// Disable full-tunnel mode: restore original routing
    #[cfg(target_os = "macos")]
    fn disable_full_tunnel(&mut self) {
        use std::process::Command;

        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new("route")
                .args(["-n", "delete", "-net", net])
                .status();
        }
        if let Some(server_ip) = self.server_ip.as_ref().filter(|ip| !ip.contains(':')) {
            let _ = Command::new("route")
                .args(["-n", "delete", "-host", server_ip])
                .status();
        }
        info!("Full tunnel routes removed");
    }

    /// Disable full-tunnel mode on Linux
    #[cfg(target_os = "linux")]
    fn disable_full_tunnel(&mut self) {
        // Route removal goes through the same privileged batch path as the
        // additions in enable_full_tunnel: on hosts where file capabilities
        // are voided at exec time (see run_ip_privileged's doc comment),
        // connect installed these routes via pkexec, and a bare `ip route
        // del` here would fail with EPERM — leaving 0.0.0.0/1 + 128.0.0.0/1
        // pointing at a dead TUN device (no connectivity until reboot).
        // Deleting an already-absent route fails with ESRCH ("No such
        // process"), which is not a permission error, so it neither triggers
        // a pkexec prompt nor gets treated as fatal below.
        let mut batch: Vec<(&str, Vec<&str>)> = vec![
            ("del_ft_0", vec!["route", "del", "0.0.0.0/1"]),
            ("del_ft_1", vec!["route", "del", "128.0.0.0/1"]),
        ];
        if let Some(server_ip) = self.server_ip.as_ref().filter(|ip| !ip.contains(':')) {
            batch.push(("del_bypass", vec!["route", "del", server_ip.as_str()]));
        }
        // Исходный default не удалялся. Повторное добавление теряет его metric
        // и оставляет лишний маршрут после отключения или смены сети.
        let named_args: Vec<(&str, &[&str])> = batch
            .iter()
            .map(|(name, args)| (*name, args.as_slice()))
            .collect();
        match Self::run_ip_batch_privileged(&named_args) {
            Ok(results) => {
                for (name, code) in &results {
                    if *code != 0 {
                        debug!(
                            "Full-tunnel cleanup: {} exited {} (route likely already absent)",
                            name, code
                        );
                    }
                }
            }
            Err(e) => warn!("Full-tunnel route cleanup failed: {}", e),
        }
        // Удаляем только IPv6-маршруты этого туннеля.
        self.restore_ipv6();
        info!("Full tunnel routes removed");
    }

    /// Disable full-tunnel mode on Windows
    #[cfg(target_os = "windows")]
    fn disable_full_tunnel(&mut self) {
        use std::process::Command;

        if let Err(error) = self.owned_windows_tunnel_routes.clear_full_ipv4() {
            warn!("Не удалось удалить собственные маршруты полного туннеля: {error}");
        }
        if let Some(server_ip) = self.server_ip.as_ref().filter(|ip| !ip.contains(':')) {
            let _ = Command::new("route").args(["delete", server_ip]).status();
        }
        info!("Full tunnel routes removed");
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    pub fn enable_full_tunnel(&mut self) -> Result<()> {
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    fn disable_full_tunnel(&mut self) {}

    // ──────────────────── Split-tunnel ────────────────────

    /// Apply include/exclude routes for split-tunnel mode.
    /// Call after enable_full_tunnel (if in full-tunnel mode) and after TUN is up.
    #[cfg(target_os = "linux")]
    pub fn apply_split_routes(&mut self) -> Result<()> {
        use std::process::Command;
        let tun = self.config.tun_name.clone();

        for cidr in self.config.include_routes.clone() {
            // IPv6 prefixes need `ip -6` — a bare `ip route replace <v6>`
            // is rejected by iproute2 and the route silently never lands
            // (DNS leak in split mode when the DNS upstream is v6).
            let args = Self::linux_split_args(&cidr, &tun, None);
            self.add_owned_split_route(args, Self::run_ip_privileged)?;
            info!("Split-tunnel include: {} via {}", cidr, tun);
        }

        for cidr in self.config.exclude_routes.clone() {
            let ipv6 = cidr.contains(':');
            let output = Command::new("ip")
                .args(Self::linux_default_route_query(ipv6))
                .output()
                .map_err(Error::Io)?;
            if !output.status.success() {
                return Err(Error::Io(io::Error::other("Cannot read default route")));
            }
            let (gateway, device) =
                Self::parse_split_default(&String::from_utf8_lossy(&output.stdout), ipv6)
                    .ok_or_else(|| {
                        Error::Io(io::Error::other(format!(
                            "No usable default route for {cidr}"
                        )))
                    })?;
            let args = Self::linux_split_args(&cidr, &device, gateway.as_deref());
            self.add_owned_split_route(args, Self::run_ip_privileged)?;
        }

        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn add_owned_split_route(
        &mut self,
        args: Vec<String>,
        mut run: impl FnMut(&[&str]) -> io::Result<i32>,
    ) -> Result<()> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        if run(&refs).map_err(Error::Io)? != 0 {
            return Err(Error::Io(io::Error::other(
                "Cannot add split route; existing route preserved",
            )));
        }
        self.owned_split_routes.push(args);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn take_split_cleanup(&mut self) -> Vec<Vec<String>> {
        let mut routes = std::mem::take(&mut self.owned_split_routes);
        for route in &mut routes {
            let action = if route.first().map(String::as_str) == Some("-6") {
                2
            } else {
                1
            };
            route[action] = "del".to_owned();
        }
        routes
    }

    #[cfg(target_os = "linux")]
    fn linux_split_args(cidr: &str, device: &str, gateway: Option<&str>) -> Vec<String> {
        let mut args = vec![];
        if cidr.contains(':') {
            args.push("-6");
        }
        args.extend(["route", "add", cidr]);
        if let Some(gateway) = gateway {
            args.extend(["via", gateway]);
        }
        args.extend(["dev", device]);
        args.extend(["proto", "242"]);
        args.into_iter().map(String::from).collect()
    }

    #[cfg(target_os = "linux")]
    fn linux_default_route_query(ipv6: bool) -> Vec<&'static str> {
        if ipv6 {
            vec!["-6", "route", "show", "default"]
        } else {
            vec!["-4", "route", "show", "default"]
        }
    }

    #[cfg(target_os = "linux")]
    fn parse_split_default(output: &str, ipv6: bool) -> Option<(Option<String>, String)> {
        output.lines().find_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.first() != Some(&"default") {
                return None;
            }
            let device = words.windows(2).find(|w| w[0] == "dev")?[1].to_owned();
            let gateway = words
                .windows(2)
                .find(|w| w[0] == "via")
                .map(|w| w[1].to_owned());
            if let Some(gateway) = &gateway {
                if gateway.parse::<std::net::IpAddr>().ok()?.is_ipv6() != ipv6 {
                    return None;
                }
            }
            Some((gateway, device))
        })
    }

    #[cfg(target_os = "linux")]
    fn remove_split_routes(&mut self) {
        // Same privileged batch path as apply_split_routes (see
        // disable_full_tunnel for why a bare `ip route del` can silently
        // EPERM here). `ip -6` for IPv6 prefixes, symmetric with how they
        // were added. Already-absent routes fail with ESRCH, which is fine
        // and neither escalates nor counts as fatal.
        let routes = self.take_split_cleanup();
        let batch: Vec<(String, Vec<&str>)> = routes
            .iter()
            .enumerate()
            .map(|(i, args)| {
                (
                    format!("split_{i}"),
                    args.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        if !batch.is_empty() {
            let named_args: Vec<(&str, &[&str])> = batch
                .iter()
                .map(|(name, args)| (name.as_str(), args.as_slice()))
                .collect();
            let _ = Self::run_ip_batch_privileged(&named_args);
        }
        if !self.config.include_routes.is_empty() || !self.config.exclude_routes.is_empty() {
            info!("Split-tunnel routes removed");
        }
    }

    #[cfg(target_os = "macos")]
    pub fn apply_split_routes(&mut self) -> Result<()> {
        use std::process::Command;
        let tun = self.config.tun_name.clone();

        for cidr in self.config.include_routes.clone() {
            let ok = Command::new("/sbin/route")
                .args(["-n", "add", "-net", &cidr, "-interface", &tun])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                info!("Split-tunnel include: {} via {}", cidr, tun);
                self.split_routes_applied.push(cidr);
            } else {
                error!("Split-tunnel: failed to add include route {}", cidr);
            }
        }

        let gw_opt = self.saved_default_gw.clone().or_else(|| {
            Command::new("/sbin/route")
                .args(["-n", "get", "default"])
                .output()
                .ok()
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .find(|l| l.trim().starts_with("gateway:"))
                        .and_then(|l| l.split(':').nth(1))
                        .map(|s| s.trim().to_string())
                })
        });

        if let Some(gw) = gw_opt {
            for cidr in self.config.exclude_routes.clone() {
                let ok = Command::new("/sbin/route")
                    .args(["-n", "add", "-net", &cidr, &gw])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    info!("Split-tunnel exclude: {} via {} (bypass VPN)", cidr, gw);
                    self.split_routes_applied.push(cidr);
                } else {
                    error!("Split-tunnel: failed to exclude route {}", cidr);
                }
            }
        } else if !self.config.exclude_routes.is_empty() {
            error!("Split-tunnel: no default gateway found for exclude_routes");
        }

        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn remove_split_routes(&mut self) {
        use std::process::Command;
        for cidr in self.split_routes_applied.drain(..) {
            let _ = Command::new("/sbin/route")
                .args(["-n", "delete", "-net", &cidr])
                .status();
        }
        if !self.config.include_routes.is_empty() || !self.config.exclude_routes.is_empty() {
            info!("Split-tunnel routes removed");
        }
    }

    #[cfg(target_os = "windows")]
    pub fn apply_split_routes(&mut self) -> Result<()> {
        let index = self
            .windows_interface_index()?
            .parse::<u32>()
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Некорректный индекс Wintun")
            })?;
        self.owned_windows_split_routes.apply(
            index,
            self.config.configured_server_vpn_ip()?,
            &self.config.include_routes,
            &self.config.exclude_routes,
        )?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn remove_split_routes(&mut self) {
        if let Err(error) = self.owned_windows_split_routes.clear() {
            warn!("Не удалось удалить собственные маршруты split tunnel: {error}");
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    pub fn apply_split_routes(&mut self) -> Result<()> {
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn remove_split_routes(&mut self) {}

    // ──────────────────── Kill-switch ────────────────────

    /// Activate the kill-switch if configured. Call after full-tunnel and split-routes setup.
    pub fn activate_kill_switch(&mut self) -> Result<()> {
        if !self.config.kill_switch {
            return Ok(());
        }
        let server_ip = self
            .server_ip
            .clone()
            .unwrap_or_else(|| self.config.server_vpn_ip.clone());
        let mut ks = KillSwitch::new(self.config.tun_name.clone(), server_ip);
        if let Some(mark) = self.transport_mark {
            ks = ks.with_mark(mark);
        }
        #[cfg(any(target_os = "macos", windows))]
        if let Some(guard) = &self.transport_guard {
            ks = ks.with_guard(guard.clone());
        }
        let result = ks.activate();
        // Ошибка не снимает DROP guard. Владелец нужен и для его явной очистки.
        self.kill_switch_state = Some(ks);
        result
    }

    /// Explicitly deactivate the kill-switch. Call this on intentional disconnect,
    /// NOT from Drop — the kill-switch must persist across reconnect backoffs.
    pub fn deactivate_kill_switch(&mut self) {
        if let Some(ref mut ks) = self.kill_switch_state {
            ks.deactivate();
        }
        self.kill_switch_state = None;
    }

    pub fn take_kill_switch(&mut self) -> Option<KillSwitch> {
        self.kill_switch_state.take()
    }

    /// Адрес и маршруты принадлежат только интерфейсу туннеля.
    #[cfg(not(target_os = "linux"))]
    fn configure_ipv6(&mut self) -> Result<()> {
        if self.ipv6_address_applied != self.config.ipv6 {
            if let Some(old) = self.ipv6_address_applied {
                self.ipv6_address_command(old, false)?;
                self.ipv6_address_applied = None;
            }
            if let Some(address) = self.config.ipv6 {
                self.ipv6_address_command(address, true)?;
                self.ipv6_address_applied = Some(address);
            }
        }
        if self.config.full_tunnel && self.full_tunnel_routes_active && !self.ipv6_routes_added {
            self.add_ipv6_server_bypass()?;
            // Без согласованного IPv6 сервер отклоняет пакеты этого семейства.
            // Маршруты через TUN все равно нужны, чтобы исключить обход VPN.
            self.ipv6_routes_added = true;
            for prefix in ["::/1", "8000::/1"] {
                self.ipv6_route_command(prefix, true)?;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn linux_ipv6_route_plan(&self) -> Vec<Vec<String>> {
        if !self.config.full_tunnel || !self.full_tunnel_routes_active {
            return Vec::new();
        }
        Self::linux_ipv6_routes_for(&self.config.tun_name, self.config.ipv6.is_some())
    }

    #[cfg(target_os = "linux")]
    fn linux_ipv6_routes_for(tun_name: &str, enabled: bool) -> Vec<Vec<String>> {
        ["::/1", "8000::/1"]
            .into_iter()
            .map(|prefix| {
                let mut args = vec!["-6".into(), "route".into(), "add".into()];
                if !enabled {
                    args.push("blackhole".into());
                }
                args.push(prefix.into());
                if enabled {
                    args.extend(["dev".into(), tun_name.into()]);
                }
                args.extend([
                    "proto".into(),
                    "242".into(),
                    "metric".into(),
                    if enabled { "2" } else { "1" }.into(),
                ]);
                args
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn ipv6_delete_args(route: &[String]) -> Vec<String> {
        let mut args = route.to_vec();
        args[2] = "del".into();
        args
    }

    #[cfg(target_os = "linux")]
    fn reconcile_ipv6_routes(
        &mut self,
        desired: Vec<Vec<String>>,
        run: impl FnMut(&[String]) -> io::Result<i32>,
    ) -> Result<()> {
        Self::reconcile_owned_ipv6_routes(&mut self.owned_ipv6_routes, desired, run)
    }

    #[cfg(target_os = "linux")]
    fn reconcile_owned_ipv6_routes(
        owned: &mut Vec<Vec<String>>,
        desired: Vec<Vec<String>>,
        mut run: impl FnMut(&[String]) -> io::Result<i32>,
    ) -> Result<()> {
        // Сначала обе новые половины. Пока действует blackhole с metric 1,
        // переход на TUN с metric 2 не открывает физический IPv6 default.
        for args in &desired {
            if owned.contains(args) {
                continue;
            }
            if run(args)? != 0 {
                return Err(Error::Io(io::Error::other(
                    "Не удалось установить маршрут IPv6",
                )));
            }
            owned.push(args.clone());
        }
        let mut failures = Vec::new();
        for old in owned.clone() {
            if desired.contains(&old) {
                continue;
            }
            match run(&Self::ipv6_delete_args(&old)) {
                Ok(0) => owned.retain(|route| *route != old),
                Ok(code) => failures.push(format!("{}: код {code}", old.join(" "))),
                Err(error) => failures.push(format!("{}: {error}", old.join(" "))),
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::Io(io::Error::other(format!(
                "Не удалось снять собственные маршруты IPv6: {}",
                failures.join("; ")
            ))))
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn clear_crashed_ipv6_guards() -> Result<()> {
        let mut routes = Self::linux_ipv6_routes_for("", false);
        Self::reconcile_owned_ipv6_routes(&mut routes, Vec::new(), Self::run_owned_ipv6_command)
    }

    #[cfg(target_os = "linux")]
    fn run_owned_ipv6_command(args: &[String]) -> io::Result<i32> {
        let borrowed: Vec<_> = args.iter().map(String::as_str).collect();
        // Linux не учитывает тип маршрута при RTM_DELROUTE. Проверка до
        // удаления не дает снять чужой prohibit или unicast с тем же metric.
        if borrowed.get(2) == Some(&"del") && !Self::owned_ipv6_route_present(&borrowed)? {
            return Ok(0);
        }
        let code = Self::run_ip_privileged(&borrowed)?;
        // Внешний flush мог уже снять маршрут. Код ip не различает ESRCH и
        // EPERM, поэтому подтверждаем отсутствие точного маршрута через JSON.
        if code != 0
            && borrowed.get(2) == Some(&"del")
            && !Self::owned_ipv6_route_present(&borrowed)?
        {
            return Ok(0);
        }
        Ok(code)
    }

    #[cfg(target_os = "linux")]
    fn owned_ipv6_route_present(args: &[&str]) -> io::Result<bool> {
        let (prefix, route_type, device, gateway, metric) = match args {
            ["-6", "route", "del", "blackhole", prefix @ ("::/1" | "8000::/1"), "proto", "242", "metric", "1"] => {
                (*prefix, "blackhole", None, None, 1)
            }
            ["-6", "route", "del", prefix, "dev", device, "proto", "242", "metric", metric @ ("1" | "2")] => {
                (
                    *prefix,
                    "unicast",
                    Some(*device),
                    None,
                    if *metric == "1" { 1 } else { 2 },
                )
            }
            ["-6", "route", "del", prefix, "dev", device, "via", gateway, "proto", "242", "metric", "1"] => {
                (*prefix, "unicast", Some(*device), Some(*gateway), 1)
            }
            _ => {
                return Err(io::Error::other(
                    "Неизвестная форма собственного маршрута IPv6",
                ))
            }
        };
        let ip = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]
            .into_iter()
            .map(std::path::Path::new)
            .find(|path| Self::is_trusted_root_binary(path))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Не найден системный ip"))?;
        let output = std::process::Command::new(ip)
            .args(["-j", "-6", "route", "show", "exact", prefix, "proto", "242"])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(
                "Не удалось проверить наличие маршрута IPv6",
            ));
        }
        let routes: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(routes.iter().any(|route| {
            route
                .get("type")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unicast")
                == route_type
                && route.get("metric").and_then(serde_json::Value::as_u64) == Some(metric)
                && device.is_none_or(|device| {
                    route.get("dev").and_then(serde_json::Value::as_str) == Some(device)
                })
                && match (
                    gateway,
                    route.get("gateway").and_then(serde_json::Value::as_str),
                ) {
                    (None, None) => true,
                    (Some(expected), Some(actual)) => {
                        expected.parse::<std::net::Ipv6Addr>().ok()
                            == actual.parse::<std::net::Ipv6Addr>().ok()
                    }
                    _ => false,
                }
        }))
    }

    #[cfg(target_os = "linux")]
    fn configure_ipv6(&mut self) -> Result<()> {
        let desired = self.linux_ipv6_route_plan();
        if !desired.is_empty() {
            self.add_ipv6_server_bypass()?;
        }
        // При выключении IPv6 блокировка нужна до удаления адреса и снижения MTU.
        if self.config.ipv6.is_none() {
            self.reconcile_ipv6_routes(desired.clone(), Self::run_owned_ipv6_command)?;
        }
        if self.ipv6_address_applied != self.config.ipv6 {
            if let Some(old) = self.ipv6_address_applied {
                self.ipv6_address_command(old, false)?;
                self.ipv6_address_applied = None;
            }
            if let Some(address) = self.config.ipv6 {
                if self.config.mtu < 1280 {
                    return Err(Error::InvalidPacket("IPv6 требует MTU не меньше 1280"));
                }
                self.ipv6_address_command(address, true)?;
                self.ipv6_address_applied = Some(address);
            }
        }
        self.reconcile_ipv6_routes(desired, Self::run_owned_ipv6_command)
    }

    fn add_ipv6_server_bypass(&mut self) -> Result<()> {
        let Some(server) = self
            .server_ip
            .as_ref()
            .filter(|ip| ip.contains(':'))
            .cloned()
        else {
            return Ok(());
        };
        if self.ipv6_server_bypass.is_some() {
            return Ok(());
        }
        server
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| Error::InvalidPacket("Invalid IPv6 server address"))?;
        let destination = format!("{server}/128");
        #[cfg(target_os = "linux")]
        {
            let output = std::process::Command::new("ip")
                .args(["-6", "route", "get", &server])
                .output()?;
            if !output.status.success() {
                return Err(Error::InvalidPacket("IPv6 server route lookup failed"));
            }
            let text = String::from_utf8_lossy(&output.stdout);
            let fields: Vec<_> = text.split_whitespace().collect();
            let interface = fields
                .windows(2)
                .find(|p| p[0] == "dev")
                .map(|p| p[1])
                .filter(|dev| *dev != self.config.tun_name)
                .ok_or(Error::InvalidPacket("No physical IPv6 server route"))?;
            let gateway = fields.windows(2).find(|p| p[0] == "via").map(|p| p[1]);
            let mut args = vec!["-6", "route", "add", &destination, "dev", interface];
            if let Some(gateway) = gateway {
                args.extend_from_slice(&["via", gateway]);
            }
            args.extend_from_slice(&["proto", "242", "metric", "1"]);
            self.ipv6_ip_command(&args)?;
            self.owned_ipv6_bypass = Some(args.iter().map(|arg| (*arg).to_string()).collect());
            self.ipv6_server_bypass = Some((destination, interface.to_string()));
        }
        #[cfg(target_os = "macos")]
        {
            let output = std::process::Command::new("/sbin/route")
                .args(["-n", "get", "-inet6", &server])
                .output()?;
            if !output.status.success() {
                return Err(Error::InvalidPacket("IPv6 server route lookup failed"));
            }
            let text = String::from_utf8_lossy(&output.stdout);
            let field = |name: &str| {
                text.lines()
                    .find_map(|line| line.trim().strip_prefix(name).map(str::trim))
            };
            let interface = field("interface:")
                .filter(|dev| *dev != self.config.tun_name)
                .ok_or(Error::InvalidPacket("No physical IPv6 server interface"))?;
            let gateway =
                field("gateway:").ok_or(Error::InvalidPacket("No physical IPv6 server gateway"))?;
            Self::checked_ipv6_command(
                "/sbin/route",
                &["-n", "add", "-inet6", "-host", &server, gateway],
            )?;
            self.ipv6_server_bypass = Some((destination, interface.to_string()));
        }
        #[cfg(target_os = "windows")]
        {
            // server уже разобран как IPv6, строка не может содержать код PowerShell.
            let script = format!("$r=Find-NetRoute -RemoteIPAddress '{server}' | Where-Object {{ $_.DestinationPrefix }} | Select-Object -First 1; if (!$r) {{ exit 1 }}; Write-Output ($r.InterfaceIndex.ToString()+' '+$r.NextHop)");
            let output = std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output()?;
            let text = String::from_utf8_lossy(&output.stdout);
            let fields: Vec<_> = text.split_whitespace().collect();
            if !output.status.success()
                || fields.len() != 2
                || fields[0].parse::<u32>().is_err()
                || fields[1].parse::<std::net::Ipv6Addr>().is_err()
            {
                return Err(Error::InvalidPacket("No physical IPv6 server route"));
            }
            Self::checked_ipv6_command(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    &destination,
                    fields[0],
                    fields[1],
                    "store=active",
                ],
            )?;
            self.ipv6_server_bypass = Some((destination, fields[0].to_string()));
        }
        Ok(())
    }

    fn ipv6_address_command(&self, address: (std::net::Ipv6Addr, u8), add: bool) -> Result<()> {
        let cidr = format!("{}/{}", address.0, address.1);
        #[cfg(target_os = "windows")]
        let bare_address = address.0.to_string();
        #[cfg(target_os = "linux")]
        return self.ipv6_ip_command(&[
            "-6",
            "addr",
            if add { "replace" } else { "del" },
            &cidr,
            "dev",
            &self.config.tun_name,
        ]);
        #[cfg(target_os = "macos")]
        return Self::checked_ipv6_command(
            "/sbin/ifconfig",
            &[
                &self.config.tun_name,
                "inet6",
                &cidr,
                if add { "alias" } else { "-alias" },
            ],
        );
        #[cfg(target_os = "windows")]
        {
            if add {
                self.configure_windows_point_to_point("ipv6")?;
            }
            return Self::checked_ipv6_command(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    if add { "add" } else { "delete" },
                    "address",
                    &self.config.tun_name,
                    if add { &cidr } else { &bare_address },
                ],
            );
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        Err(Error::InvalidPacket(
            "IPv6 interface configuration is unsupported",
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn ipv6_route_command(&self, prefix: &str, add: bool) -> Result<()> {
        #[cfg(target_os = "macos")]
        return Self::checked_ipv6_command(
            "/sbin/route",
            &[
                "-n",
                if add { "add" } else { "delete" },
                "-inet6",
                "-net",
                prefix,
                "-interface",
                &self.config.tun_name,
            ],
        );
        #[cfg(target_os = "windows")]
        return Self::checked_ipv6_command(
            "netsh",
            &[
                "interface",
                "ipv6",
                if add { "add" } else { "delete" },
                "route",
                prefix,
                &self.config.tun_name,
                "store=active",
            ],
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        Err(Error::InvalidPacket("IPv6 routing is unsupported"))
    }

    #[cfg(target_os = "linux")]
    fn ipv6_ip_command(&self, args: &[&str]) -> Result<()> {
        let result = Self::run_ip_batch_privileged(&[("ipv6", args)]).map_err(Error::Io)?;
        if result
            .iter()
            .any(|(name, code)| name == "ipv6" && *code == 0)
        {
            return Ok(());
        }
        Err(Error::Io(io::Error::other("IPv6 configuration failed")))
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    fn checked_ipv6_command(program: &str, args: &[&str]) -> Result<()> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(Error::Io)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(Error::Io(io::Error::other(format!(
                "Не удалось настроить IPv6 ({program} {}): {} {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim(),
            ))))
        }
    }

    fn restore_ipv6(&mut self) {
        #[cfg(target_os = "linux")]
        if let Err(error) = self.reconcile_ipv6_routes(Vec::new(), Self::run_owned_ipv6_command) {
            warn!("IPv6 route cleanup: {error}");
        }
        #[cfg(not(target_os = "linux"))]
        if self.ipv6_routes_added {
            for prefix in ["::/1", "8000::/1"] {
                if let Err(error) = self.ipv6_route_command(prefix, false) {
                    warn!("IPv6 route cleanup: {error}");
                }
            }
            self.ipv6_routes_added = false;
        }
        if let Some((destination, interface)) = self.ipv6_server_bypass.take() {
            #[cfg(target_os = "linux")]
            let result = if let Some(args) = self.owned_ipv6_bypass.take() {
                Self::run_owned_ipv6_command(&Self::ipv6_delete_args(&args))
                    .and_then(|code| {
                        if code == 0 {
                            Ok(())
                        } else {
                            Err(io::Error::other("Не удалось снять собственный обход IPv6"))
                        }
                    })
                    .map_err(Error::Io)
            } else {
                Ok(())
            };
            #[cfg(target_os = "linux")]
            let _ = (destination, interface);
            #[cfg(target_os = "macos")]
            let result = Self::checked_ipv6_command(
                "/sbin/route",
                &[
                    "-n",
                    "delete",
                    "-inet6",
                    "-host",
                    destination.trim_end_matches("/128"),
                    "-ifscope",
                    &interface,
                ],
            );
            #[cfg(target_os = "windows")]
            let result = Self::checked_ipv6_command(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "delete",
                    "route",
                    &destination,
                    &interface,
                    "store=active",
                ],
            );
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            if let Err(error) = result {
                warn!("IPv6 server route cleanup: {error}");
            }
        }
        if let Some(address) = self.ipv6_address_applied.take() {
            if let Err(error) = self.ipv6_address_command(address, false) {
                warn!("IPv6 address cleanup: {error}");
            }
        }
    }

    /// Take the TUN reader (moves ownership to caller, e.g. spawned task)
    pub fn take_reader(&mut self) -> Option<tun::DeviceReader> {
        self.reader.take()
    }

    /// Write packet to TUN asynchronously
    pub async fn write_packet_async(&mut self, packet: &[u8]) -> Result<usize> {
        let writer = self.writer.as_mut().ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "TUN writer not available",
            ))
        })?;

        // DeviceWriter owns platform packet-information framing. In
        // particular, macOS `utun` needs a 4-byte address-family prefix and
        // `tun` adds it because packet_information is enabled above. Always
        // pass the raw IPv4/IPv6 packet here.
        writer.write_all(packet).await?;
        writer.flush().await?;

        debug!("Wrote {} bytes to TUN", packet.len());
        Ok(packet.len())
    }

    /// Get TUN device name
    pub fn name(&self) -> &str {
        &self.config.tun_name
    }

    /// Get TUN config
    pub fn config(&self) -> &TunnelConfig {
        &self.config
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // Kill-switch is NOT deactivated on drop to persist across reconnects.
        // Call deactivate_kill_switch() explicitly on intentional exit.

        // Best-effort cleanup of an in-flight pkexec child (see
        // ACTIVE_PKEXEC_PID's doc comment for what this does and doesn't
        // cover) — runs on every normal disconnect/reconnect-loop iteration
        // and on unwinding panics, just not on SIGKILL of this process.
        #[cfg(target_os = "linux")]
        kill_orphaned_pkexec_child();

        self.remove_split_routes();
        #[cfg(target_os = "windows")]
        if let Err(error) = self.owned_windows_tunnel_routes.clear() {
            warn!("Не удалось удалить собственный маршрут подсети: {error}");
        }

        if self.config.full_tunnel && self.full_tunnel_routes_active {
            self.disable_full_tunnel();
        }

        self.restore_ipv6();
        #[cfg(target_os = "windows")]
        if let Err(error) = self.owned_windows_ipv4_addresses.clear() {
            warn!("Не удалось удалить собственные адреса Wintun: {error}");
        }

        if self.writer.is_some() || self.reader.is_some() {
            info!("Closing TUN device: {}", self.config.tun_name);
        }

        // Release the claim: the next connect creates a TUN under a fresh
        // random name and index, and a stale index left registered here could
        // suppress a genuine event on whatever device the kernel later assigns
        // that index to.
        crate::net_change::set_own_tun_ifindex(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[ignore = "Нужна отдельная Windows VM с Wintun, правами администратора и без активного AIVPN"]
    async fn windows_tunnel_assignment_is_immediately_usable() {
        assert_eq!(
            std::env::var("AIVPN_NATIVE_CIDR_TEST").as_deref(),
            Ok("1"),
            "Нужна явная переменная стенда до создания адаптера"
        );
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, GetIfEntry2, GetUnicastIpAddressEntry, MIB_IF_ROW2,
            MIB_UNICASTIPADDRESS_ROW,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
        use windows_sys::Win32::Networking::WinSock::{
            IpDadStatePreferred, AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6,
        };

        let alias: Vec<u16> = "AIVPN".encode_utf16().chain(Some(0)).collect();
        let mut luid = NET_LUID_LH::default();
        if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } == 0 {
            let mut existing = MIB_IF_ROW2 {
                InterfaceLuid: luid,
                ..Default::default()
            };
            assert!(
                unsafe { GetIfEntry2(&mut existing) } != 0 || existing.OperStatus != IfOperStatusUp,
                "Нельзя запускать тест поверх действующего адаптера AIVPN"
            );
        }
        let mut tunnel = Tunnel::new(TunnelConfig {
            tun_addr: "198.19.100.2".into(),
            server_vpn_ip: "198.19.100.1".into(),
            ..Default::default()
        });
        tunnel.create().await.unwrap();
        let idx: u32 = tunnel.windows_interface_index().unwrap().parse().unwrap();
        let check = |ip: std::net::IpAddr| {
            let mut row = MIB_UNICASTIPADDRESS_ROW {
                InterfaceIndex: idx,
                ..Default::default()
            };
            match ip {
                std::net::IpAddr::V4(ip) => {
                    let mut address = SOCKADDR_IN {
                        sin_family: AF_INET,
                        ..Default::default()
                    };
                    address.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
                    row.Address.Ipv4 = address;
                }
                std::net::IpAddr::V6(ip) => {
                    let mut address = SOCKADDR_IN6 {
                        sin6_family: AF_INET6,
                        ..Default::default()
                    };
                    address.sin6_addr.u.Byte = ip.octets();
                    row.Address.Ipv6 = address;
                }
            }
            assert_eq!(unsafe { GetUnicastIpAddressEntry(&mut row) }, 0);
            assert_eq!(row.DadState, IpDadStatePreferred, "Адрес {ip} еще не готов");
        };
        // Повторное назначение сервера не должно снова делать адрес tentative.
        tunnel.configure_windows().unwrap();
        check("198.19.100.2".parse().unwrap());
        tunnel.config.tun_addr = "198.19.100.3".into();
        tunnel.configure_windows().unwrap();
        check("198.19.100.3".parse().unwrap());
        let v6 = "fd42:ad:100::2".parse().unwrap();
        tunnel.ipv6_address_command((v6, 64), true).unwrap();
        check(v6.into());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn low_mtu_ipv6_block_switch_and_cleanup_preserve_foreign_routes() {
        use std::process::Command;
        const CHILD: &str = "AIVPN_LOW_MTU_IPV6_PARENT";
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        if let Ok(parent) = std::env::var(CHILD) {
            assert_ne!(
                namespace.to_string_lossy(),
                parent,
                "Тест не должен менять сеть хоста"
            );
            let ip = |args: &[&str]| {
                let output = Command::new("ip").args(args).output().unwrap();
                assert!(
                    output.status.success(),
                    "ip {args:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap()
            };
            ip(&["link", "add", "wan0", "type", "dummy"]);
            ip(&["link", "set", "wan0", "up"]);
            ip(&["addr", "add", "192.0.2.2/24", "dev", "wan0"]);
            ip(&["route", "add", "default", "via", "192.0.2.1", "dev", "wan0"]);
            ip(&[
                "-6",
                "addr",
                "add",
                "2001:db8:1::2/64",
                "dev",
                "wan0",
                "nodad",
            ]);
            ip(&[
                "-6", "route", "add", "default", "dev", "wan0", "proto", "99", "metric", "600",
            ]);
            ip(&[
                "-6",
                "route",
                "add",
                "2001:db8:feed::/48",
                "dev",
                "wan0",
                "proto",
                "99",
                "metric",
                "77",
            ]);
            let foreign = ip(&["-j", "-6", "route", "show", "proto", "99"]);
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let mut tunnel = Tunnel::new(TunnelConfig {
                tun_name: "low6".into(),
                mtu: 1000,
                full_tunnel: true,
                ..Default::default()
            });
            runtime.block_on(tunnel.create()).unwrap();
            tunnel.set_server_ip("203.0.113.7".into());
            tunnel.enable_full_tunnel().unwrap();
            assert!(ip(&["-6", "route", "show", "proto", "242"]).contains("blackhole"));
            assert!(ip(&["-j", "link", "show", "dev", "low6"]).contains("\"mtu\":1000"));
            assert!(!Command::new("ip")
                .args(["-6", "route", "get", "2001:4860:4860::8888"])
                .status()
                .unwrap()
                .success());
            let mut assigned = tunnel.config.client_network_config().unwrap();
            assigned.mtu = 1280;
            assigned.ipv6_address = Some("fd10:cafe::2".into());
            assigned.ipv6_prefix_len = Some(64);
            runtime
                .block_on(tunnel.apply_network_config(assigned.clone()))
                .unwrap();
            let routes = ip(&["-6", "route", "show", "proto", "242"]);
            assert!(routes.contains("dev low6") && !routes.contains("blackhole"));
            assert!(ip(&["-6", "route", "get", "2001:4860:4860::8888"]).contains("dev low6"));
            assigned.mtu = 1000;
            assigned.ipv6_address = None;
            assigned.ipv6_prefix_len = None;
            runtime
                .block_on(tunnel.apply_network_config(assigned))
                .unwrap();
            let routes = ip(&["-6", "route", "show", "proto", "242"]);
            assert!(routes.contains("blackhole") && !routes.contains("dev low6"));
            assert!(!Command::new("ip")
                .args(["-6", "route", "get", "2001:4860:4860::8888"])
                .status()
                .unwrap()
                .success());
            assert_eq!(ip(&["-j", "-6", "route", "show", "proto", "99"]), foreign);
            ip(&[
                "-6",
                "route",
                "del",
                "blackhole",
                "::/1",
                "proto",
                "242",
                "metric",
                "1",
            ]);
            drop(tunnel);
            assert!(ip(&["-6", "route", "show", "proto", "242"]).is_empty());
            assert_eq!(ip(&["-j", "-6", "route", "show", "proto", "99"]), foreign);
            ip(&[
                "-6", "route", "add", "8000::/1", "dev", "wan0", "proto", "99", "metric", "1",
            ]);
            let foreign = ip(&["-j", "-6", "route", "show", "proto", "99"]);
            let mut conflict = Tunnel::new(TunnelConfig {
                tun_name: "low6".into(),
                mtu: 1000,
                full_tunnel: true,
                ..Default::default()
            });
            runtime.block_on(conflict.create()).unwrap();
            conflict.set_server_ip("203.0.113.7".into());
            assert!(conflict.enable_full_tunnel().is_err());
            assert_eq!(conflict.owned_ipv6_routes.len(), 1);
            drop(conflict);
            assert!(ip(&["-6", "route", "show", "proto", "242"]).is_empty());
            assert_eq!(ip(&["-j", "-6", "route", "show", "proto", "99"]), foreign);
            return;
        }
        let output = Command::new("unshare")
            .args(["-Urn"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tunnel::tests::low_mtu_ipv6_block_switch_and_cleanup_preserve_foreign_routes",
                "--nocapture",
            ])
            .env(CHILD, namespace)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success()
            && stderr.starts_with("unshare:")
            && stderr.contains("Operation not permitted")
        {
            eprintln!("Пространства имен запрещены: проверка маршрутов не выполнена");
            return;
        }
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            stderr
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_cleanup_continues_after_a_real_permission_failure() {
        use std::process::Command;
        const CHILD: &str = "AIVPN_IPV6_CLEANUP_PARENT";
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        if let Ok(parent) = std::env::var(CHILD) {
            assert_ne!(namespace.to_string_lossy(), parent);
            let mut owned = Vec::new();
            Tunnel::reconcile_owned_ipv6_routes(
                &mut owned,
                Tunnel::linux_ipv6_routes_for("tun0", false),
                Tunnel::run_owned_ipv6_command,
            )
            .unwrap();
            let result = Tunnel::reconcile_owned_ipv6_routes(&mut owned, Vec::new(), |args| {
                if args.iter().any(|arg| arg == "::/1") {
                    let output = Command::new("setpriv")
                        .args(["--bounding-set=-net_admin", "ip"])
                        .args(args)
                        .env("LC_ALL", "C")
                        .output()?;
                    assert!(
                        String::from_utf8_lossy(&output.stderr).contains("Operation not permitted")
                    );
                    Ok(output.status.code().unwrap())
                } else {
                    Tunnel::run_owned_ipv6_command(args)
                }
            });
            assert!(result.is_err(), "Настоящая ошибка прав должна сохраниться");
            let output = Command::new("ip")
                .args(["-6", "route", "show", "proto", "242"])
                .output()
                .unwrap();
            assert!(output.status.success());
            let routes = String::from_utf8(output.stdout).unwrap();
            assert!(
                !routes.contains("8000::/1"),
                "Вторая половина осталась: {routes}"
            );
            assert_eq!(owned.len(), 1);
            assert!(owned[0].iter().any(|arg| arg == "::/1"));
            Tunnel::reconcile_owned_ipv6_routes(
                &mut owned,
                Vec::new(),
                Tunnel::run_owned_ipv6_command,
            )
            .unwrap();
            return;
        }
        let output = Command::new("unshare")
            .args(["-Urn"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tunnel::tests::ipv6_cleanup_continues_after_a_real_permission_failure",
                "--nocapture",
            ])
            .env(CHILD, namespace)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_cleanup_aggregates_io_failures_and_retains_only_failed_routes() {
        let mut owned = Tunnel::linux_ipv6_routes_for("tun0", false);
        let result = Tunnel::reconcile_owned_ipv6_routes(&mut owned, Vec::new(), |args| {
            if args.iter().any(|arg| arg == "::/1") {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "cleanup denied",
                ))
            } else {
                Ok(0)
            }
        });
        assert!(result.is_err());
        assert_eq!(owned.len(), 1);
        assert!(owned[0].iter().any(|arg| arg == "::/1"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_policy_plan_adds_both_new_halves_before_deleting_only_owned_routes() {
        let blocked = Tunnel::linux_ipv6_routes_for("tun0", false);
        let tunneled = Tunnel::linux_ipv6_routes_for("tun0", true);
        assert!(blocked.iter().all(|args| args.contains(&"blackhole".into())
            && !args.contains(&"dev".into())
            && args.last().unwrap() == "1"));
        assert!(tunneled
            .iter()
            .all(|args| args.contains(&"tun0".into()) && args.last().unwrap() == "2"));
        let mut owned = Vec::new();
        let mut commands = Vec::new();
        Tunnel::reconcile_owned_ipv6_routes(&mut owned, blocked.clone(), |args| {
            commands.push(args.to_vec());
            Ok(0)
        })
        .unwrap();
        assert_eq!(owned, blocked);
        commands.clear();
        Tunnel::reconcile_owned_ipv6_routes(&mut owned, tunneled.clone(), |args| {
            commands.push(args.to_vec());
            Ok(0)
        })
        .unwrap();
        assert_eq!(commands[..2], tunneled);
        assert_eq!(
            commands[2..],
            blocked
                .iter()
                .map(|args| Tunnel::ipv6_delete_args(args))
                .collect::<Vec<_>>()
        );
        assert_eq!(owned, tunneled);
        commands.clear();
        Tunnel::reconcile_owned_ipv6_routes(&mut owned, tunneled.clone(), |args| {
            commands.push(args.to_vec());
            Ok(0)
        })
        .unwrap();
        assert!(commands.is_empty());
        Tunnel::reconcile_owned_ipv6_routes(&mut owned, blocked.clone(), |_| Ok(0)).unwrap();
        commands.clear();
        Tunnel::reconcile_owned_ipv6_routes(&mut owned, Vec::new(), |args| {
            commands.push(args.to_vec());
            Ok(0)
        })
        .unwrap();
        assert!(owned.is_empty());
        assert_eq!(
            commands,
            blocked
                .iter()
                .map(|args| Tunnel::ipv6_delete_args(args))
                .collect::<Vec<_>>()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_failed_policy_switch_keeps_old_guard_and_tracks_only_successful_adds() {
        let blocked = Tunnel::linux_ipv6_routes_for("tun0", false);
        let tunneled = Tunnel::linux_ipv6_routes_for("tun0", true);
        let mut owned = Vec::new();
        assert!(
            Tunnel::reconcile_owned_ipv6_routes(&mut owned, blocked.clone(), |_| Ok(2)).is_err()
        );
        assert!(
            owned.is_empty(),
            "Чужой конфликтующий маршрут не становится нашим"
        );
        owned = blocked.clone();
        let mut commands = Vec::new();
        assert!(
            Tunnel::reconcile_owned_ipv6_routes(&mut owned, tunneled.clone(), |args| {
                commands.push(args.to_vec());
                Ok(if commands.len() == 1 { 0 } else { 2 })
            })
            .is_err()
        );
        assert_eq!(commands, tunneled);
        assert!(owned.starts_with(&blocked));
        assert_eq!(owned.len(), 3);
        let mut cleanup = Vec::new();
        Tunnel::reconcile_owned_ipv6_routes(&mut owned, Vec::new(), |args| {
            cleanup.push(args.to_vec());
            Ok(0)
        })
        .unwrap();
        assert!(owned.is_empty());
        assert_eq!(cleanup.len(), 3);
        assert!(cleanup
            .iter()
            .all(|args| args[2] == "del" && args.windows(2).any(|pair| pair == ["proto", "242"])));
    }

    #[test]
    fn negotiated_ipv6_never_creates_a_tun_below_1280() {
        let tunnel = Tunnel::new(TunnelConfig {
            mtu: 1000,
            ipv6: Some(("fd10:cafe::2".parse().unwrap(), 64)),
            ..Default::default()
        });
        assert_eq!(tunnel.config.mtu, 1280);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_tunnel_disconnect_preserves_dhcp_default_route() {
        use std::process::Command;
        const CHILD: &str = "AIVPN_DEFAULT_ROUTE_TEST_PARENT";
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        if let Ok(parent) = std::env::var(CHILD) {
            assert_ne!(namespace.to_string_lossy(), parent);
            let ip = |args: &[&str]| {
                let output = Command::new("ip").args(args).output().unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap()
            };
            ip(&["link", "add", "wan0", "type", "dummy"]);
            ip(&["link", "set", "wan0", "up"]);
            ip(&["addr", "add", "192.0.2.2/24", "dev", "wan0"]);
            ip(&[
                "route",
                "add",
                "default",
                "via",
                "192.0.2.1",
                "dev",
                "wan0",
                "proto",
                "dhcp",
                "metric",
                "600",
            ]);
            let before = ip(&["-j", "route", "show", "default"]);
            let runtime = tokio::runtime::Runtime::new().unwrap();
            for _ in 0..2 {
                let mut tunnel = Tunnel::new(TunnelConfig {
                    tun_name: "audit0".into(),
                    full_tunnel: true,
                    ..TunnelConfig::default()
                });
                runtime.block_on(tunnel.create()).unwrap();
                tunnel.set_server_ip("203.0.113.7".into());
                tunnel.enable_full_tunnel().unwrap();
                assert!(ip(&["route", "get", "1.1.1.1"]).contains("dev audit0"));
                drop(tunnel);
                assert_eq!(ip(&["-j", "route", "show", "default"]), before);
            }
            return;
        }
        let output = Command::new("unshare")
            .args(["-Urn"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tunnel::tests::full_tunnel_disconnect_preserves_dhcp_default_route",
                "--nocapture",
            ])
            .env(CHILD, namespace)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success()
            && stderr.starts_with("unshare:")
            && stderr.contains("Operation not permitted")
        {
            eprintln!("Пространства имен запрещены: проверка маршрутов не выполнена");
            return;
        }
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            stderr
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn split_route_add_never_replaces_foreign_route_and_tracks_owner() {
        assert_eq!(
            Tunnel::linux_split_args("10.0.0.0/8", "tun0", None),
            ["route", "add", "10.0.0.0/8", "dev", "tun0", "proto", "242"]
        );
        assert_eq!(
            Tunnel::linux_split_args("2001:db8::/64", "eth0", Some("fe80::1")),
            [
                "-6",
                "route",
                "add",
                "2001:db8::/64",
                "via",
                "fe80::1",
                "dev",
                "eth0",
                "proto",
                "242"
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn split_default_preserves_ipv6_linklocal_device_and_family() {
        assert_eq!(
            Tunnel::linux_default_route_query(true),
            ["-6", "route", "show", "default"]
        );
        assert_eq!(
            Tunnel::parse_split_default("default via fe80::1 dev eth0 proto ra metric 100", true),
            Some((Some("fe80::1".into()), "eth0".into()))
        );
        assert!(Tunnel::parse_split_default("default via 192.0.2.1 dev eth0", true).is_none());
        let args = Tunnel::linux_split_args("2001:db8::/64", "eth0", Some("fe80::1"));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(
            Tunnel::helper_line_for("split", &refs),
            Some("split\tsplit_add\t2001:db8::/64\teth0\tfe80::1".into())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn split_conflict_is_not_owned_and_cleanup_is_exact() {
        let mut tunnel = Tunnel::new(TunnelConfig::default());
        let args = Tunnel::linux_split_args("10.0.0.0/8", "tun0", None);
        assert!(tunnel
            .add_owned_split_route(args.clone(), |_| Ok(2))
            .is_err());
        assert!(tunnel.take_split_cleanup().is_empty());
        tunnel.add_owned_split_route(args, |_| Ok(0)).unwrap();
        let cleanup = tunnel.take_split_cleanup();
        assert_eq!(
            cleanup,
            vec![vec![
                "route",
                "del",
                "10.0.0.0/8",
                "dev",
                "tun0",
                "proto",
                "242"
            ]]
        );
    }

    #[test]
    fn ipv6_assignment_survives_tunnel_conversion() {
        let network = VpnNetworkConfig {
            ipv6_enabled: true,
            ..Default::default()
        };
        let assigned = network.client_config("10.0.0.2".parse().unwrap()).unwrap();
        let config = TunnelConfig::from_network_config("tun-test".into(), assigned.clone(), true);
        assert_eq!(
            config
                .client_network_config()
                .unwrap()
                .client_ipv6()
                .unwrap(),
            assigned.client_ipv6().unwrap()
        );
        assert!(config.ipv6.is_some());
    }

    #[test]
    fn test_tunnel_config() {
        let config = TunnelConfig::default();
        assert!(
            config.tun_name.starts_with("tun"),
            "TUN name should start with 'tun'"
        );
        assert_eq!(config.tun_addr, "10.0.0.2");
        assert_eq!(config.server_vpn_ip, "10.0.0.1");
        assert_eq!(config.mtu, WAN_SAFE_TUN_MTU);
    }

    #[tokio::test]
    async fn explicit_and_live_tun_mtu_leave_room_for_all_mask_carriers() {
        let network = aivpn_common::network_config::VpnNetworkConfig {
            mtu: 1500,
            ..Default::default()
        };
        let mut assigned = network.client_config("10.0.0.2".parse().unwrap()).unwrap();
        assigned.mtu = 1500;
        let config = TunnelConfig::from_network_config("tun-test".into(), assigned.clone(), false);
        assert_eq!(config.mtu, 1500);
        let mut tunnel = Tunnel::new(config);
        tunnel.apply_network_config(assigned).await.unwrap();
        assert_eq!(tunnel.config.mtu, 1500);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_shell_quote_neutralizes_injection_attempts() {
        // run_ip_batch_privileged interpolates values sourced from `ip route
        // show default`'s own output (gateway/device names) into a shell
        // script executed via `sh -c` / `pkexec sh -c`. Confirm shell_quote
        // actually neutralizes metacharacters rather than just wrapping them.
        let cases = [
            ("eth0", "'eth0'"),
            ("10.0.0.1", "'10.0.0.1'"),
            ("a'; rm -rf /; echo '", r"'a'\''; rm -rf /; echo '\'''"),
            ("$(reboot)", "'$(reboot)'"),
            ("`whoami`", "'`whoami`'"),
        ];
        for (input, expected) in cases {
            assert_eq!(Tunnel::shell_quote(input), expected, "input: {input}");
        }

        // Actually round-trip the malicious case through a real shell to
        // prove it's inert, not just eyeballing the escaped string.
        let malicious = "a'; touch /tmp/aivpn_shell_quote_pwned; echo '";
        let quoted = Tunnel::shell_quote(malicious);
        let script = format!("printf '%s' {quoted}", quoted = quoted);
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("sh must be available to run this test");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            malicious,
            "quoted value must round-trip through the shell as literal text, \
             not be interpreted"
        );
        assert!(
            !std::path::Path::new("/tmp/aivpn_shell_quote_pwned").exists(),
            "shell_quote failed to neutralize an embedded command substitution/terminator"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parse_helper_statuses_uses_shell_exit_codes() {
        // The helper prints `<name>:<shell exit code>`. Regression test for
        // the from_raw bug: ExitStatus::from_raw(128) has code() == Some(0),
        // i.e. a failed command (exit 128) looked like a success. The parser
        // must surface the plain exit code so callers can compare `== 0`.
        let results = Tunnel::parse_helper_statuses(b"addr:0\ndel_ft_0:128\nbadline\nroute:2\n");
        assert_eq!(
            results,
            vec![
                ("addr".to_string(), 0),
                ("del_ft_0".to_string(), 128),
                ("route".to_string(), 2),
            ]
        );
        assert!(results.iter().any(|(_, c)| *c == 0));
        assert!(results.iter().filter(|(_, c)| *c != 0).count() == 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_ip_file_requires_authorization_for_nonroot() {
        let path = std::env::var("AIVPN_TEST_CAP_PATH").unwrap_or_else(|_| "/usr/bin/cat".into());
        let expected =
            std::env::var("AIVPN_TEST_CAP_EXPECTED").map_or(true, |value| value == "true");
        assert_eq!(
            Tunnel::can_inherit_net_admin(std::path::Path::new(&path)),
            expected
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_command_executes_the_verified_path_not_a_writable_alias() {
        let dir = std::env::temp_dir().join(format!(
            "aivpn-command-alias-{:032x}",
            rand::random::<u128>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let alias = dir.join("system-cat");
        std::os::unix::fs::symlink("/usr/bin/cat", &alias).unwrap();
        let command = Tunnel::net_admin_command(alias.to_str().unwrap());
        assert_eq!(
            command.get_program(),
            std::fs::canonicalize("/usr/bin/cat").unwrap()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn net_admin_multicall_preserves_iptables_applet_names() {
        for program in ["iptables", "ip6tables"] {
            let mut command = Tunnel::net_admin_command(program);
            let output = match command.arg("--version").output() {
                Ok(output) => output,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    eprintln!("{program} отсутствует: проверка applet не выполнена");
                    continue;
                }
                Err(error) => panic!("{program} --version: {error}"),
            };
            assert!(
                output.status.success(),
                "{program} --version: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).starts_with(&format!("{program} v")),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ip_child_retains_only_available_net_admin() {
        fn cap(status: &str, field: &str) -> u64 {
            u64::from_str_radix(
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .unwrap()
                    .trim(),
                16,
            )
            .unwrap()
        }
        let parent = std::fs::read_to_string("/proc/self/status").unwrap();
        let mut command = std::process::Command::new("/usr/bin/cat");
        command.arg("/proc/self/status");
        Tunnel::inherit_net_admin(&mut command);
        let output = command.output().unwrap();
        assert!(output.status.success());
        let child = String::from_utf8(output.stdout).unwrap();
        let available = cap(&parent, "CapPrm:") & (1 << 12);
        assert_eq!(cap(&child, "CapEff:") & (1 << 12), available);
        assert_eq!(cap(&child, "CapAmb:") & (1 << 12), available);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_ipv6_route_forms_use_the_fixed_helper() {
        for action in ["add", "del"] {
            for prefix in ["::/1", "8000::/1"] {
                assert_eq!(
                    Tunnel::helper_line_for(
                        "v6",
                        &[
                            "-6",
                            "route",
                            action,
                            "blackhole",
                            prefix,
                            "proto",
                            "242",
                            "metric",
                            "1"
                        ]
                    ),
                    Some(format!("v6\troute6_owned_block_{action}\t{prefix}"))
                );
                assert_eq!(
                    Tunnel::helper_line_for(
                        "v6",
                        &[
                            "-6", "route", action, prefix, "dev", "tun0", "proto", "242", "metric",
                            "2"
                        ]
                    ),
                    Some(format!("v6\troute6_owned_tun_{action}\t{prefix}\ttun0"))
                );
            }
            assert_eq!(
                Tunnel::helper_line_for(
                    "v6",
                    &[
                        "-6",
                        "route",
                        action,
                        "2001:db8::7/128",
                        "dev",
                        "eth0",
                        "proto",
                        "242",
                        "metric",
                        "1"
                    ]
                ),
                Some(format!(
                    "v6\troute6_owned_bypass_{action}\t2001:db8::7/128\teth0\t-"
                ))
            );
            assert_eq!(
                Tunnel::helper_line_for(
                    "v6",
                    &[
                        "-6",
                        "route",
                        action,
                        "2001:db8::7/128",
                        "dev",
                        "eth0",
                        "via",
                        "fe80::1",
                        "proto",
                        "242",
                        "metric",
                        "1"
                    ]
                ),
                Some(format!(
                    "v6\troute6_owned_bypass_{action}\t2001:db8::7/128\teth0\tfe80::1"
                ))
            );
        }
        for args in [
            vec![
                "-6",
                "route",
                "add",
                "blackhole",
                "::/0",
                "proto",
                "242",
                "metric",
                "1",
            ],
            vec![
                "-6",
                "route",
                "add",
                "blackhole",
                "::/1",
                "proto",
                "99",
                "metric",
                "1",
            ],
            vec![
                "-6",
                "route",
                "add",
                "blackhole",
                "::/1",
                "proto",
                "242",
                "metric",
                "2",
            ],
            vec![
                "-6", "route", "add", "::/1", "dev", "tun0", "proto", "242", "metric", "1",
            ],
            vec![
                "-6",
                "route",
                "add",
                "2001:db8::/64",
                "dev",
                "eth0",
                "proto",
                "242",
                "metric",
                "1",
            ],
        ] {
            assert!(Tunnel::helper_line_for("v6", &args).is_none(), "{args:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_helper_line_for_delete_and_restore_shapes() {
        assert!(Tunnel::build_helper_wire(&[
            ("mtu", &["link", "set", "dev", "aivpn0", "mtu", "1400"]),
            ("addr", &["addr", "replace", "10.8.0.2/24", "dev", "aivpn0"]),
            (
                "route",
                &["route", "replace", "10.8.0.0/24", "dev", "aivpn0"]
            ),
        ])
        .is_some());

        // The teardown paths (disable_full_tunnel / remove_split_routes /
        // restore_ipv6) feed these shapes into run_ip_batch_privileged; each
        // must map to a whitelisted helper verb so the helper path (rather
        // than the `pkexec sh -c` fallback) can serve them.
        assert_eq!(
            Tunnel::helper_line_for("del_ft_0", &["route", "del", "0.0.0.0/1"]),
            Some("del_ft_0\troute_del\t0.0.0.0/1".to_string())
        );
        assert_eq!(
            Tunnel::helper_line_for("del_bypass", &["route", "del", "203.0.113.5"]),
            Some("del_bypass\troute_del\t203.0.113.5".to_string())
        );
        assert_eq!(
            Tunnel::helper_line_for(
                "restore_default",
                &["route", "add", "default", "via", "192.168.1.1"]
            ),
            Some("restore_default\troute_add_default_via\t192.168.1.1".to_string())
        );
        assert_eq!(
            Tunnel::helper_line_for(
                "restore_default",
                &[
                    "route",
                    "add",
                    "default",
                    "via",
                    "192.168.1.1",
                    "dev",
                    "eth0"
                ]
            ),
            Some("restore_default\troute_add_default_via_dev\t192.168.1.1\teth0".to_string())
        );
        assert_eq!(
            Tunnel::helper_line_for(
                "del_v6_blackhole",
                &["-6", "route", "del", "blackhole", "default"]
            ),
            Some("del_v6_blackhole\troute_del_ipv6_blackhole".to_string())
        );
        assert_eq!(
            Tunnel::helper_line_for("del_v6_default", &["-6", "route", "del", "::/0"]),
            Some("del_v6_default\troute_del_ipv6_default".to_string())
        );
        // IPv6 split-route deletes/replaces have no helper verb (the helper
        // validates IPv4 fields only) — they must fall back to `pkexec sh
        // -c` for the whole batch, never be silently dropped.
        assert_eq!(
            Tunnel::helper_line_for("split_0", &["-6", "route", "del", "2001:db8::/128"]),
            None
        );
    }
}

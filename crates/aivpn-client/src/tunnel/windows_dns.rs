//! DNS полного туннеля Windows.
//!
//! Серверы назначаются адаптеру Wintun. Этого мало: Windows опрашивает серверы
//! всех адаптеров, поэтому запросы к порту 53 мимо туннеля блокирует WFP.
//! Правила живут в динамической сессии, Windows снимает их вместе с процессом
//! даже после аварийного завершения.

use super::windows_routes::{interface_luid, status};
use std::io;
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

pub(super) struct TunnelDns {
    index: u32,
    servers: Vec<Ipv4Addr>,
    _block: Option<LeakBlock>,
}

impl TunnelDns {
    /// Сначала рабочий DNS в туннеле, затем запрет остальных. В обратном
    /// порядке ошибка netsh оставила бы систему совсем без разрешения имен.
    pub(super) fn apply(index: u32, servers: Vec<Ipv4Addr>) -> io::Result<Self> {
        let mut applied = Self {
            index,
            servers: Vec::new(),
            _block: None,
        };
        applied.set_servers(servers)?;
        applied._block = Some(LeakBlock::open(unsafe { interface_luid(index)?.Value })?);
        // Ответы провайдера, полученные до подключения, больше не используются.
        if let Err(error) = run("ipconfig", &["/flushdns"]) {
            tracing::warn!("Не удалось очистить кэш DNS: {error}");
        }
        Ok(applied)
    }

    /// Сервер может назначить другой адрес шлюза после подключения.
    pub(super) fn set_servers(&mut self, servers: Vec<Ipv4Addr>) -> io::Result<()> {
        if self.servers == servers {
            return Ok(());
        }
        let name = format!("name={}", self.index);
        for (position, server) in servers.iter().enumerate() {
            let address = format!("address={server}");
            if position == 0 {
                netsh(&[
                    "set",
                    "dnsservers",
                    &name,
                    "source=static",
                    &address,
                    "register=none",
                    "validate=no",
                ])?;
            } else {
                let order = format!("index={}", position + 1);
                netsh(&["add", "dnsservers", &name, &address, &order, "validate=no"])?;
            }
        }
        self.servers = servers;
        Ok(())
    }

    /// Настройка хранится в реестре по постоянному GUID адаптера и после
    /// аварийного завершения досталась бы следующему подключению.
    pub(super) fn reset(index: u32) -> io::Result<()> {
        netsh(&["set", "dnsservers", &format!("name={index}"), "source=dhcp"])
    }
}

impl Drop for TunnelDns {
    fn drop(&mut self) {
        if let Err(error) = Self::reset(self.index) {
            tracing::warn!("Не удалось сбросить DNS адаптера Wintun: {error}");
        }
    }
}

fn netsh(args: &[&str]) -> io::Result<()> {
    let args: Vec<&str> = ["interface", "ipv4"].iter().chain(args).copied().collect();
    run("netsh", &args)
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = crate::windows_command::without_console(program)
        .args(args)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{program}: {}",
        super::Tunnel::windows_command_output(&output)
    )))
}

struct LeakBlock(HANDLE);

// Дескриптор сессии WFP не привязан к потоку, меняет его только владелец.
unsafe impl Send for LeakBlock {}
unsafe impl Sync for LeakBlock {}

impl Drop for LeakBlock {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct AppId(*mut FWP_BYTE_BLOB);

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast()) };
    }
}

fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.as_ref().encode_wide().chain(Some(0)).collect()
}

fn condition(
    field: windows_sys::core::GUID,
    matching: FWP_MATCH_TYPE,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: matching,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

impl LeakBlock {
    fn open(mut tunnel_luid: u64) -> io::Result<Self> {
        let mut name = wide("AIVPN DNS");
        let mut session = FWPM_SESSION0::default();
        session.displayData.name = name.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut handle = null_mut();
        status(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        // Закрытие сессии отменяет и незавершенную транзакцию.
        let block = Self(handle);

        let mut app = AppId(null_mut());
        let image = wide(std::env::current_exe()?);
        status(unsafe { FwpmGetAppIdFromFileName0(image.as_ptr(), &mut app.0) })?;

        // Клиент сам находит свой сервер через физическую сеть.
        let own = condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_EQUAL,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: app.0 },
        );
        let tunnel = condition(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_MATCH_EQUAL,
            FWP_UINT64,
            FWP_CONDITION_VALUE0_0 {
                uint64: &mut tunnel_luid,
            },
        );
        let loopback = condition(
            FWPM_CONDITION_FLAGS,
            FWP_MATCH_FLAGS_ALL_SET,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        );
        // Условия с одинаковым полем объединяются по ИЛИ.
        let protocol = |number: i32| {
            condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 {
                    uint8: number as u8,
                },
            )
        };
        let port = condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_MATCH_EQUAL,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: 53 },
        );

        status(unsafe { FwpmTransactionBegin0(block.0, 0) })?;
        let mut sublayer = FWPM_SUBLAYER0::default();
        // Прежний процесс может еще завершаться, поэтому ключ каждый раз новый.
        sublayer.subLayerKey = windows_sys::core::GUID::from_u128(rand::random());
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = u16::MAX;
        status(unsafe { FwpmSubLayerAdd0(block.0, &sublayer, null_mut()) })?;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let mut add = |weight: u8,
                           action: FWP_ACTION_TYPE,
                           conditions: &mut [FWPM_FILTER_CONDITION0]|
             -> io::Result<()> {
                let mut filter = FWPM_FILTER0::default();
                filter.displayData.name = name.as_mut_ptr();
                filter.layerKey = layer;
                filter.subLayerKey = sublayer.subLayerKey;
                filter.weight.r#type = FWP_UINT8;
                filter.weight.Anonymous.uint8 = weight;
                filter.action.r#type = action;
                filter.numFilterConditions = conditions.len() as u32;
                filter.filterCondition = conditions.as_mut_ptr();
                status(unsafe { FwpmFilterAdd0(block.0, &filter, null_mut(), null_mut()) })
            };
            add(15, FWP_ACTION_PERMIT, &mut [own])?;
            add(14, FWP_ACTION_PERMIT, &mut [tunnel])?;
            add(13, FWP_ACTION_PERMIT, &mut [loopback])?;
            add(
                1,
                FWP_ACTION_BLOCK,
                &mut [protocol(IPPROTO_UDP), protocol(IPPROTO_TCP), port],
            )?;
        }
        status(unsafe { FwpmTransactionCommit0(block.0) })?;
        Ok(block)
    }
}

/// Проверяет на настоящей Windows, что запросы имен уходят в туннель, а мимо
/// него блокируются. Нужны wintun.dll, права администратора и рабочий DNS.
#[cfg(test)]
mod tests {
    use crate::tunnel::{Tunnel, TunnelConfig};
    use std::net::{SocketAddr, UdpSocket};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    const NAME: &str = "example.org";

    fn powershell(script: &str) -> (bool, String) {
        let output = crate::windows_command::without_console("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("$ErrorActionPreference='Stop'; {script}"),
            ])
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )
    }

    /// Обычный запрос через службу DNS Windows, как у любой программы.
    fn system_resolves() -> bool {
        powershell(&format!(
            "Clear-DnsClientCache; Resolve-DnsName -Name {NAME} -Type A -DnsOnly -QuickTimeout | Out-Null"
        ))
        .0
    }

    fn server_answers(server: &str) -> bool {
        powershell(&format!(
            "Resolve-DnsName -Name {NAME} -Type A -DnsOnly -QuickTimeout -Server {server} | Out-Null"
        ))
        .0
    }

    fn query() -> Vec<u8> {
        let mut packet = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in NAME.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.extend_from_slice(&[0, 0, 1, 0, 1]);
        packet
    }

    fn own_process_reaches(server: &str) -> bool {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let target: SocketAddr = format!("{server}:53").parse().unwrap();
        (0..3).any(|_| {
            let mut answer = [0u8; 512];
            socket.send_to(&query(), target).is_ok()
                && matches!(socket.recv_from(&mut answer), Ok((size, _)) if size > 12 && answer[..2] == [0x13, 0x37])
        })
    }

    async fn full_tunnel(dns: Option<Vec<std::net::Ipv4Addr>>) -> Tunnel {
        let mut tunnel = Tunnel::new(TunnelConfig {
            tun_addr: "198.19.100.2".into(),
            server_vpn_ip: "198.19.100.1".into(),
            full_tunnel: true,
            tunnel_dns: dns,
            ..Default::default()
        });
        tunnel.create().await.unwrap();
        tunnel.enable_full_tunnel().unwrap();
        tunnel
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "меняет DNS и маршруты; запускается в CI Windows"]
    async fn full_tunnel_sends_names_through_the_vpn_and_blocks_other_resolvers() {
        assert_eq!(
            std::env::var("AIVPN_NATIVE_DNS_TEST").as_deref(),
            Ok("1"),
            "Нужна явная переменная стенда до изменения сети"
        );
        // Стенд GitHub получает DNS с отдельным маршрутом /32 через физическую
        // сеть. Так же выглядит сервер провайдера или домашний маршрутизатор.
        let (_, physical) = powershell(
            "(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Select-Object -First 1).ServerAddresses[0]",
        );
        println!("физический DNS: {physical}");
        assert!(system_resolves(), "до подключения DNS должен работать");
        assert!(server_answers(&physical));

        // Прежнее поведение: имена узнает физический сервер мимо туннеля.
        let untouched = full_tunnel(Some(Vec::new())).await;
        assert!(system_resolves(), "стенд не воспроизводит утечку DNS");
        drop(untouched);

        let mut tunnel = full_tunnel(None).await;
        let mut reader = tunnel.take_reader().unwrap();
        let seen = tokio::spawn(async move {
            let mut packet = vec![0u8; 65535];
            loop {
                let size = reader.read(&mut packet).await.unwrap();
                let data = &packet[..size];
                if size > 28
                    && data[0] == 0x45
                    && data[9] == 17
                    && data[22..24] == [0, 53]
                    && data
                        .windows(7)
                        .any(|part| part.eq_ignore_ascii_case(b"example"))
                {
                    return std::net::Ipv4Addr::new(data[16], data[17], data[18], data[19]);
                }
            }
        });
        // На другом конце никто не отвечает, поэтому любой ответ это утечка.
        assert!(!system_resolves(), "имя узнал сервер мимо туннеля");
        let server = tokio::time::timeout(Duration::from_secs(10), seen)
            .await
            .expect("запрос DNS не пришел в туннель")
            .unwrap();
        println!("запрос в туннеле: {server}");
        assert!(super::super::DEFAULT_TUNNEL_DNS.contains(&server));
        assert!(
            !server_answers(&physical),
            "запрос к физическому DNS не заблокирован"
        );
        assert!(
            own_process_reaches(&physical),
            "клиент должен находить сервер через физическую сеть"
        );

        drop(tunnel);
        assert!(system_resolves(), "после отключения DNS должен работать");
        assert!(server_answers(&physical));
    }
}

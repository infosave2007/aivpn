//! Правила WFP принадлежат приложению и не меняют политики других брандмауэров.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

const SUBLAYER: GUID = GUID::from_u128(0x9e3f1a70_27d1_453c_9183_84061e7b0170);
const FILTER_BASE: u128 = 0x9e3f1a70_27d1_453c_9183_84061e7b0200;
const FILTERS_PER_LAYER: u128 = 1 << 32;
const LAYERS: [GUID; 2] = [
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
];

struct Engine(HANDLE);
impl Engine {
    fn open() -> io::Result<Self> {
        let mut handle = null_mut();
        check(unsafe { FwpmEngineOpen0(null(), 10, null(), null(), &mut handle) })?;
        Ok(Self(handle))
    }
    fn transaction(&self, operation: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        check(unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        let result = operation().and_then(|()| check(unsafe { FwpmTransactionCommit0(self.0) }));
        if result.is_err() {
            unsafe {
                FwpmTransactionAbort0(self.0);
            }
        }
        result
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn delete_filters(engine: &Engine) -> io::Result<()> {
    let mut enumeration = null_mut();
    check(unsafe { FwpmFilterCreateEnumHandle0(engine.0, null(), &mut enumeration) })?;
    let mut owned = Vec::new();
    let result: io::Result<()> = (|| {
        loop {
            let mut entries = null_mut();
            let mut count = 0;
            check(unsafe {
                FwpmFilterEnum0(engine.0, enumeration, 256, &mut entries, &mut count)
            })?;
            if count == 0 {
                if !entries.is_null() {
                    unsafe {
                        FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast());
                    }
                }
                break;
            }
            for pointer in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
                let filter = unsafe { &**pointer };
                let key = filter.subLayerKey;
                if key.data1 == SUBLAYER.data1
                    && key.data2 == SUBLAYER.data2
                    && key.data3 == SUBLAYER.data3
                    && key.data4 == SUBLAYER.data4
                {
                    owned.push(filter.filterKey);
                }
            }
            unsafe {
                FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast());
            }
        }
        Ok(())
    })();
    let destroyed = check(unsafe { FwpmFilterDestroyEnumHandle0(engine.0, enumeration) });
    result?;
    destroyed?;
    for key in owned {
        let code = unsafe { FwpmFilterDeleteByKey0(engine.0, &key) };
        if code != FWP_E_FILTER_NOT_FOUND as u32 {
            check(code)?;
        }
    }
    Ok(())
}

pub(super) fn allow_transport_peer(peer: SocketAddr) -> io::Result<()> {
    let engine = Engine::open()?;
    let mut ip = FWPM_FILTER_CONDITION0::default();
    ip.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    ip.matchType = FWP_MATCH_EQUAL;
    let mut address6 = FWP_BYTE_ARRAY16::default();
    let layer = match peer.ip() {
        IpAddr::V4(address) => {
            ip.conditionValue.r#type = FWP_UINT32;
            ip.conditionValue.Anonymous.uint32 = u32::from(address);
            LAYERS[0]
        }
        IpAddr::V6(address) => {
            address6.byteArray16 = address.octets();
            ip.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
            ip.conditionValue.Anonymous.byteArray16 = &mut address6;
            LAYERS[1]
        }
    };
    let mut port = FWPM_FILTER_CONDITION0::default();
    port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    port.matchType = FWP_MATCH_EQUAL;
    port.conditionValue.r#type = FWP_UINT16;
    port.conditionValue.Anonymous.uint16 = peer.port();
    let mut conditions = [ip, port];
    let digest = blake3::hash(format!("aivpn-transport:{peer}").as_bytes());
    let key = u128::from_le_bytes(digest.as_bytes()[..16].try_into().unwrap());
    let mut filter = FWPM_FILTER0::default();
    filter.filterKey = GUID::from_u128(key);
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.layerKey = layer;
    filter.subLayerKey = SUBLAYER;
    let mut weight = 25u64;
    filter.weight.r#type = FWP_UINT64;
    filter.weight.Anonymous.uint64 = &mut weight;
    filter.action.r#type = FWP_ACTION_PERMIT;
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = conditions.as_mut_ptr();
    let mut name: Vec<u16> = "AIVPN transport".encode_utf16().chain(Some(0)).collect();
    filter.displayData.name = name.as_mut_ptr();
    let code = unsafe { FwpmFilterAdd0(engine.0, &filter, null_mut(), null_mut()) };
    if code == FWP_E_ALREADY_EXISTS as u32 || code == FWP_E_SUBLAYER_NOT_FOUND as u32 {
        Ok(())
    } else {
        check(code)
    }
}

pub(super) fn activate(interface: &str, server: &str) -> io::Result<()> {
    restore_previous_backend()?;
    let server: IpAddr = server
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid VPN server address"))?;
    let alias: Vec<u16> = interface.encode_utf16().chain(Some(0)).collect();
    let mut luid = NET_LUID_LH::default();
    check(unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) })?;
    let mut luid_value = unsafe { luid.Value };
    let leases = dhcp_lease_peers(luid_value)?;
    let engine = Engine::open()?;
    engine.transaction(|| {
        let mut name: Vec<u16> = "AIVPN kill-switch".encode_utf16().chain(Some(0)).collect();
        let mut sublayer = FWPM_SUBLAYER0::default();
        sublayer.subLayerKey = SUBLAYER;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.weight = u16::MAX;
        let result = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, null_mut()) };
        if result != FWP_E_ALREADY_EXISTS as u32 {
            check(result)?;
        }
        delete_filters(&engine)?;
        for (layer_index, layer) in LAYERS.iter().enumerate() {
            let mut add = |slot: u32,
                           weight: u64,
                           action,
                           conditions: &mut [FWPM_FILTER_CONDITION0]|
             -> io::Result<()> {
                let mut weight = weight;
                let mut filter = FWPM_FILTER0::default();
                filter.filterKey = GUID::from_u128(
                    FILTER_BASE + layer_index as u128 * FILTERS_PER_LAYER + u128::from(slot),
                );
                filter.displayData.name = name.as_mut_ptr();
                filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                filter.layerKey = *layer;
                filter.subLayerKey = SUBLAYER;
                filter.weight.r#type = FWP_UINT64;
                filter.weight.Anonymous.uint64 = &mut weight;
                filter.action.r#type = action;
                filter.numFilterConditions = conditions.len() as u32;
                filter.filterCondition = conditions.as_mut_ptr();
                check(unsafe { FwpmFilterAdd0(engine.0, &filter, null_mut(), null_mut()) })
            };
            // Исключения имеют больший вес внутри собственного sublayer.
            // Остальные брандмауэры сохраняют право заблокировать пакет.
            let mut vpn = FWPM_FILTER_CONDITION0::default();
            vpn.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            vpn.matchType = FWP_MATCH_EQUAL;
            vpn.conditionValue.r#type = FWP_UINT64;
            vpn.conditionValue.Anonymous.uint64 = &mut luid_value;
            add(0, 30, FWP_ACTION_PERMIT, &mut [vpn])?;
            let mut loopback = FWPM_FILTER_CONDITION0::default();
            loopback.fieldKey = FWPM_CONDITION_FLAGS;
            loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
            loopback.conditionValue.r#type = FWP_UINT32;
            loopback.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            add(1, 20, FWP_ACTION_PERMIT, &mut [loopback])?;
            let mut remote = FWPM_FILTER_CONDITION0::default();
            remote.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            remote.matchType = FWP_MATCH_EQUAL;
            let mut address6 = FWP_BYTE_ARRAY16::default();
            let matching_family = match server {
                IpAddr::V4(address) if layer_index == 0 => {
                    remote.conditionValue.r#type = FWP_UINT32;
                    remote.conditionValue.Anonymous.uint32 = u32::from(address);
                    true
                }
                IpAddr::V6(address) if layer_index == 1 => {
                    address6.byteArray16 = address.octets();
                    remote.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                    remote.conditionValue.Anonymous.byteArray16 = &mut address6;
                    true
                }
                _ => false,
            };
            if matching_family {
                add(2, 10, FWP_ACTION_PERMIT, &mut [remote])?;
            }
            add(3, 1, FWP_ACTION_BLOCK, &mut [])?;
            let mut protocol = FWPM_FILTER_CONDITION0::default();
            protocol.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            protocol.matchType = FWP_MATCH_EQUAL;
            protocol.conditionValue.r#type = FWP_UINT8;
            protocol.conditionValue.Anonymous.uint8 = 17;
            let mut local_port = FWPM_FILTER_CONDITION0::default();
            local_port.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            local_port.matchType = FWP_MATCH_EQUAL;
            local_port.conditionValue.r#type = FWP_UINT16;
            local_port.conditionValue.Anonymous.uint16 = if layer_index == 0 { 68 } else { 546 };
            let mut remote_port = local_port;
            remote_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            remote_port.conditionValue.Anonymous.uint16 = if layer_index == 0 { 67 } else { 547 };
            // Первичное получение адреса остается доступным в локальной сети.
            let mut physical = vpn;
            physical.matchType = FWP_MATCH_NOT_EQUAL;
            if layer_index == 0 {
                remote.conditionValue.r#type = FWP_UINT32;
                remote.conditionValue.Anonymous.uint32 = u32::from(Ipv4Addr::BROADCAST);
            } else {
                address6.byteArray16 = "ff02::1:2".parse::<Ipv6Addr>().unwrap().octets();
                remote.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                remote.conditionValue.Anonymous.byteArray16 = &mut address6;
            }
            add(
                4,
                15,
                FWP_ACTION_PERMIT,
                &mut [protocol, local_port, remote_port, remote, physical],
            )?;
            if layer_index == 1 {
                let mut range = FWP_V6_ADDR_AND_MASK {
                    addr: "fe80::".parse::<Ipv6Addr>().unwrap().octets(),
                    prefixLength: 10,
                };
                remote.conditionValue.r#type = FWP_V6_ADDR_MASK;
                remote.conditionValue.Anonymous.v6AddrMask = &mut range;
                add(
                    7,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut [protocol, local_port, remote_port, remote, physical],
                )?;
            }
            // Продление аренды разрешено только ее DHCP-серверу на ее интерфейсе.
            for (index, &(lease_luid, address)) in leases.iter().enumerate() {
                let mut lease_luid = lease_luid;
                match address {
                    IpAddr::V4(address) if layer_index == 0 => {
                        remote.conditionValue.r#type = FWP_UINT32;
                        remote.conditionValue.Anonymous.uint32 = u32::from(address);
                    }
                    IpAddr::V6(address) if layer_index == 1 => {
                        address6.byteArray16 = address.octets();
                        remote.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                        remote.conditionValue.Anonymous.byteArray16 = &mut address6;
                    }
                    _ => continue,
                }
                physical.matchType = FWP_MATCH_EQUAL;
                physical.conditionValue.Anonymous.uint64 = &mut lease_luid;
                add(
                    8 + index as u32,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut [protocol, local_port, remote_port, remote, physical],
                )?;
            }
            if layer_index == 1 {
                // NDP нужен для доступности физического IPv6-шлюза.
                protocol.conditionValue.Anonymous.uint8 = 58;
                for (slot, prefix, length) in [(5, "fe80::", 10), (6, "ff02::", 16)] {
                    let mut range = FWP_V6_ADDR_AND_MASK::default();
                    range.addr = prefix
                        .parse::<std::net::Ipv6Addr>()
                        .expect("constant IPv6 prefix")
                        .octets();
                    range.prefixLength = length;
                    let mut destination = FWPM_FILTER_CONDITION0::default();
                    destination.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    destination.matchType = FWP_MATCH_EQUAL;
                    destination.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    destination.conditionValue.Anonymous.v6AddrMask = &mut range;
                    add(slot, 15, FWP_ACTION_PERMIT, &mut [protocol, destination])?;
                }
            }
        }
        Ok(())
    })
}

fn dhcp_lease_peers(vpn_luid: u64) -> io::Result<Vec<(u64, IpAddr)>> {
    let mut size = 15_000u32;
    for _ in 0..3 {
        if size > 1024 * 1024 {
            return Err(io::Error::other("Adapter address list is too large"));
        }
        // Тип массива обеспечивает выравнивание и время жизни всех указателей API.
        let count = (size as usize).div_ceil(std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>());
        let mut buffer = vec![IP_ADAPTER_ADDRESSES_LH::default(); count];
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                0,
                null(),
                buffer.as_mut_ptr(),
                &mut size,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if code == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        check(code)?;
        let mut peers = Vec::new();
        let mut current = buffer.as_ptr();
        while !current.is_null() {
            let adapter = unsafe { &*current };
            let luid = unsafe { adapter.Luid.Value };
            if luid != vpn_luid {
                for address in [adapter.Dhcpv4Server, adapter.Dhcpv6Server] {
                    // SOCKET_ADDRESS принадлежит этому же буферу GetAdaptersAddresses.
                    if let Some(ip) = unsafe { socket_ip(address) } {
                        if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback() {
                            peers.push((luid, ip));
                        }
                    }
                }
            }
            current = adapter.Next;
        }
        peers.sort_unstable();
        peers.dedup();
        return Ok(peers);
    }
    Err(io::Error::other("Adapter address list kept changing"))
}

// Вызывающий владеет буфером Windows API, содержащим адрес указанной длины.
unsafe fn socket_ip(address: SOCKET_ADDRESS) -> Option<IpAddr> {
    if address.lpSockaddr.is_null() || address.iSockaddrLength < 2 {
        return None;
    }
    match (*address.lpSockaddr).sa_family {
        AF_INET if address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>() => {
            let address = &*address.lpSockaddr.cast::<SOCKADDR_IN>();
            Some(Ipv4Addr::from(address.sin_addr.S_un.S_addr.to_ne_bytes()).into())
        }
        AF_INET6 if address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN6>() => {
            let address = &*address.lpSockaddr.cast::<SOCKADDR_IN6>();
            Some(Ipv6Addr::from(address.sin6_addr.u.Byte).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_addresses_preserve_network_bytes_and_reject_short_buffers() {
        let mut v4 = SOCKADDR_IN::default();
        v4.sin_family = AF_INET;
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 19]);
        let mut address = SOCKET_ADDRESS {
            lpSockaddr: (&mut v4 as *mut SOCKADDR_IN).cast(),
            iSockaddrLength: std::mem::size_of_val(&v4) as i32,
        };
        assert_eq!(
            unsafe { socket_ip(address) },
            Some("192.0.2.19".parse().unwrap())
        );
        address.iSockaddrLength -= 1;
        assert_eq!(unsafe { socket_ip(address) }, None);
        let mut v6 = SOCKADDR_IN6::default();
        v6.sin6_family = AF_INET6;
        v6.sin6_addr.u.Byte = "2001:db8::19".parse::<Ipv6Addr>().unwrap().octets();
        address.lpSockaddr = (&mut v6 as *mut SOCKADDR_IN6).cast();
        address.iSockaddrLength = std::mem::size_of_val(&v6) as i32;
        assert_eq!(
            unsafe { socket_ip(address) },
            Some("2001:db8::19".parse().unwrap())
        );
        address.iSockaddrLength = 2;
        assert_eq!(unsafe { socket_ip(address) }, None);
        assert_eq!(unsafe { socket_ip(SOCKET_ADDRESS::default()) }, None);
    }

    #[test]
    fn windows_reports_scoped_dhcp_lease_peers() {
        let peers = dhcp_lease_peers(u64::MAX).unwrap();
        for (luid, ip) in &peers {
            assert_ne!(*luid, u64::MAX);
            assert!(!ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback());
        }
        for (luid, _) in peers {
            assert!(dhcp_lease_peers(luid)
                .unwrap()
                .iter()
                .all(|(owner, _)| *owner != luid));
        }
    }
}

pub(super) fn clear() -> io::Result<()> {
    restore_previous_backend()?;
    let engine = Engine::open()?;
    engine.transaction(|| {
        delete_filters(&engine)?;
        let code = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER) };
        if code != FWP_E_SUBLAYER_NOT_FOUND as u32 {
            check(code)?;
        }
        Ok(())
    })
}

/// Старые выпуски меняли currentprofile через netsh. Восстанавливаем только
/// сохраненную ими политику; при повреждении файла ничего не угадываем.
fn restore_previous_backend() -> io::Result<()> {
    use crate::windows_command::without_console;
    let path = std::path::PathBuf::from(
        std::env::var_os("SYSTEMROOT").ok_or_else(|| io::Error::other("SYSTEMROOT is missing"))?,
    )
    .join("Temp")
    .join("aivpn_ks_policy.txt");
    let mut file = match open_trusted_policy(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    use std::io::Read;
    let mut saved = String::new();
    (&mut file).take(16 * 1024).read_to_string(&mut saved)?;
    let policy = saved
        .lines()
        .filter_map(|line| {
            let value = line.rsplit(':').next()?.trim().to_ascii_lowercase();
            matches!(
                value.as_str(),
                "blockinbound,allowoutbound"
                    | "blockinbound,blockoutbound"
                    | "allowinbound,allowoutbound"
                    | "allowinbound,blockoutbound"
                    | "blockinboundalways,allowoutbound"
                    | "blockinboundalways,blockoutbound"
            )
            .then_some(value)
        })
        .next()
        .ok_or_else(|| io::Error::other("Invalid saved firewall policy"))?;
    let status = without_console("netsh")
        .args([
            "advfirewall",
            "set",
            "currentprofile",
            "firewallpolicy",
            &policy,
        ])
        .status()?;
    if !status.success() {
        return Err(io::Error::other("Cannot restore previous firewall policy"));
    }
    let status = without_console("powershell").args(["-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference='Stop'; Get-NetFirewallRule -Name AIVPN_KS_ALLOW_VPN,AIVPN_KS_ALLOW_SERVER,AIVPN_KS_ALLOW_LOCAL -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop"
    ]).status()?;
    if !status.success() {
        return Err(io::Error::other("Cannot remove previous firewall rules"));
    }
    drop(file);
    std::fs::remove_file(path)
}

// Файл старого backend находится в общем Temp. Проверяем владельца и ACL
// открытого дескриптора и запрещаем конкурентную замену до восстановления.
fn open_trusted_policy(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Untrusted saved firewall policy",
        )
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() > 16 * 1024
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(denied());
    }
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    check(unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    })?;
    let trusted = |sid: PSID| unsafe {
        !sid.is_null()
            && (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0)
    };
    let result = (|| {
        if !trusted(owner) || dacl.is_null() {
            return Err(denied());
        }
        for index in 0..unsafe { (*dacl).AceCount } {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, u32::from(index), &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                continue;
            }
            if header.AceType == 1 {
                continue;
            } // ACCESS_DENIED_ACE_TYPE
            if header.AceType != 0 {
                return Err(denied());
            } // Не угадываем смысл условных ACE.
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            let writes = FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | 0x40000000
                | 0x10000000;
            let sid = std::ptr::addr_of!(allowed.SidStart).cast_mut().cast();
            if allowed.Mask & writes != 0 && !trusted(sid) {
                return Err(denied());
            }
        }
        Ok(())
    })();
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(descriptor);
    }
    result?;
    Ok(file)
}

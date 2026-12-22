//! Маршруты macOS на физических интерфейсах живут дольше utun и процесса VPN.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const LOCK: &str = "/var/run/aivpn-macos-routes.lock";
const STATE: &str = "/var/run/aivpn-macos-routes.json";
const MAX_STATE: u64 = 4 * 1024 * 1024;
const MAX_ROUTES: usize = 8192;
const OWNER_FLAGS: i32 = libc::RTF_STATIC | libc::RTF_PROTO1 | libc::RTF_PROTO2;
const HOST: i32 = libc::RTF_HOST;
const DEST: usize = libc::RTAX_DST as usize;
const GATEWAY: usize = libc::RTAX_GATEWAY as usize;
const MASK: usize = libc::RTAX_NETMASK as usize;
const IFACE: usize = libc::RTAX_IFP as usize;
const SOURCE: usize = libc::RTAX_IFA as usize;
const HEADER: usize = size_of::<libc::rt_msghdr>();
const RECEIVE_BUFFER: libc::c_int = 256 * 1024;
const CLEANUP_PATIENCE: Duration = Duration::from_secs(10);
type Addresses = [Vec<u8>; 8];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prefix {
    address: IpAddr,
    bits: u8,
}

impl Prefix {
    fn new(address: IpAddr, bits: u8) -> io::Result<Self> {
        let address = match address {
            IpAddr::V4(ip) if bits <= 32 => IpAddr::V4(
                (u32::from(ip) & u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0)).into(),
            ),
            IpAddr::V6(ip) if bits <= 128 => IpAddr::V6(
                (u128::from(ip) & u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0)).into(),
            ),
            _ => return Err(io::Error::other("Некорректная длина маски маршрута")),
        };
        Ok(Self { address, bits })
    }

    fn width(&self) -> u8 {
        if self.address.is_ipv4() {
            32
        } else {
            128
        }
    }

    fn mask(&self) -> Vec<u8> {
        let mut bytes = socket_address(self.address);
        let offset = if self.address.is_ipv4() { 4 } else { 8 };
        for bit in 0..self.width() {
            let at = offset + usize::from(bit / 8);
            if bit < self.bits {
                bytes[at] |= 1 << (7 - bit % 8);
            } else {
                bytes[at] &= !(1 << (7 - bit % 8));
            }
        }
        bytes
    }

    fn parse(value: &str) -> io::Result<Self> {
        let (address, bits) = value
            .split_once('/')
            .ok_or_else(|| io::Error::other("В маршруте нет длины префикса"))?;
        Self::new(
            address.parse().map_err(io::Error::other)?,
            bits.parse().map_err(io::Error::other)?,
        )
    }
}

fn socket_address(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(ip) => {
            let mut addr = vec![0; 16];
            addr[..2].copy_from_slice(&[16, libc::AF_INET as u8]);
            addr[4..8].copy_from_slice(&ip.octets());
            addr
        }
        IpAddr::V6(ip) => {
            let mut addr = vec![0; 28];
            addr[..2].copy_from_slice(&[28, libc::AF_INET6 as u8]);
            addr[8..24].copy_from_slice(&ip.octets());
            addr
        }
    }
}

fn address_key(bytes: &[u8]) -> Option<&[u8]> {
    match i32::from(*bytes.get(1)?) {
        libc::AF_INET => bytes.get(4..8),
        libc::AF_INET6 => bytes.get(8..24),
        libc::AF_LINK => bytes.get(2..4),
        _ => None,
    }
}

fn interface_address(index: u16) -> Vec<u8> {
    let mut addr = vec![0; 20];
    addr[..2].copy_from_slice(&[20, libc::AF_LINK as u8]);
    addr[2..4].copy_from_slice(&index.to_ne_bytes());
    addr
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PathInfo {
    gateway: Vec<u8>,
    source: Vec<u8>,
    index: u16,
    routed: bool,
    #[serde(default)]
    reject: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Route {
    prefix: Prefix,
    path: PathInfo,
}

struct Answer {
    header: libc::rt_msghdr,
    addresses: Addresses,
}

fn padded(len: usize) -> usize {
    len.max(1).next_multiple_of(4)
}

struct RoutingSocket {
    fd: File,
    sequence: i32,
}

impl RoutingSocket {
    fn open() -> io::Result<Self> {
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { File::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let timeout = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size_of_val(&timeout) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // Удаление utun порождает всплеск сообщений. Больший буфер уменьшает
        // риск потерять в нем ответ ядра; ошибка здесь не мешает работе.
        let size = RECEIVE_BUFFER;
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const size).cast(),
                size_of_val(&size) as _,
            )
        };
        Ok(Self { fd, sequence: 0 })
    }

    /// Сокет получает все сообщения маршрутизации системы. Непрочитанные
    /// сообщения заполняют буфер, и ответ на следующий запрос в него уже не
    /// помещается, поэтому перед запросом накопленное отбрасывается.
    fn discard_pending(&mut self) {
        let mut scratch = [0u8; 2048];
        while unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                scratch.as_mut_ptr().cast(),
                scratch.len(),
                libc::MSG_DONTWAIT,
            )
        } > 0
        {}
    }

    fn request(
        &mut self,
        kind: i32,
        prefix: &Prefix,
        path: Option<&PathInfo>,
        exact: bool,
    ) -> io::Result<Answer> {
        self.discard_pending();
        self.sequence = self.sequence.wrapping_add(1);
        let mut req: Addresses = Default::default();
        req[DEST] = socket_address(prefix.address);
        let is_host = prefix.bits == prefix.width();
        if exact && !is_host {
            req[MASK] = prefix.mask();
        }
        let mut flags = if is_host && exact { HOST } else { 0 };
        if let Some(path) = path {
            flags |= libc::RTF_UP | OWNER_FLAGS;
            if path.routed {
                flags |= libc::RTF_GATEWAY;
            }
            if path.reject {
                flags |= libc::RTF_REJECT;
            }
            req[GATEWAY] = path.gateway.clone();
            // Отказ задается как route add ::/1 ::1 -reject: только шлюзом.
            if kind == libc::RTM_ADD && !path.reject {
                req[IFACE] = interface_address(path.index);
                req[SOURCE] = path.source.clone();
            }
        } else {
            // Запрос RTM_GET просит ядро вернуть индекс и адрес интерфейса.
            req[IFACE] = interface_address(0);
        }

        let mut message = vec![0u8; HEADER];
        let mut addrs = 0;
        for (index, addr) in req.iter().enumerate().filter(|(_, addr)| !addr.is_empty()) {
            addrs |= 1 << index;
            message.extend_from_slice(addr);
            message.resize(message.len() + padded(addr.len()) - addr.len(), 0);
        }
        let header = message.as_mut_ptr().cast::<libc::rt_msghdr>();
        // Заполняем поля по отдельности, чтобы не копировать неинициализированный padding.
        unsafe {
            (&raw mut (*header).rtm_msglen).write_unaligned(message.len() as u16);
            (&raw mut (*header).rtm_version).write_unaligned(libc::RTM_VERSION as u8);
            (&raw mut (*header).rtm_type).write_unaligned(kind as u8);
            (&raw mut (*header).rtm_flags).write_unaligned(flags);
            (&raw mut (*header).rtm_addrs).write_unaligned(addrs);
            (&raw mut (*header).rtm_seq).write_unaligned(self.sequence);
        }
        self.fd.write_all(&message)?;

        let start = Instant::now();
        let mut response = [0u8; 2048];
        while start.elapsed() < Duration::from_secs(2) {
            let len = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    response.as_mut_ptr().cast(),
                    response.len(),
                )
            };
            if len < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if (len as usize) < HEADER {
                continue;
            }
            let header = unsafe { response.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
            if header.rtm_version != libc::RTM_VERSION as u8
                || header.rtm_pid != std::process::id() as libc::pid_t
                || header.rtm_seq != self.sequence
                || header.rtm_type != kind as u8
            {
                continue;
            }
            if header.rtm_errno != 0 {
                return Err(io::Error::from_raw_os_error(header.rtm_errno));
            }
            let end = usize::from(header.rtm_msglen);
            let mut remaining = response
                .get(HEADER..end)
                .filter(|_| end <= len as usize)
                .ok_or_else(|| io::Error::other("Некорректный ответ сокета маршрутизации"))?;
            let mut addresses: Addresses = Default::default();
            for (index, addr) in addresses.iter_mut().enumerate() {
                if header.rtm_addrs & (1 << index) == 0 {
                    continue;
                }
                let length = usize::from(
                    *remaining
                        .first()
                        .ok_or_else(|| io::Error::other("Нет адреса в ответе ядра"))?,
                );
                let bytes = remaining
                    .get(..padded(length))
                    .ok_or_else(|| io::Error::other("Неполный адрес в ответе ядра"))?;
                addr.extend_from_slice(&bytes[..length]);
                remaining = &remaining[bytes.len()..];
            }
            return Ok(Answer { header, addresses });
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Нет ответа сокета маршрутизации",
        ))
    }

    fn get(&mut self, prefix: &Prefix, exact: bool) -> io::Result<Option<Answer>> {
        match self.request(libc::RTM_GET, prefix, None, exact) {
            Ok(answer) => Ok(Some(answer)),
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remove(&mut self, route: &Route) -> io::Result<()> {
        let Some(answer) = self.get(&route.prefix, true)? else {
            return Ok(());
        };
        if !matches_owned(&answer, route) {
            return Ok(());
        }
        match self.request(libc::RTM_DELETE, &route.prefix, Some(&route.path), true) {
            Ok(_) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn matches_prefix(answer: &Answer, prefix: &Prefix) -> bool {
    let destination = socket_address(prefix.address);
    let offset = if prefix.address.is_ipv4() { 4 } else { 8 };
    let expected_mask = prefix.mask();
    let actual_mask = answer.addresses[MASK]
        .iter()
        .copied()
        .chain(std::iter::repeat(0))
        .skip(offset);
    let host = prefix.bits == prefix.width();
    answer.header.rtm_flags & libc::RTF_IFSCOPE == 0
        && answer.addresses[DEST].get(1) == destination.get(1)
        && address_key(&answer.addresses[DEST]) == address_key(&destination)
        && (answer.header.rtm_flags & HOST != 0) == host
        && (host
            || expected_mask[offset..]
                .iter()
                .copied()
                .eq(actual_mask.take(expected_mask.len() - offset)))
}

fn matches_owned(answer: &Answer, route: &Route) -> bool {
    answer.header.rtm_flags & OWNER_FLAGS == OWNER_FLAGS
        && (answer.header.rtm_flags & libc::RTF_REJECT != 0) == route.path.reject
        && matches_prefix(answer, &route.prefix)
        && answer.header.rtm_index == route.path.index
        && answer.addresses[GATEWAY].get(1) == route.path.gateway.get(1)
        && address_key(&answer.addresses[GATEWAY]).is_some()
        && address_key(&answer.addresses[GATEWAY]) == address_key(&route.path.gateway)
}

pub(crate) fn physical_path(ip: IpAddr, default: bool) -> io::Result<PathInfo> {
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = Prefix::new(ip, if default { 0 } else { width })?;
    let answer = RoutingSocket::open()?
        .get(&prefix, default)?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "Нет физического маршрута",
            )
        })?;
    if default && !matches_prefix(&answer, &prefix) {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "Нет физического маршрута по умолчанию",
        ));
    }
    let index = answer.header.rtm_index;
    let routed = answer.header.rtm_flags & libc::RTF_GATEWAY != 0;
    let source = answer.addresses[SOURCE].clone();
    if index == 0 || source.get(1) != Some(&socket_address(ip)[1]) {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "Нет адреса физического интерфейса",
        ));
    }
    let gateway = if routed {
        answer.addresses[GATEWAY].clone()
    } else {
        interface_address(index)
    };
    if address_key(&gateway).is_none() {
        return Err(io::Error::other("Некорректный шлюз физического маршрута"));
    }
    Ok(PathInfo {
        gateway,
        source,
        index,
        routed,
        reject: false,
    })
}

impl PathInfo {
    pub(crate) fn same_egress(&self, other: &Self) -> bool {
        self.index == other.index
            && self.routed == other.routed
            && self.gateway.get(1) == other.gateway.get(1)
            && address_key(&self.gateway) == address_key(&other.gateway)
    }

    pub(crate) fn same_source(&self, other: &Self) -> bool {
        self.source.get(1) == other.source.get(1)
            && address_key(&self.source) == address_key(&other.source)
    }

    pub(crate) fn source_exists(&self) -> bool {
        let mut list = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return true;
        }
        let mut cursor = list;
        let mut found = false;
        while !cursor.is_null() {
            let item = unsafe { &*cursor };
            if !item.ifa_addr.is_null()
                && unsafe { libc::if_nametoindex(item.ifa_name) } == u32::from(self.index)
            {
                let length = usize::from(unsafe { (*item.ifa_addr).sa_len });
                let raw = unsafe { std::slice::from_raw_parts(item.ifa_addr.cast::<u8>(), length) };
                if raw.get(1) == self.source.get(1)
                    && address_key(raw).is_some()
                    && address_key(raw) == address_key(&self.source)
                {
                    found = true;
                    break;
                }
            }
            cursor = item.ifa_next;
        }
        unsafe { libc::freeifaddrs(list) };
        found
    }

    pub(crate) fn tunnel(name: &str) -> io::Result<Self> {
        let name = std::ffi::CString::new(name)?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        let index = u16::try_from(index)
            .ok()
            .filter(|index| *index != 0)
            .ok_or_else(|| io::Error::other("Не найден интерфейс utun"))?;
        Ok(Self {
            gateway: interface_address(index),
            source: Vec::new(),
            index,
            routed: false,
            reject: false,
        })
    }

    /// Блокирует IPv6, когда сервер не выдал адрес этого семейства.
    /// Ядро macOS отклоняет IPv6-маршрут через utun без IPv6-адреса
    /// (ENETUNREACH), поэтому маршрут ведет на ::1 с флагом RTF_REJECT:
    /// соединения сразу получают ошибку, а не уходят мимо туннеля.
    pub(crate) fn ipv6_reject() -> io::Result<Self> {
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        let index = u16::try_from(index)
            .ok()
            .filter(|index| *index != 0)
            .ok_or_else(|| io::Error::other("Не найден интерфейс lo0"))?;
        Ok(Self {
            gateway: socket_address(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            source: Vec::new(),
            index,
            routed: true,
            reject: true,
        })
    }
}

/// Строка протокола: список маршрутов или настройка DNS туннеля.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Request {
    Routes(Vec<Route>),
    Dns(crate::macos_dns::Settings),
}

pub(crate) struct RouteGuard {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl RouteGuard {
    pub(crate) fn start() -> io::Result<Self> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("__macos-route-guard")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut guard = Self {
            child,
            input,
            output,
        };
        guard.ack()?;
        Ok(guard)
    }

    fn ack(&mut self) -> io::Result<()> {
        let mut reply = String::new();
        if self.output.read_line(&mut reply)? == 0 {
            return Err(io::Error::other("Процесс управления маршрутами завершился"));
        }
        if reply.trim_end() == "ok" {
            Ok(())
        } else {
            Err(io::Error::other(reply.trim_end().to_owned()))
        }
    }

    pub(crate) fn add(&mut self, routes: Vec<(&str, PathInfo)>) -> io::Result<()> {
        let routes: Vec<Route> = routes
            .into_iter()
            .map(|(prefix, path)| {
                Ok(Route {
                    prefix: Prefix::parse(prefix)?,
                    path,
                })
            })
            .collect::<io::Result<_>>()?;
        if routes.is_empty() {
            return Ok(());
        }
        self.send(&Request::Routes(routes))
    }

    /// Настройкой DNS тоже владеет отдельный процесс: он вернет систему в
    /// прежнее состояние и после аварийного завершения клиента.
    pub(crate) fn set_dns(
        &mut self,
        interface: String,
        servers: Vec<std::net::Ipv4Addr>,
    ) -> io::Result<()> {
        self.send(&Request::Dns(crate::macos_dns::Settings {
            interface,
            servers,
        }))
    }

    fn send(&mut self, request: &Request) -> io::Result<()> {
        let mut message = serde_json::to_vec(request).map_err(io::Error::other)?;
        message.push(b'\n');
        self.input.as_mut().unwrap().write_all(&message)?;
        self.ack()
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        drop(self.input.take());
        match self.child.wait() {
            Ok(status) if status.success() => {}
            result => tracing::warn!("Ошибка очистки маршрутов macOS: {result:?}"),
        }
    }
}

fn save(routes: &[Route]) -> io::Result<()> {
    let data = serde_json::to_vec(routes).map_err(io::Error::other)?;
    if data.len() as u64 > MAX_STATE
        || !crate::secure_write::write_status_best_effort(Path::new(STATE), &data)
    {
        return Err(io::Error::other(
            "Не удалось сохранить список маршрутов macOS",
        ));
    }
    Ok(())
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn cleanup(socket: &mut RoutingSocket, routes: &mut Vec<Route>) -> io::Result<()> {
    // Когда клиент погибает, ядро удаляет utun и рассылает сотни сообщений
    // об удаленных маршрутах. Ответ на запрос может потеряться в этом потоке,
    // поэтому проход повторяется, пока поток не утихнет.
    let deadline = Instant::now() + CLEANUP_PATIENCE;
    loop {
        match cleanup_pass(socket, routes) {
            Err(error) if transient(&error) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            result => return result,
        }
    }
}

fn cleanup_pass(socket: &mut RoutingSocket, routes: &mut Vec<Route>) -> io::Result<()> {
    let mut failure = None;
    routes.retain(|route| {
        if failure.as_ref().is_some_and(transient) {
            return true;
        }
        match socket.remove(route) {
            Ok(()) => false,
            Err(error) => {
                failure = Some(error);
                true
            }
        }
    });
    save(routes)?;
    failure.map_or(Ok(()), Err)
}

fn update(
    socket: &mut RoutingSocket,
    active: &mut Vec<Route>,
    requested: Vec<Route>,
) -> io::Result<()> {
    let mut pending = Vec::new();
    for route in requested {
        if pending.iter().any(|existing| existing == &route) {
            continue;
        }
        if active.contains(&route) {
            if let Some(current) = socket.get(&route.prefix, true)? {
                if matches_owned(&current, &route) || same_path(&current, &route) {
                    continue;
                }
            }
            socket.request(libc::RTM_ADD, &route.prefix, Some(&route.path), true)?;
            continue;
        }
        if active
            .iter()
            .chain(&pending)
            .any(|existing| existing.prefix == route.prefix)
        {
            return Err(io::Error::other(format!(
                "Конфликт настроек маршрута {}/{}",
                route.prefix.address, route.prefix.bits
            )));
        }
        pending.push(route);
    }
    if active.len() + pending.len() > MAX_ROUTES {
        return Err(io::Error::other("Превышено количество маршрутов macOS"));
    }
    let start = active.len();
    active.extend(pending);
    // В журнал попадают и еще не установленные записи. При восстановлении
    // совпадение проверяется по префиксу, шлюзу, интерфейсу и флагам.
    if let Err(error) = save(active) {
        active.truncate(start);
        return Err(error);
    }
    for i in start..active.len() {
        let route = &active[i];
        if let Err(error) = socket.request(libc::RTM_ADD, &route.prefix, Some(&route.path), true) {
            if error.raw_os_error() == Some(libc::EEXIST) {
                let current = socket.get(&route.prefix, true)?;
                // Уже существует точный маршрут к тому же шлюзу по тому же
                // интерфейсу. Используем его как есть и оставляем владельцу.
                if current
                    .is_some_and(|entry| same_path(&entry, route) && !matches_owned(&entry, route))
                {
                    continue;
                }
            }
            return Err(io::Error::other(format!(
                "Маршрут {}/{}: {error}",
                route.prefix.address, route.prefix.bits
            )));
        }
    }
    Ok(())
}

fn same_path(answer: &Answer, route: &Route) -> bool {
    matches_prefix(answer, &route.prefix)
        && (answer.header.rtm_flags & libc::RTF_REJECT != 0) == route.path.reject
        && answer.header.rtm_index == route.path.index
        && (answer.header.rtm_flags & libc::RTF_GATEWAY != 0) == route.path.routed
        && (!route.path.routed
            || (answer.addresses[GATEWAY].get(1) == route.path.gateway.get(1)
                && address_key(&answer.addresses[GATEWAY]) == address_key(&route.path.gateway)))
        && (route.path.source.is_empty()
            || address_key(&answer.addresses[SOURCE]) == address_key(&route.path.source))
}

pub(crate) fn run_guard() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Маршруты macOS требуют прав администратора",
        ));
    }
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(LOCK)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "Некорректный файл блокировки маршрутов macOS",
        ));
    }
    let started = Instant::now();
    loop {
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock || started.elapsed() > Duration::from_secs(4) {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut socket = RoutingSocket::open()?;
    let mut routes: Vec<Route> =
        match crate::secure_write::read_state_file(Path::new(STATE), MAX_STATE) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
    cleanup(&mut socket, &mut routes)?;
    // Правила прошлого запуска остаются только после SIGKILL этого процесса.
    crate::macos_dns::clear_stale();
    let mut dns = None;

    let mut output = io::stdout().lock();
    let serve = (|| {
        writeln!(output, "ok")?;
        output.flush()?;
        for line in io::stdin().lock().lines() {
            let result = match serde_json::from_str(&line?).map_err(io::Error::other)? {
                Request::Routes(requested) => update(&mut socket, &mut routes, requested),
                Request::Dns(settings) => {
                    drop(dns.take());
                    crate::macos_dns::TunnelDns::apply(&settings).map(|active| dns = active)
                }
            };
            match result {
                Ok(()) => writeln!(output, "ok")?,
                Err(error) => {
                    // После ошибки установки клиент завершает попытку, а
                    // журнал остается у этого процесса до закрытия канала.
                    writeln!(output, "{error}")?;
                }
            }
            output.flush()?;
        }
        Ok::<(), io::Error>(())
    })();
    drop(dns);
    cleanup(&mut socket, &mut routes).and(serve)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan_route() -> (Route, Answer) {
        let prefix = Prefix::parse("198.51.100.27/24").unwrap();
        let path = PathInfo {
            gateway: socket_address("192.0.2.1".parse().unwrap()),
            source: socket_address("192.0.2.55".parse().unwrap()),
            index: 4,
            routed: true,
            reject: false,
        };
        let mut addresses: Addresses = Default::default();
        addresses[DEST] = socket_address(prefix.address);
        addresses[MASK] = prefix.mask();
        addresses[MASK].truncate(7);
        addresses[GATEWAY] = path.gateway.clone();
        addresses[SOURCE] = path.source.clone();
        let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
        header.rtm_flags = OWNER_FLAGS | libc::RTF_GATEWAY;
        header.rtm_index = path.index;
        (Route { prefix, path }, Answer { header, addresses })
    }

    #[test]
    fn exact_kernel_route_is_owned_even_after_its_source_disappears() {
        let (route, mut answer) = lan_route();
        assert_eq!(route.prefix.address.to_string(), "198.51.100.0");
        assert!(matches_owned(&answer, &route));
        answer.addresses[SOURCE].clear();
        assert!(matches_owned(&answer, &route));
        assert!(!same_path(&answer, &route));
    }

    #[test]
    fn ipv6_reject_route_is_claimed_only_with_its_reject_flag() {
        let path = PathInfo::ipv6_reject().unwrap();
        let route = Route {
            prefix: Prefix::parse("8000::/1").unwrap(),
            path,
        };
        let mut addresses: Addresses = Default::default();
        addresses[DEST] = socket_address(route.prefix.address);
        addresses[MASK] = route.prefix.mask();
        addresses[GATEWAY] = socket_address(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
        header.rtm_flags = OWNER_FLAGS | libc::RTF_GATEWAY | libc::RTF_REJECT;
        header.rtm_index = route.path.index;
        let mut answer = Answer { header, addresses };
        assert!(matches_owned(&answer, &route) && same_path(&answer, &route));

        // Обычный маршрут через ::1 с теми же адресами чужой.
        answer.header.rtm_flags &= !libc::RTF_REJECT;
        assert!(!matches_owned(&answer, &route) && !same_path(&answer, &route));

        // Журнал без поля reject описывает обычный маршрут.
        let old: PathInfo =
            serde_json::from_str(r#"{"gateway":[],"source":[],"index":1,"routed":false}"#).unwrap();
        assert!(!old.reject);
    }

    #[test]
    fn preexisting_or_broader_routes_are_never_claimed() {
        let (route, mut answer) = lan_route();
        answer.header.rtm_flags &= !OWNER_FLAGS;
        assert!(same_path(&answer, &route));
        assert!(!matches_owned(&answer, &route));
        answer.header.rtm_flags |= OWNER_FLAGS;
        answer.addresses[MASK][6] = 0xfe;
        assert!(!matches_owned(&answer, &route));
        assert!(!same_path(&answer, &route));
    }
}

pub mod device;
mod dns_cache;
pub mod socks5;

#[cfg(test)]
mod udp_regression_tests;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::proxy::device::VpnDevice;
use crate::proxy::socks5::{
    build_udp_response, parse_udp_request, Socks5Command, Socks5Session, Socks5UdpTarget,
    TargetAddr, REP_GENERAL_FAILURE, REP_HOST_UNREACHABLE, REP_SUCCESS,
};

use smoltcp::socket::dns;
use smoltcp::wire::DnsQueryType as DnsType;

/// MTU: совпадает с WAN_SAFE_TUN_MTU в tunnel.rs
const PROXY_MTU: usize = 1280;
// 512 KiB TCP windows support higher throughput at VPN-scale RTTs.
const TCP_BUF: usize = 512 * 1024;
const UDP_PACKET_BUF: usize = 128;
const UDP_PAYLOAD_BUF: usize = 65536;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_ASSOCIATE_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Grace period to let an in-flight tunnel→client response finish draining
/// after the client half-closes its write side (a legitimate pattern for
/// some request/response tools: send request, close write, wait for reply).
/// Bounds the wait so a target that never responds/hangs still gets cleaned
/// up instead of leaking indefinitely — same idle-safety concern as the
/// TCP-CONNECT-leak fix above, just on the opposite direction/trigger.
const HALF_CLOSE_DRAIN_GRACE: Duration = Duration::from_secs(30);
/// Bound on the SOCKS5 greeting/auth/request exchange. Without it a client
/// that connects and then goes silent holds a spawned task (and its smoltcp
/// slot pressure) forever — classic slow-loris against the accept loop.
const SOCKS5_NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(10);
/// Max buffered chunks in one connection's client→tunnel inbound queue.
/// The read half stops reading from the client socket beyond this and lets
/// TCP flow control throttle the sender; without a bound a fast local
/// upload into a slow tunnel grows RSS without limit (the reverse direction
/// is already bounded by the 1024-element outbound channel below, and the
/// proxy receive queue in client.rs by PROXY_RX_QUEUE_MAX).
const SOCKS5_INBOUND_QUEUE_MAX: usize = 1024;

static SRC_PORT: AtomicU16 = AtomicU16::new(49152);

pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub vpn_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub dns_servers: Vec<Ipv4Addr>,
}

pub struct ProxyHandle {
    #[cfg(test)]
    listen_addr: SocketAddr,
    network_tx: std::sync::mpsc::SyncSender<UdpStackCommand>,
    pub rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pub wake_tx: std::sync::mpsc::SyncSender<()>,
    /// Accept loop task — aborted when ProxyHandle is dropped, releasing the TcpListener port.
    pub accept_task: tokio::task::JoinHandle<()>,
    /// Per-connection `handle_socks5` tasks. Aborted on drop so an in-flight SOCKS5
    /// connection doesn't keep the smoltcp stack's background thread (and its
    /// command-channel senders) alive across a VPN reconnect.
    conn_tasks: Arc<Mutex<tokio::task::JoinSet<()>>>,
}

impl ProxyHandle {
    pub async fn update_network(
        &self,
        vpn_ip: Ipv4Addr,
        gateway: Ipv4Addr,
        prefix: u8,
    ) -> std::io::Result<()> {
        if prefix > 32 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid proxy prefix",
            ));
        }
        self.conn_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abort_all();
        let (reply, received) = tokio::sync::oneshot::channel();
        self.network_tx
            .try_send(UdpStackCommand::Network {
                vpn_ip,
                gateway,
                prefix,
                reply,
            })
            .map_err(|_| std::io::Error::other("proxy stack unavailable"))?;
        let _ = self.wake_tx.try_send(());
        received
            .await
            .map_err(|_| std::io::Error::other("proxy stack stopped"))
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.accept_task.abort();
        if let Ok(mut set) = self.conn_tasks.lock() {
            set.abort_all();
        }
    }
}

struct CloseOnDrop(Arc<AtomicBool>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

enum TcpOutbound {
    Data(Vec<u8>),
    Eof,
}

struct ManagedConn {
    handle: SocketHandle,
    inbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    outbound_tx: tokio::sync::mpsc::Sender<TcpOutbound>,
    close_flag: Arc<AtomicBool>,
    write_eof: Arc<AtomicBool>,
    read_eof_sent: bool,
    ready_tx: Option<std::sync::mpsc::SyncSender<bool>>,
}

struct NewConn {
    target: IpEndpoint,
    src_port: u16,
    inbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    outbound_tx: tokio::sync::mpsc::Sender<TcpOutbound>,
    close_flag: Arc<AtomicBool>,
    write_eof: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::SyncSender<bool>,
}

struct ManagedUdpAssoc {
    handle: SocketHandle,
    relay_port: u16,
    outbound_tx: mpsc::Sender<UdpRelayResponse>,
    close_flag: Arc<AtomicBool>,
    ready_tx: Option<std::sync::mpsc::SyncSender<bool>>,
    last_seen: Instant,
}

struct NewUdpAssoc {
    relay_port: u16,
    outbound_tx: mpsc::Sender<UdpRelayResponse>,
    close_flag: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::SyncSender<bool>,
}

struct UdpPacketCommand {
    relay_port: u16,
    target: IpEndpoint,
    payload: Vec<u8>,
}

struct UdpRelayResponse {
    remote: IpEndpoint,
    payload: Vec<u8>,
}

struct DnsResolve {
    name: String,
    qtype: DnsType, // A или Aaaa
    reply: std::sync::mpsc::SyncSender<Option<IpAddr>>,
}

struct PendingDns {
    handle: dns::QueryHandle,
    reply: std::sync::mpsc::SyncSender<Option<IpAddr>>,
    started: Instant,
}

enum UdpStackCommand {
    Network {
        vpn_ip: Ipv4Addr,
        gateway: Ipv4Addr,
        prefix: u8,
        reply: tokio::sync::oneshot::Sender<()>,
    },
    CreateAssoc(NewUdpAssoc),
    SendPacket(UdpPacketCommand),
    Resolve(DnsResolve),
}

/// Запустить smoltcp-стек и SOCKS5-слушатель.
pub async fn spawn_proxy(
    config: ProxyConfig,
    tun_to_udp_tx: mpsc::Sender<Vec<u8>>,
) -> std::io::Result<ProxyHandle> {
    validate_dns_servers(&config.dns_servers)?;
    let listener = tokio::net::TcpListener::bind(config.listen_addr).await?;
    #[cfg(test)]
    let listen_addr = listener.local_addr()?;
    let rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let tx_queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let (cmd_tx, cmd_rx) = std::sync::mpsc::sync_channel::<NewConn>(1024);
    let (udp_cmd_tx, udp_cmd_rx) = std::sync::mpsc::sync_channel::<UdpStackCommand>(1024);
    let network_tx = udp_cmd_tx.clone();
    let (wake_tx, wake_rx) = std::sync::mpsc::sync_channel::<()>(1024);

    let vpn_ip = config.vpn_ip;
    let gateway_ip = config.gateway_ip;
    let prefix_len = config.prefix_len;
    let dns_servers = config.dns_servers;
    let rx_clone = Arc::clone(&rx_queue);
    let tx_clone = Arc::clone(&tx_queue);

    std::thread::spawn(move || {
        run_stack(
            rx_clone,
            tx_clone,
            tun_to_udp_tx,
            cmd_rx,
            udp_cmd_rx,
            wake_rx,
            vpn_ip,
            gateway_ip,
            prefix_len,
            dns_servers,
        );
    });

    info!("SOCKS5 proxy listening on {}", config.listen_addr);

    let proxy_ip = config.listen_addr.ip();
    let wake_tx_accept = wake_tx.clone();
    let conn_tasks: Arc<Mutex<tokio::task::JoinSet<()>>> =
        Arc::new(Mutex::new(tokio::task::JoinSet::new()));
    let conn_tasks_accept = Arc::clone(&conn_tasks);
    let accept_task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    debug!("Proxy: connection from {}", peer);
                    let tx = cmd_tx.clone();
                    let udp_tx = udp_cmd_tx.clone();
                    let wtx = wake_tx_accept.clone();
                    let mut set = conn_tasks_accept.lock().unwrap_or_else(|e| e.into_inner());
                    set.spawn(handle_socks5(stream, tx, udp_tx, wtx, proxy_ip));
                    // Opportunistically reap finished tasks so the JoinSet doesn't
                    // grow unbounded over a long-lived proxy session.
                    while set.try_join_next().is_some() {}
                }
                Err(e) => {
                    error!("Proxy accept error: {}", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    Ok(ProxyHandle {
        #[cfg(test)]
        listen_addr,
        network_tx,
        rx_queue,
        wake_tx,
        accept_task,
        conn_tasks,
    })
}

fn smoltcp_now() -> SmolInstant {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    SmolInstant::from_millis(d.as_millis() as i64)
}

fn alloc_src_port() -> u16 {
    let p = SRC_PORT.fetch_add(1, Ordering::Relaxed);
    if p > 65000 {
        SRC_PORT.store(49152, Ordering::Relaxed);
    }
    p
}

#[allow(clippy::too_many_arguments)]
fn run_stack(
    rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    tx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    tun_to_udp_tx: mpsc::Sender<Vec<u8>>,
    cmd_rx: std::sync::mpsc::Receiver<NewConn>,
    udp_cmd_rx: std::sync::mpsc::Receiver<UdpStackCommand>,
    wake_rx: std::sync::mpsc::Receiver<()>,
    vpn_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    prefix_len: u8,
    dns_servers: Vec<Ipv4Addr>,
) {
    let mut device = VpnDevice::new(Arc::clone(&rx_queue), Arc::clone(&tx_queue), PROXY_MTU);

    let cfg = Config::new(HardwareAddress::Ip);
    let mut iface = Interface::new(cfg, &mut device, smoltcp_now());

    let [a, b, c, d] = vpn_ip.octets();
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), prefix_len));
    });

    let [ga, gb, gc, gd] = gateway_ip.octets();
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(ga, gb, gc, gd));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_conns: Vec<ManagedConn> = Vec::new();
    let mut udp_assocs: HashMap<u16, ManagedUdpAssoc> = HashMap::new();

    let dns_servers: Vec<_> = dns_servers
        .into_iter()
        .map(|ip| {
            let [a, b, c, d] = ip.octets();
            IpAddress::v4(a, b, c, d)
        })
        .collect();
    let dns_socket = dns::Socket::new(&dns_servers, Vec::<Option<dns::DnsQuery>>::new());
    let dns_handle = sockets.add(dns_socket);
    let mut pending_dns: Vec<PendingDns> = Vec::new();

    loop {
        // Принимаем новые TCP CONNECT-запросы.
        loop {
            match cmd_rx.try_recv() {
                Ok(nc) => {
                    let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF]);
                    let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF]);
                    let mut socket = TcpSocket::new(rx_buf, tx_buf);
                    socket.set_ack_delay(None);
                    socket.set_nagle_enabled(false);

                    let cx = iface.context();
                    match socket.connect(cx, nc.target, nc.src_port) {
                        Ok(()) => {
                            let handle = sockets.add(socket);
                            tcp_conns.push(ManagedConn {
                                handle,
                                inbound: nc.inbound,
                                outbound_tx: nc.outbound_tx,
                                close_flag: nc.close_flag,
                                write_eof: nc.write_eof,
                                read_eof_sent: false,
                                ready_tx: Some(nc.ready_tx),
                            });
                        }
                        Err(e) => {
                            error!("smoltcp connect error: {}", e);
                            let _ = nc.ready_tx.send(false);
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
            }
        }

        // Принимаем команды UDP ASSOCIATE и пакеты на отправку.
        loop {
            match udp_cmd_rx.try_recv() {
                Ok(UdpStackCommand::Network {
                    vpn_ip,
                    gateway,
                    prefix,
                    reply,
                }) => {
                    for conn in tcp_conns.drain(..) {
                        sockets.remove(conn.handle);
                    }
                    for (_, assoc) in udp_assocs.drain() {
                        sockets.remove(assoc.handle);
                    }
                    let dns_socket = sockets.get_mut::<dns::Socket>(dns_handle);
                    for query in pending_dns.drain(..) {
                        dns_socket.cancel_query(query.handle);
                        let _ = query.reply.send(None);
                    }
                    iface.update_ip_addrs(|ips| {
                        ips.clear();
                        let _ = ips.push(IpCidr::new(
                            IpAddress::Ipv4(Ipv4Address(vpn_ip.octets())),
                            prefix,
                        ));
                    });
                    let _ = iface
                        .routes_mut()
                        .add_default_ipv4_route(Ipv4Address(gateway.octets()));
                    rx_queue.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    tx_queue.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    let _ = reply.send(());
                }
                Ok(UdpStackCommand::CreateAssoc(nc)) => {
                    if udp_assocs.contains_key(&nc.relay_port) {
                        let _ = nc.ready_tx.send(false);
                        continue;
                    }

                    let rx_meta = vec![UdpPacketMetadata::EMPTY; UDP_PACKET_BUF];
                    let tx_meta = vec![UdpPacketMetadata::EMPTY; UDP_PACKET_BUF];
                    let rx_buf = UdpPacketBuffer::new(rx_meta, vec![0u8; UDP_PAYLOAD_BUF]);
                    let tx_buf = UdpPacketBuffer::new(tx_meta, vec![0u8; UDP_PAYLOAD_BUF]);
                    let mut socket = UdpSocket::new(rx_buf, tx_buf);

                    if let Err(e) = socket.bind(nc.relay_port) {
                        error!("smoltcp udp bind error on {}: {}", nc.relay_port, e);
                        let _ = nc.ready_tx.send(false);
                        continue;
                    }

                    let handle = sockets.add(socket);
                    udp_assocs.insert(
                        nc.relay_port,
                        ManagedUdpAssoc {
                            handle,
                            relay_port: nc.relay_port,
                            outbound_tx: nc.outbound_tx,
                            close_flag: nc.close_flag,
                            ready_tx: Some(nc.ready_tx),
                            last_seen: Instant::now(),
                        },
                    );
                }
                Ok(UdpStackCommand::SendPacket(pkt)) => {
                    // Проверяем адреса в том же потоке, который меняет интерфейс.
                    let has_source = iface.ip_addrs().iter().any(|cidr| {
                        matches!(
                            (cidr.address(), pkt.target.addr),
                            (IpAddress::Ipv4(_), IpAddress::Ipv4(_))
                                | (IpAddress::Ipv6(_), IpAddress::Ipv6(_))
                        )
                    });
                    if !has_source {
                        warn!(
                            "SOCKS5 UDP: у стека нет исходящего адреса нужного семейства для {}",
                            pkt.target
                        );
                        continue;
                    }
                    if let Some(assoc) = udp_assocs.get_mut(&pkt.relay_port) {
                        assoc.last_seen = Instant::now();
                        let socket = sockets.get_mut::<UdpSocket>(assoc.handle);
                        if let Err(e) = socket.send_slice(&pkt.payload, pkt.target) {
                            warn!(
                                "SOCKS5 UDP send failed on relay port {}: {}",
                                pkt.relay_port, e
                            );
                        }
                    }
                }
                Ok(UdpStackCommand::Resolve(r)) => {
                    let dns_sock = sockets.get_mut::<dns::Socket>(dns_handle);
                    let cx = iface.context();
                    match dns_sock.start_query(cx, &r.name, r.qtype) {
                        Ok(handle) => pending_dns.push(PendingDns {
                            handle,
                            reply: r.reply,
                            started: Instant::now(),
                        }),
                        Err(e) => {
                            warn!("dns start_query '{}' failed: {}", r.name, e);
                            let _ = r.reply.send(None);
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
            }
        }

        iface.poll(smoltcp_now(), &mut device, &mut sockets);

        // Отправляем в транспорт все IP-пакеты, которые smoltcp подготовил.
        {
            let mut q = tx_queue.lock().unwrap_or_else(|e| e.into_inner());
            while let Some(pkt) = q.pop_front() {
                match tun_to_udp_tx.try_send(pkt) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(pkt)) => {
                        q.push_front(pkt); // транспорт занят — вернём в очередь, попробуем в след. тик
                        break; // но НЕ морозим весь стек
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                }
            }
        }

        // Обслуживаем DNS-резолв через туннель.
        if !pending_dns.is_empty() {
            let dns_sock = sockets.get_mut::<dns::Socket>(dns_handle);
            pending_dns.retain_mut(|p| match dns_sock.get_query_result(p.handle) {
                Ok(addrs) => {
                    let _ = p
                        .reply
                        .send(addrs.iter().next().copied().map(smol_ip_to_std));
                    false
                }
                Err(dns::GetQueryResultError::Pending) => {
                    if p.started.elapsed() > DNS_QUERY_TIMEOUT {
                        dns_sock.cancel_query(p.handle); // освобождаем слот
                        let _ = p.reply.send(None);
                        false
                    } else {
                        true
                    }
                }
                Err(dns::GetQueryResultError::Failed) => {
                    let _ = p.reply.send(None);
                    false
                }
            });
        }

        // Обслуживаем TCP-соединения.
        let mut remove_tcp: Vec<usize> = Vec::new();
        for (i, conn) in tcp_conns.iter_mut().enumerate() {
            if service_tcp_conn(conn, &mut sockets) {
                remove_tcp.push(i);
            }
        }
        for i in remove_tcp.into_iter().rev() {
            let conn = tcp_conns.remove(i);
            sockets.remove(conn.handle);
        }

        // Обслуживаем UDP relay.
        let mut remove_udp_ports: Vec<u16> = Vec::new();
        for assoc in udp_assocs.values_mut() {
            if service_udp_assoc(assoc, &mut sockets) {
                remove_udp_ports.push(assoc.relay_port);
            }
        }
        for relay_port in remove_udp_ports {
            if let Some(assoc) = udp_assocs.remove(&relay_port) {
                sockets.remove(assoc.handle);
            }
        }
        let timeout: std::time::Duration = iface
            .poll_delay(smoltcp_now(), &sockets)
            .map(Into::into) // если From не найдётся:
            .unwrap_or(std::time::Duration::from_millis(100)); // Duration::from_micros(d.total_micros())

        match wake_rx.recv_timeout(timeout) {
            Ok(()) => while wake_rx.try_recv().is_ok() {}, // сдренировать пачку сигналов
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

async fn resolve_via_tunnel(
    cmd_tx: &std::sync::mpsc::SyncSender<UdpStackCommand>,
    wake_tx: &std::sync::mpsc::SyncSender<()>,
    host: &str,
    port: u16,
    want_v6: bool,
) -> std::io::Result<SocketAddr> {
    let order: &[DnsType] = if want_v6 {
        &[DnsType::Aaaa, DnsType::A]
    } else {
        &[DnsType::A]
    };

    for &qtype in order {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Option<IpAddr>>(1);
        if cmd_tx
            .try_send(UdpStackCommand::Resolve(DnsResolve {
                name: host.to_string(),
                qtype,
                reply: tx,
            }))
            .is_err()
        {
            return Err(std::io::Error::other("stack thread gone or queue full"));
        }
        let _ = wake_tx.try_send(()); // разбудить стек: DNS-запрос
        let ip =
            tokio::task::spawn_blocking(move || rx.recv_timeout(DNS_QUERY_TIMEOUT).ok().flatten())
                .await
                .unwrap_or(None);

        if let Some(ip) = ip {
            return Ok(SocketAddr::new(ip, port));
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("DNS via tunnel: no result for {host}:{port}"),
    ))
}

/// Возвращает `true`, когда TCP-соединение нужно удалить.
fn service_tcp_conn(conn: &mut ManagedConn, sockets: &mut SocketSet) -> bool {
    let socket = sockets.get_mut::<TcpSocket>(conn.handle);

    if conn.close_flag.load(Ordering::Relaxed) {
        socket.abort();
        return true;
    }

    if let Some(ready_tx) = conn.ready_tx.take() {
        match socket.state() {
            State::Established => {
                let _ = ready_tx.send(true);
            }
            State::Closed | State::TimeWait | State::CloseWait => {
                let _ = ready_tx.send(false);
                return true;
            }
            _ => {
                conn.ready_tx = Some(ready_tx);
                return false;
            }
        }
    }

    if socket.may_send() {
        let mut q = conn.inbound.lock().unwrap_or_else(|e| e.into_inner());
        while !q.is_empty() && socket.can_send() {
            let Some(chunk) = q.pop_front() else { break };
            match socket.send_slice(&chunk) {
                Ok(n) if n < chunk.len() => {
                    q.push_front(chunk[n..].to_vec());
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if q.is_empty() && conn.write_eof.load(Ordering::Relaxed) {
            socket.close();
        }
    }

    if socket.can_recv() {
        // Сливаем всё, что smoltcp набуферил, но только под наличие места в канале.
        // Нет места → не читаем (TCP-окно придержит сервер). НЕ abort.
        loop {
            let permit = match conn.outbound_tx.try_reserve() {
                Ok(p) => p,
                Err(tokio::sync::mpsc::error::TrySendError::Full(())) => break,
                Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                    socket.abort();
                    return true;
                }
            };
            if !socket.can_recv() {
                break;
            }
            let mut tmp = vec![0u8; 16384];
            match socket.recv_slice(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    tmp.truncate(n);
                    permit.send(TcpOutbound::Data(tmp));
                }
                Err(_) => break,
            }
        }
    }

    // FIN закрывает только прием. Отправка остается открытой до EOF клиента.
    // Маркер идет после всех данных и повторяется при заполненной очереди.
    if !conn.read_eof_sent && !socket.may_recv() {
        match conn.outbound_tx.try_send(TcpOutbound::Eof) {
            Ok(()) => conn.read_eof_sent = true,
            Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                socket.abort();
                return true;
            }
        }
    }
    matches!(socket.state(), State::Closed | State::TimeWait)
}

/// Возвращает `true`, когда UDP-ассоциацию нужно закрыть.
fn service_udp_assoc(assoc: &mut ManagedUdpAssoc, sockets: &mut SocketSet) -> bool {
    if let Some(ready_tx) = assoc.ready_tx.take() {
        let _ = ready_tx.send(true);
    }

    if assoc.close_flag.load(Ordering::Relaxed) {
        return true;
    }

    if assoc.last_seen.elapsed() > UDP_ASSOCIATE_IDLE_TIMEOUT {
        info!("UDP ASSOCIATE port {} timed out", assoc.relay_port);
        return true;
    }

    let socket = sockets.get_mut::<UdpSocket>(assoc.handle);
    let mut tmp = vec![0u8; UDP_PAYLOAD_BUF];
    while socket.can_recv() {
        let (len, remote_meta) = match socket.recv_slice(&mut tmp) {
            Ok(v) => v,
            Err(_) => break,
        };

        if len == 0 {
            continue;
        }

        let response = UdpRelayResponse {
            remote: remote_meta.endpoint,
            payload: tmp[..len].to_vec(),
        };

        if assoc.outbound_tx.try_send(response).is_err() {
            warn!(
                "UDP relay response queue full for port {}",
                assoc.relay_port
            );
            break;
        }

        assoc.last_seen = Instant::now();
        debug!(
            "UDP relay received {} bytes on port {}",
            len, assoc.relay_port
        );
    }

    false
}

fn socket_endpoint_to_socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    let ip = match endpoint.addr {
        IpAddress::Ipv4(ip) => IpAddr::V4(Ipv4Addr::from(ip.0)),
        IpAddress::Ipv6(ip) => IpAddr::V6(std::net::Ipv6Addr::from(ip.0)),
    };
    SocketAddr::new(ip, endpoint.port)
}

fn socket_addr_to_ip_endpoint(addr: SocketAddr) -> IpEndpoint {
    match addr.ip() {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            IpEndpoint::new(IpAddress::v4(a, b, c, d), addr.port())
        }
        IpAddr::V6(ip) => IpEndpoint::new(IpAddress::Ipv6(Ipv6Address(ip.octets())), addr.port()),
    }
}

async fn handle_socks5(
    stream: tokio::net::TcpStream,
    cmd_tx: std::sync::mpsc::SyncSender<NewConn>,
    udp_cmd_tx: std::sync::mpsc::SyncSender<UdpStackCommand>,
    wake_tx: std::sync::mpsc::SyncSender<()>,
    proxy_ip: IpAddr,
) {
    let mut session = Socks5Session::new(stream);

    let req = match tokio::time::timeout(SOCKS5_NEGOTIATE_TIMEOUT, session.negotiate()).await {
        Ok(Ok(req)) => req,
        Ok(Err(e)) => {
            warn!("SOCKS5 negotiate: {}", e);
            let _ = session.send_reply(REP_GENERAL_FAILURE).await;
            return;
        }
        Err(_) => {
            // Client connected but never finished the handshake (slow-loris).
            // Drop the connection silently — there is nothing valid to reply to.
            debug!(
                "SOCKS5 handshake timed out after {:?} — dropping connection",
                SOCKS5_NEGOTIATE_TIMEOUT
            );
            return;
        }
    };

    match req {
        Socks5Command::Connect(target) => {
            handle_connect(session, cmd_tx, udp_cmd_tx, wake_tx, target).await;
        }
        Socks5Command::UdpAssociate(_) => {
            handle_udp_associate(session, udp_cmd_tx, wake_tx, proxy_ip).await;
        }
    }
}

async fn handle_connect(
    mut session: Socks5Session,
    cmd_tx: std::sync::mpsc::SyncSender<NewConn>,
    udp_cmd_tx: std::sync::mpsc::SyncSender<UdpStackCommand>,
    wake_tx: std::sync::mpsc::SyncSender<()>,
    target_addr: TargetAddr,
) {
    let target: SocketAddr = match target_addr {
        TargetAddr::Ip(a) => a,
        TargetAddr::Domain(host, port) => {
            match resolve_via_tunnel(&udp_cmd_tx, &wake_tx, &host, port, /*want_v6=*/ false).await {
                Ok(a) => a,
                Err(tunnel_err) => {
                    // Fail closed instead of falling back to the plain OS
                    // resolver: that would resolve the hostname itself
                    // outside the encrypted tunnel — a metadata/DNS leak
                    // distinct from (and not covered by) the --dns-proxy
                    // mitigation, which only protects args.dns_upstream
                    // traffic. The tunnel-DNS resolver is flaky/high-latency
                    // (2s timeout, single hardcoded 1.1.1.1) but a slow tunnel
                    // failing CONNECT is strictly preferable to a silent
                    // hostname leak.
                    warn!(
                        "DNS via tunnel failed for {host}:{port}: {tunnel_err}; failing closed \
                         (not resolving via system DNS, which would leak the hostname outside the tunnel)"
                    );
                    let _ = session.send_reply(REP_HOST_UNREACHABLE).await;
                    return;
                }
            }
        }
    };

    let target_ipv4 = match target.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => {
            warn!(
                "Proxy: IPv6 targets not supported for TCP CONNECT: {}",
                target
            );
            let _ = session.send_reply(REP_HOST_UNREACHABLE).await;
            return;
        }
    };

    let [ta, tb, tc, td] = target_ipv4.octets();
    debug!(
        "TCP CONNECT target {}.{}.{}.{}:{}",
        ta,
        tb,
        tc,
        td,
        target.port()
    );
    let smol_target = IpEndpoint::new(IpAddress::v4(ta, tb, tc, td), target.port());
    let src_port = alloc_src_port();

    let inbound: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let close_flag = Arc::new(AtomicBool::new(false));
    let _close_on_drop = CloseOnDrop(close_flag.clone());
    let write_eof = Arc::new(AtomicBool::new(false));
    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel::<TcpOutbound>(1024);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);

    if cmd_tx
        .try_send(NewConn {
            target: smol_target,
            src_port,
            inbound: Arc::clone(&inbound),
            outbound_tx,
            close_flag: Arc::clone(&close_flag),
            write_eof: write_eof.clone(),
            ready_tx,
        })
        .is_err()
    {
        let _ = session.send_reply(REP_GENERAL_FAILURE).await;
        return;
    }
    let _ = wake_tx.try_send(()); // разбудить стек: новый CONNECT

    let connected = tokio::task::spawn_blocking(move || {
        ready_rx.recv_timeout(CONNECT_TIMEOUT).unwrap_or(false)
    })
    .await
    .unwrap_or(false);

    if !connected {
        // A late-arriving TCP handshake success (target completes its SYN-ACK
        // after CONNECT_TIMEOUT) reaches `service_tcp_conn`'s `State::Established`
        // and tries `ready_tx.send(true)` — silently dropped, the receiver is
        // already gone by then. Without setting close_flag here the connection
        // stays live and orphaned: read_half/write_half are never spawned (we
        // return below) so nothing will ever notice or clean it up — TCP has no
        // idle timeout unlike UDP associations, so it leaks for the life of the
        // session. Mirrors the send_reply-failure branch below.
        close_flag.store(true, Ordering::Relaxed);
        let _ = session.send_reply(REP_HOST_UNREACHABLE).await;
        return;
    }

    if session.send_reply(REP_SUCCESS).await.is_err() {
        close_flag.store(true, Ordering::Relaxed);
        return;
    }

    let (mut socks_rd, socks_wr) = session.stream.into_split();
    let inbound_clone = Arc::clone(&inbound);
    let close_flag_rd = Arc::clone(&close_flag);
    let wake_tx_rd = wake_tx.clone();

    let mut halves = tokio::task::JoinSet::new();
    halves.spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            // Bounded inbound queue: while it holds SOCKS5_INBOUND_QUEUE_MAX
            // undrained chunks, stop reading from the client socket — TCP
            // flow control then throttles the sender. The smoltcp thread
            // drains the queue into the socket's 64 KiB send buffer in
            // service_tcp_conn. Without this bound a fast local upload into
            // a slow tunnel grew client RSS without limit.
            while inbound_clone
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
                >= SOCKS5_INBOUND_QUEUE_MAX
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            match socks_rd.read(&mut buf).await {
                Ok(0) => break,
                Err(_) => {
                    close_flag_rd.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(n) => {
                    inbound_clone
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(buf[..n].to_vec());
                    let _ = wake_tx_rd.try_send(());
                }
            }
        }
        write_eof.store(true, Ordering::Relaxed);
        let _ = wake_tx_rd.try_send(());
        true
    });

    let wake_tx_wr = wake_tx.clone();
    halves.spawn(async move {
        forward_tcp_outbound(socks_wr, outbound_rx, wake_tx_wr).await;
        false
    });

    if matches!(halves.join_next().await, Some(Ok(true))) {
        let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_GRACE, halves.join_next()).await;
    }

    close_flag.store(true, Ordering::Relaxed);
    // Abort the sibling half so it doesn't linger detached, parked on a socket
    // read or channel recv after the connection has already torn down. A
    // no-op for whichever half already finished above.
    halves.abort_all();
}

async fn forward_tcp_outbound<W>(
    mut socks_wr: W,
    mut outbound_rx: mpsc::Receiver<TcpOutbound>,
    wake_tx: std::sync::mpsc::SyncSender<()>,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    while let Some(message) = outbound_rx.recv().await {
        let result = match message {
            TcpOutbound::Data(data) => socks_wr.write_all(&data).await,
            TcpOutbound::Eof => socks_wr.shutdown().await,
        };
        if result.is_err() {
            break;
        }
        // A freed outbound slot lets smoltcp drain its TCP RX buffer and
        // advertise a fresh receive window to the remote TCP sender.
        let _ = wake_tx.try_send(());
    }
}

fn smol_ip_to_std(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(v6.0)),
    }
}

/// Обработчик команды UDP ASSOCIATE по RFC 1928.
///
/// Схема работы:
/// 1. Открываем реальный OS UDP-сокет (`relay_socket`) на адресе прокси.
/// 2. Сообщаем клиенту адрес этого сокета в SOCKS5-ответе (RFC 1928 §6).
/// 3. Регистрируем smoltcp UDP-сокет с тем же портом для приёма ответов через VPN.
/// 4. Читаем SOCKS5 UDP Request (RFC 1928 §7) от клиента, извлекаем payload и цель.
/// 5. Пересылаем payload через smoltcp в VPN-туннель.
/// 6. Получаем UDP-ответы из VPN, оборачиваем в SOCKS5 UDP Response и отправляем клиенту.
async fn handle_udp_associate(
    mut session: Socks5Session,
    udp_cmd_tx: std::sync::mpsc::SyncSender<UdpStackCommand>,
    wake_tx: std::sync::mpsc::SyncSender<()>,
    proxy_ip: IpAddr,
) {
    // Слушаем на том же IP, что и прокси (эфемерный порт).
    let relay_socket = match tokio::net::UdpSocket::bind(SocketAddr::new(proxy_ip, 0)).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            warn!("Failed to bind UDP relay socket: {}", e);
            let _ = session.send_reply(REP_GENERAL_FAILURE).await;
            return;
        }
    };

    let relay_addr = match relay_socket.local_addr() {
        Ok(addr) => addr,
        Err(e) => {
            warn!("Failed to read UDP relay local addr: {}", e);
            let _ = session.send_reply(REP_GENERAL_FAILURE).await;
            return;
        }
    };

    let relay_port = relay_addr.port();
    let close_flag = Arc::new(AtomicBool::new(false));
    let _close_on_drop = CloseOnDrop(close_flag.clone());
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (reply_tx, mut reply_rx) = mpsc::channel::<UdpRelayResponse>(256);

    if udp_cmd_tx
        .try_send(UdpStackCommand::CreateAssoc(NewUdpAssoc {
            relay_port,
            outbound_tx: reply_tx,
            close_flag: Arc::clone(&close_flag),
            ready_tx,
        }))
        .is_err()
    {
        let _ = session.send_reply(REP_GENERAL_FAILURE).await;
        return;
    }
    let _ = wake_tx.try_send(()); // разбудить стек: новая UDP-ассоциация

    // Ждём, пока smoltcp-поток зарегистрирует UDP-сокет.
    let ready = tokio::task::spawn_blocking(move || {
        ready_rx
            .recv_timeout(UDP_ASSOCIATE_TIMEOUT)
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false);

    if !ready {
        let _ = session.send_reply(REP_HOST_UNREACHABLE).await;
        return;
    }

    debug!(
        "UDP ASSOCIATE: binding relay on {}, advertising port {}",
        relay_addr, relay_port
    );

    // RFC 1928 §6: отправляем клиенту адрес UDP relay-сокета.
    if session
        .send_reply_with_addr(REP_SUCCESS, relay_addr)
        .await
        .is_err()
    {
        close_flag.store(true, Ordering::Relaxed);
        return;
    }

    // IP клиента запомним при первом пакете (RFC 1928 разрешает 0.0.0.0:0 = «любой»).
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    let relay_socket_read = Arc::clone(&relay_socket);
    let relay_socket_write = Arc::clone(&relay_socket);
    let close_flag_rd = Arc::clone(&close_flag);
    let client_addr_rd = Arc::clone(&client_addr);
    let udp_tx = udp_cmd_tx.clone();
    let wake_tx_rd = wake_tx.clone();

    // Задача «клиент → VPN».
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut dns_cache = dns_cache::UdpDnsCache::default();
        loop {
            if close_flag_rd.load(Ordering::Relaxed) {
                break;
            }

            let (len, addr) = match relay_socket_read.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };

            if len == 0 {
                continue;
            }

            // Запоминаем адрес клиента при первом пакете; игнорируем пакеты от других.
            {
                let mut guard = client_addr_rd.lock().unwrap_or_else(|e| e.into_inner());
                match &*guard {
                    None => *guard = Some(addr),
                    Some(known) if known != &addr => continue,
                    Some(_) => {}
                }
            }

            let request = match parse_udp_request(&buf[..len]) {
                Ok(req) => req,
                Err(e) => {
                    warn!("SOCKS5 UDP parse error from {}: {}", addr, e);
                    continue;
                }
            };

            if request.frag != 0 {
                // RFC 1928 §7: фрагментация опциональна; не поддерживаем.
                warn!("SOCKS5 UDP fragments not supported (frag={})", request.frag);
                continue;
            }

            let target_sock = match &request.target {
                Socks5UdpTarget::Ip(a) => *a,
                Socks5UdpTarget::Domain(host, port) => {
                    let key = (host.clone(), *port);
                    if let Some(a) = dns_cache.get(&key, Instant::now()) {
                        a
                    } else {
                        match resolve_via_tunnel(
                            &udp_tx,
                            &wake_tx_rd,
                            host,
                            *port,
                            /*want_v6=*/ false,
                        )
                        .await
                        {
                            Ok(a) => {
                                dns_cache.insert(key, a, Instant::now());
                                a
                            }
                            Err(tunnel_err) => {
                                // Fail closed (see the matching TCP CONNECT
                                // comment above): falling back to the system
                                // resolver would leak the hostname outside the
                                // tunnel. Drop this datagram and let the
                                // client retry rather than resolve unsafely.
                                warn!(
                                    "SOCKS5 UDP DNS via tunnel failed for {host}:{port}: {tunnel_err}; \
                                     failing closed (not resolving via system DNS, which would leak the hostname outside the tunnel)"
                                );
                                continue;
                            }
                        }
                    }
                }
            };

            // ProxyConfig задает только IPv4 для пользовательского стека.
            if target_sock.is_ipv6() {
                warn!("SOCKS5 UDP: IPv6-назначение {} не поддерживается", target_sock);
                continue;
            }

            match udp_tx.try_send(UdpStackCommand::SendPacket(UdpPacketCommand {
                relay_port,
                target: socket_addr_to_ip_endpoint(target_sock),
                payload: request.data,
            })) {
                Ok(_) => {
                    let _ = wake_tx_rd.try_send(());
                }
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    warn!(
                        "SOCKS5 UDP proxy queue full, dropping packet to {}",
                        target_sock
                    );
                    continue;
                }
                Err(_) => break, // канал закрыт, завершаем
            }
        }

        close_flag_rd.store(true, Ordering::Relaxed);
    });

    // Задача «VPN → клиент».
    let close_flag_wr = Arc::clone(&close_flag);
    let client_addr_wr = Arc::clone(&client_addr);
    tasks.spawn(async move {
        while let Some(response) = reply_rx.recv().await {
            if close_flag_wr.load(Ordering::Relaxed) {
                break;
            }

            let client = {
                let guard = client_addr_wr.lock().unwrap_or_else(|e| e.into_inner());
                *guard
            };
            let client = match client {
                Some(a) => a,
                None => continue,
            };

            let packet = match build_udp_response(
                &Socks5UdpTarget::Ip(socket_endpoint_to_socket_addr(response.remote)),
                &response.payload,
            ) {
                Ok(pkt) => pkt,
                Err(e) => {
                    warn!("SOCKS5 UDP response build error: {}", e);
                    continue;
                }
            };

            if relay_socket_write.send_to(&packet, client).await.is_err() {
                break;
            }
        }

        close_flag_wr.store(true, Ordering::Relaxed);
    });

    // Слушаем TCP-канал управления: закрытие клиентом → завершаем UDP ASSOCIATE (RFC 1928 §6).
    let mut ctrl_stream = session.stream;
    let mut ctrl_buf = [0u8; 1];
    tasks.spawn(async move {
        loop {
            match ctrl_stream.read(&mut ctrl_buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let _ = tasks.join_next().await;

    close_flag.store(true, Ordering::Relaxed);
    // Abort the sibling tasks. read_task in particular blocks on the relay
    // UDP socket's recv_from() and only checks close_flag at the top of its
    // loop, so without an explicit abort it would stay parked — leaking the
    // relay socket fd and the task — until a stray datagram happened to arrive.
    tasks.abort_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::net::UdpSocket;

    struct SocksStackPair {
        proxy: ProxyHandle,
        peer: tokio::net::TcpStream,
        device: VpnDevice,
        iface: Interface,
        sockets: SocketSet<'static>,
        remote: SocketHandle,
        transport_rx: mpsc::Receiver<Vec<u8>>,
        remote_rx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        remote_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    }

    impl SocksStackPair {
        async fn connected() -> Self {
            let (transport_tx, transport_rx) = mpsc::channel(256);
            let proxy = spawn_proxy(
                ProxyConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    vpn_ip: Ipv4Addr::new(10, 0, 0, 2),
                    gateway_ip: Ipv4Addr::new(10, 0, 0, 1),
                    prefix_len: 24,
                    dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
                },
                transport_tx,
            )
            .await
            .unwrap();
            let mut peer = tokio::net::TcpStream::connect(proxy.listen_addr)
                .await
                .unwrap();
            peer.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0; 2];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            peer.write_all(&[5, 1, 0, 1, 10, 0, 0, 1, 0, 80])
                .await
                .unwrap();

            let remote_rx = Arc::new(Mutex::new(VecDeque::new()));
            let remote_tx = Arc::new(Mutex::new(VecDeque::new()));
            let mut device = VpnDevice::new(remote_rx.clone(), remote_tx.clone(), PROXY_MTU);
            let mut iface =
                Interface::new(Config::new(HardwareAddress::Ip), &mut device, smoltcp_now());
            iface.update_ip_addrs(|ips| {
                ips.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
                    .unwrap();
            });
            let mut socket = TcpSocket::new(
                TcpSocketBuffer::new(vec![0; TCP_BUF]),
                TcpSocketBuffer::new(vec![0; TCP_BUF]),
            );
            socket.listen(80).unwrap();
            let mut sockets = SocketSet::new(vec![]);
            let remote = sockets.add(socket);
            let mut pair = Self {
                proxy,
                peer,
                device,
                iface,
                sockets,
                remote,
                transport_rx,
                remote_rx,
                remote_tx,
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                while pair.sockets.get::<TcpSocket>(pair.remote).state() != State::Established {
                    pair.pump().await;
                }
            })
            .await
            .unwrap();
            let mut reply = [0; 10];
            tokio::time::timeout(Duration::from_secs(1), pair.peer.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[..2], &[5, REP_SUCCESS]);
            pair
        }

        async fn pump(&mut self) {
            while let Ok(packet) = self.transport_rx.try_recv() {
                self.remote_rx.lock().unwrap().push_back(packet);
            }
            self.iface
                .poll(smoltcp_now(), &mut self.device, &mut self.sockets);
            {
                let mut remote_tx = self.remote_tx.lock().unwrap();
                let mut proxy_rx = self.proxy.rx_queue.lock().unwrap();
                proxy_rx.extend(remote_tx.drain(..));
            }
            let _ = self.proxy.wake_tx.try_send(());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        async fn receive_to_eof(&mut self) -> Vec<u8> {
            tokio::time::timeout(Duration::from_secs(1), async {
                let mut received = Vec::new();
                let mut bytes = [0; 8192];
                loop {
                    self.pump().await;
                    match self.peer.try_read(&mut bytes) {
                        Ok(0) => return received,
                        Ok(n) => received.extend_from_slice(&bytes[..n]),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(error) => panic!("Ошибка чтения SOCKS: {error}"),
                    }
                }
            })
            .await
            .expect("Удаленный EOF не передан локальному клиенту")
        }
    }

    #[tokio::test]
    async fn remote_fin_keeps_late_client_payload_until_local_eof() {
        let mut pair = SocksStackPair::connected().await;
        pair.sockets
            .get_mut::<TcpSocket>(pair.remote)
            .send_slice(b"remote reply")
            .unwrap();
        pair.sockets.get_mut::<TcpSocket>(pair.remote).close();
        let reply = pair.receive_to_eof().await;
        assert_eq!(reply, b"remote reply");

        pair.peer.write_all(b"late client payload").await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            while received.len() < 19 {
                pair.pump().await;
                let socket = pair.sockets.get_mut::<TcpSocket>(pair.remote);
                if socket.can_recv() {
                    let mut bytes = [0; 128];
                    let n = socket.recv_slice(&mut bytes).unwrap();
                    received.extend_from_slice(&bytes[..n]);
                }
            }
        })
        .await
        .expect("Удаленный FIN оборвал еще открытую отправку клиента");
        assert_eq!(received, b"late client payload");
        assert!(pair.sockets.get::<TcpSocket>(pair.remote).may_recv());

        pair.peer.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while pair.sockets.get::<TcpSocket>(pair.remote).may_recv() {
                pair.pump().await;
            }
        })
        .await
        .expect("Локальный EOF не дошел до удаленного сервера");
    }

    #[tokio::test]
    async fn local_fin_drains_remote_reply_before_eof() {
        let mut pair = SocksStackPair::connected().await;
        pair.peer.write_all(b"request").await.unwrap();
        pair.peer.shutdown().await.unwrap();
        let mut request = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                pair.pump().await;
                let socket = pair.sockets.get_mut::<TcpSocket>(pair.remote);
                if socket.can_recv() {
                    let mut bytes = [0; 128];
                    let n = socket.recv_slice(&mut bytes).unwrap();
                    request.extend_from_slice(&bytes[..n]);
                }
                if !socket.may_recv() {
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(request, b"request");

        let response = vec![0x5a; 32_768];
        assert_eq!(
            pair.sockets
                .get_mut::<TcpSocket>(pair.remote)
                .send_slice(&response)
                .unwrap(),
            response.len()
        );
        pair.sockets.get_mut::<TcpSocket>(pair.remote).close();
        let received = pair.receive_to_eof().await;
        assert_eq!(received, response);
    }

    async fn mock_connect() -> (tokio::net::TcpStream, tokio::task::JoinHandle<()>, NewConn) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let (udp_tx, _udp_rx) = std::sync::mpsc::sync_channel(1);
        let (wake_tx, _wake_rx) = std::sync::mpsc::sync_channel(1024);
        let task = tokio::spawn(handle_connect(
            Socks5Session::new(stream),
            tx,
            udp_tx,
            wake_tx,
            TargetAddr::Ip("192.0.2.1:80".parse().unwrap()),
        ));
        let nc = tokio::task::spawn_blocking(move || rx.recv().unwrap())
            .await
            .unwrap();
        nc.ready_tx.send(true).unwrap();
        let mut reply = [0; 10];
        peer.read_exact(&mut reply).await.unwrap();
        (peer, task, nc)
    }

    #[tokio::test]
    async fn socks_parent_abort_closes_idle_socket() {
        let (mut peer, task, _nc) = mock_connect().await;
        task.abort();
        let _ = task.await;
        let mut buf = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(100), peer.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn udp_parent_abort_releases_relay_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let (wake, _wake_rx) = std::sync::mpsc::sync_channel(16);
        let task = tokio::spawn(handle_udp_associate(
            Socks5Session::new(stream),
            tx,
            wake,
            "127.0.0.1".parse().unwrap(),
        ));
        let command = tokio::task::spawn_blocking(move || rx.recv().unwrap())
            .await
            .unwrap();
        let UdpStackCommand::CreateAssoc(assoc) = command else {
            panic!("expected association")
        };
        assoc.ready_tx.send(true).unwrap();
        let mut reply = [0; 10];
        peer.read_exact(&mut reply).await.unwrap();
        task.abort();
        let _ = task.await;
        assert!(assoc.close_flag.load(Ordering::Relaxed));
        // Drop JoinSet запрашивает отмену дочерних задач; ждем освобождения
        // сокета, а не условного числа проходов планировщика.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match UdpSocket::bind((Ipv4Addr::LOCALHOST, assoc.relay_port)).await {
                    Ok(socket) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(error) => panic!("Не удалось проверить освобождение сокета: {error}"),
                }
            }
        })
        .await
        .expect("Отмененная ассоциация удерживает UDP-сокет");
    }

    #[tokio::test]
    async fn socks_half_close_does_not_abort_upstream() {
        let (mut peer, task, nc) = mock_connect().await;
        peer.shutdown().await.unwrap();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        let aborted = nc.close_flag.load(Ordering::Relaxed);
        nc.outbound_tx
            .send(TcpOutbound::Data(b"reply".to_vec()))
            .await
            .unwrap();
        let mut reply = [0; 5];
        tokio::time::timeout(Duration::from_millis(100), peer.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"reply");
        task.abort();
        let _ = task.await;
        assert!(!aborted, "SHUT_WR must allow the upstream reply");
    }

    #[tokio::test(start_paused = true)]
    async fn local_eof_bounds_wait_for_a_remote_that_never_closes() {
        let (mut peer, task, nc) = mock_connect().await;
        peer.shutdown().await.unwrap();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(HALF_CLOSE_DRAIN_GRACE - Duration::from_millis(1)).await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_millis(2)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(task.is_finished(), "Ожидание удаленного EOF не ограничено");
        task.await.unwrap();
        assert!(nc.close_flag.load(Ordering::Relaxed));
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn remote_eof_does_not_start_the_local_drain_deadline() {
        let (mut peer, task, nc) = mock_connect().await;
        nc.outbound_tx.send(TcpOutbound::Eof).await.unwrap();
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        tokio::time::advance(HALF_CLOSE_DRAIN_GRACE + Duration::from_secs(1)).await;
        assert!(!task.is_finished());
        assert!(!nc.close_flag.load(Ordering::Relaxed));
        peer.write_all(b"late request").await.unwrap();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            nc.inbound
                .lock()
                .unwrap()
                .iter()
                .flatten()
                .copied()
                .collect::<Vec<_>>(),
            b"late request"
        );
        peer.shutdown().await.unwrap();
        drop(nc.outbound_tx);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn reassigned_proxy_ip_is_used_by_tcp_syn() {
        let (tx, mut rx) = mpsc::channel(32);
        let proxy = spawn_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                vpn_ip: Ipv4Addr::new(10, 0, 0, 2),
                gateway_ip: Ipv4Addr::new(10, 0, 0, 1),
                prefix_len: 24,
                dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
            },
            tx,
        )
        .await
        .unwrap();
        proxy
            .update_network(Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 1), 24)
            .await
            .unwrap();
        let mut peer = tokio::net::TcpStream::connect(proxy.listen_addr)
            .await
            .unwrap();
        peer.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        peer.read_exact(&mut greeting).await.unwrap();
        peer.write_all(&[5, 1, 0, 1, 192, 0, 2, 1, 0, 80])
            .await
            .unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        drop(proxy);
        assert_eq!(&packet[12..16], &[10, 0, 0, 3]);
    }

    #[test]
    fn cancelled_pending_connect_is_removed_before_ready() {
        let q = Arc::new(Mutex::new(VecDeque::new()));
        let mut dev = VpnDevice::new(q.clone(), q, PROXY_MTU);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, smoltcp_now());
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24))
                .unwrap();
        });
        let mut socket = TcpSocket::new(
            TcpSocketBuffer::new(vec![0; 1024]),
            TcpSocketBuffer::new(vec![0; 1024]),
        );
        socket
            .connect(iface.context(), (Ipv4Address::new(10, 0, 0, 1), 80), 12345)
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        let (outbound_tx, _rx) = mpsc::channel(1);
        let (ready_tx, _ready_rx) = std::sync::mpsc::sync_channel(1);
        let mut conn = ManagedConn {
            handle,
            inbound: Arc::new(Mutex::new(VecDeque::new())),
            outbound_tx,
            close_flag: Arc::new(AtomicBool::new(true)),
            write_eof: Arc::new(AtomicBool::new(false)),
            read_eof_sent: false,
            ready_tx: Some(ready_tx),
        };
        assert!(service_tcp_conn(&mut conn, &mut sockets));
    }

    /// Regression guard for the UDP-associate relay leak: a task parked on
    /// `recv_from` holds a clone of the relay socket `Arc`. Dropping its
    /// `JoinHandle` (the old detach-after-select behavior) leaves the task
    /// running and the socket fd alive; only `abort()` frees it. This test
    /// proves the teardown path (abort) actually releases the socket.
    #[tokio::test]
    async fn udp_relay_read_task_socket_freed_on_abort() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let close_flag = Arc::new(AtomicBool::new(false));

        let sock_task = Arc::clone(&sock);
        let close_task = Arc::clone(&close_flag);
        // Mirror the relay read loop: it only checks close_flag at the top and
        // otherwise blocks in recv_from, so setting close_flag alone never
        // unblocks it — an explicit abort is required.
        let mut task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                if close_task.load(Ordering::Relaxed) {
                    break;
                }
                if sock_task.recv_from(&mut buf).await.is_err() {
                    break;
                }
            }
        });

        // Let the task run until it parks in recv_from (holding its clone).
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(Arc::strong_count(&sock), 2);

        // Setting the flag does not wake the parked recv_from.
        close_flag.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            Arc::strong_count(&sock),
            2,
            "recv_from stays parked despite close_flag — the leak the abort fixes"
        );

        // The teardown path: abort releases the task and its socket clone.
        task.abort();
        let _ = (&mut task).await;
        for _ in 0..50 {
            if Arc::strong_count(&sock) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            Arc::strong_count(&sock),
            1,
            "relay socket fd must be released after abort"
        );
    }
}

fn validate_dns_servers(servers: &[Ipv4Addr]) -> std::io::Result<()> {
    if servers.is_empty()
        || servers.len() > 4
        || servers.iter().any(|ip| {
            ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_loopback()
        })
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SOCKS5 requires one to four unicast DNS servers reachable through the VPN",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod dns_config_tests {
    use super::*;

    #[test]
    fn accepts_multiple_resolvers_and_rejects_invalid_configuration() {
        assert!(
            validate_dns_servers(&[Ipv4Addr::new(10, 2, 0, 1), Ipv4Addr::new(9, 9, 9, 9)]).is_ok()
        );
        assert!(validate_dns_servers(&[]).is_err());
        assert!(validate_dns_servers(&[Ipv4Addr::LOCALHOST]).is_err());
        assert!(validate_dns_servers(&[Ipv4Addr::new(1, 1, 1, 1); 5]).is_err());
    }
}

//! DNS полного туннеля Linux.
//!
//! Резолвером системы управляют systemd-resolved, NetworkManager, resolvconf,
//! dnsmasq или сам администратор, поэтому его настройки не меняются. Запросы
//! мимо туннеля и запросы к серверам из этих настроек получает локальный релей
//! и пересылает через VPN. Правила ядра принадлежат сетевому помощнику: он
//! снимает их вместе с TUN даже после аварийного завершения клиента.

use crate::{
    dns_proxy::{
        exchange::DnsSocketRoute,
        relay::{self, DnsRelayGate, DnsRelayHandle},
        TunnelRoute,
    },
    network_session::{self, NetworkSession, Request},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

/// Здесь резолверы Linux и OpenWrt хранят серверы, полученные от сети.
const RESOLVER_FILES: [&str; 5] = [
    "/etc/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/run/NetworkManager/no-stub-resolv.conf",
    "/tmp/resolv.conf.d/resolv.conf.auto",
    "/tmp/resolv.conf.auto",
];

/// Серверы системы, кроме локальных и тех, что уже выбраны для туннеля.
fn system_servers(files: &[String], tunnel: &[Ipv4Addr]) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in files.iter().flat_map(|text| text.lines()) {
        let mut words = line.split_whitespace();
        let Some(ip) = (words.next() == Some("nameserver"))
            .then(|| words.next()?.parse::<IpAddr>().ok())
            .flatten()
        else {
            continue;
        };
        let known = matches!(ip, IpAddr::V4(ip) if tunnel.contains(&ip));
        if !known && !ip.is_loopback() && !ip.is_unspecified() && !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    servers.truncate(16);
    servers
}

pub(crate) struct RedirectedDns {
    session: Arc<NetworkSession>,
    _relay: DnsRelayHandle,
    _gate: DnsRelayGate<TunnelRoute>,
}

impl RedirectedDns {
    pub(crate) async fn start(
        tun: &str,
        servers: &[Ipv4Addr],
        mark: Option<u32>,
    ) -> io::Result<Self> {
        let session = network_session::current()
            .ok_or_else(|| io::Error::other("Нет сетевого помощника для DNS"))?;
        supported_by_helper()?;
        let upstreams: Vec<SocketAddr> = servers
            .iter()
            .map(|server| SocketAddr::from((*server, 53)))
            .collect();
        let route = TunnelRoute(tun.to_owned());
        // Старые ядра не дают обычному пользователю привязать сокет к TUN.
        // Проверяем до перенаправления, иначе система осталась бы без DNS.
        if let Some(server) = upstreams.first() {
            drop(route.udp(*server).await?);
        }
        let gate = DnsRelayGate::default();
        let ipv4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let relay = match relay::bind_configured(&[ipv4, ipv6], &upstreams, &gate, true).await {
            Ok(relay) => relay,
            // В системе без IPv6 нет и запросов DNS по IPv6.
            Err(_) => relay::bind_configured(&[ipv4], &upstreams, &gate, true).await?,
        };
        gate.publish(route);
        let port = |ipv6: bool| {
            relay
                .addresses()
                .iter()
                .find(|address| address.is_ipv6() == ipv6)
                .map(SocketAddr::port)
        };
        let files: Vec<String> = RESOLVER_FILES
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect();
        session.request(Request::Dns {
            name: tun.to_owned(),
            ipv4: port(false).ok_or(io::ErrorKind::AddrNotAvailable)?,
            ipv6: port(true),
            mark,
            servers: servers.to_vec(),
            system: system_servers(&files, servers),
        })?;
        Ok(Self {
            session,
            _relay: relay,
            _gate: gate,
        })
    }
}

impl Drop for RedirectedDns {
    fn drop(&mut self) {
        // Сначала правила, затем релей: иначе запросы шли бы на закрытый порт.
        if let Err(error) = self.session.request(Request::ClearDns {}) {
            tracing::debug!("Правила DNS снимет сетевой помощник: {error}");
        }
    }
}

/// Помощник прежней версии завершается от неизвестного запроса вместе с TUN.
/// Он устанавливается отдельно и может отстать от клиента.
fn supported_by_helper() -> io::Result<()> {
    if !network_session::needed() {
        return Ok(());
    }
    let output = std::process::Command::new(network_session::IMAGE)
        .args(["cli", "--version"])
        .stdin(std::process::Stdio::null())
        .output()?;
    let version = String::from_utf8_lossy(&output.stdout);
    if version.split_whitespace().last() == Some(env!("CARGO_PKG_VERSION")) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{} is an older version, install the same version as the client",
        network_session::IMAGE
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_servers_come_from_every_resolver_file() {
        let files = [
            "# comment\nnameserver 127.0.0.53\noptions edns0\n".to_owned(),
            "nameserver 10.8.0.53 # office\nnameserver 1.1.1.1\nnameserver fe80::1%eth0\n\
             nameserver 2001:db8::53\nnameserver 10.8.0.53\nnameserver\nnameserver bad\n"
                .to_owned(),
        ];
        let expected: Vec<IpAddr> = ["10.8.0.53", "2001:db8::53"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        assert_eq!(
            system_servers(&files, &[Ipv4Addr::new(1, 1, 1, 1)]),
            expected
        );
    }
}

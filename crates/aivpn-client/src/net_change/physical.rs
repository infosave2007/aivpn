//! При смене сети отменяем открытие пути и начинаем отсчет попыток заново.
use aivpn_common::transport::SharedGuard;
use tokio::sync::watch;

pub(crate) type Network = watch::Receiver<bool>;

pub(crate) async fn changed(mut network: Option<Network>) {
    if let Some(ref mut network) = network {
        if network.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn monitor(_server: &str, _guard: SharedGuard) -> Option<Network> {
    None
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        collections::BTreeSet,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::Duration,
    };

    type Address = (u32, IpAddr);

    #[derive(PartialEq, Eq)]
    struct Snapshot {
        addresses: BTreeSet<Address>,
        route: Option<Address>,
    }

    impl Snapshot {
        fn moved(&self, next: &Self) -> bool {
            if self.addresses.is_empty() || next.addresses.is_empty() {
                return self.addresses.is_empty() != next.addresses.is_empty();
            }
            if self.addresses.is_disjoint(&next.addresses) {
                return true;
            }
            matches!((self.route, next.route), (Some(old), Some(new)) if old != new)
        }

        async fn read(peer: Option<SocketAddr>, guard: SharedGuard) -> Option<Self> {
            tokio::task::spawn_blocking(move || Self::capture(peer, guard))
                .await
                .ok()
                .flatten()
        }

        fn capture(peer: Option<SocketAddr>, guard: SharedGuard) -> Option<Self> {
            use std::os::fd::AsRawFd;
            let loopback = peer.is_some_and(|p| p.ip().is_loopback());
            let mut list = std::ptr::null_mut();
            // При успехе ОС удерживает весь связанный список до freeifaddrs.
            if unsafe { libc::getifaddrs(&mut list) } != 0 {
                return None;
            }
            let own = crate::net_change::linux_impl::own_ifindex();
            let mut addresses = BTreeSet::new();
            let mut current = list;
            while let Some(iface) = unsafe { current.as_ref() } {
                current = iface.ifa_next;
                let flags = iface.ifa_flags as i32;
                if flags & libc::IFF_UP == 0
                    || flags & libc::IFF_RUNNING == 0
                    || flags & libc::IFF_LOOPBACK != 0 && !loopback
                    || iface.ifa_name.is_null()
                {
                    continue;
                }
                let index = unsafe { libc::if_nametoindex(iface.ifa_name) };
                if index == 0 || index == own {
                    continue;
                }
                let Some(addr) = (unsafe { iface.ifa_addr.as_ref() }) else {
                    continue;
                };
                // Тип адреса определяется sa_family текущей записи getifaddrs.
                let ip = match i32::from(addr.sa_family) {
                    libc::AF_INET => {
                        let sin = unsafe { &*iface.ifa_addr.cast::<libc::sockaddr_in>() };
                        IpAddr::V4(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()))
                    }
                    libc::AF_INET6 => {
                        let sin = unsafe { &*iface.ifa_addr.cast::<libc::sockaddr_in6>() };
                        IpAddr::V6(Ipv6Addr::from(sin.sin6_addr.s6_addr))
                    }
                    _ => continue,
                };
                if !ip.is_unspecified() {
                    addresses.insert((index, ip));
                }
            }
            unsafe {
                libc::freeifaddrs(list);
            }
            // UDP connect выбирает исходный адрес локально и ничего не отправляет.
            // Если маршрут направлен в свой TUN, учитываем только физические адреса.
            let routes = [
                peer,
                Some(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 9)),
                Some(SocketAddr::new(
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
                    9,
                )),
            ];
            let route = routes
                .into_iter()
                .flatten()
                .filter_map(|peer| {
                    crate::net_change::route_source(peer, |socket| {
                        guard.protect(socket.as_raw_fd()).ok()
                    })
                })
                .find_map(|ip| addresses.iter().copied().find(|&(_, addr)| addr == ip));
            Some(Self { addresses, route })
        }
    }

    pub(crate) async fn monitor(server: &str, guard: SharedGuard) -> Option<Network> {
        let peer = server.parse().ok().or_else(|| {
            let (host, port) = server.rsplit_once(':')?;
            if !host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
                return None;
            }
            Some(SocketAddr::new(
                Ipv4Addr::LOCALHOST.into(),
                port.parse().ok()?,
            ))
        });
        let mut baseline = Snapshot::read(peer, guard.clone()).await?;
        let (sender, receiver) = watch::channel(!baseline.addresses.is_empty());
        tokio::spawn(async move {
            let mut candidate = None;
            loop {
                tokio::select! {
                    _ = sender.closed() => return,
                    _ = tokio::time::sleep(Duration::from_secs(if candidate.is_some() { 1 } else { 3 })) => {}
                }
                let Some(next) = Snapshot::read(peer, guard.clone()).await else {
                    continue;
                };
                if baseline.moved(&next) {
                    if candidate
                        .as_ref()
                        .is_none_or(|previous: &Snapshot| previous.moved(&next))
                    {
                        candidate = Some(next);
                        continue;
                    }
                    sender.send_replace(!next.addresses.is_empty());
                }
                baseline = next;
                candidate = None;
            }
        });
        Some(receiver)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn alternate_addresses_and_lost_route_are_not_a_confirmed_handover() {
            let wifi = (2, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
            let wired = (3, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
            let before = Snapshot {
                addresses: [wifi].into(),
                route: Some(wifi),
            };
            assert!(!before.moved(&Snapshot {
                addresses: [wifi, wired].into(),
                route: Some(wifi)
            }));
            assert!(!before.moved(&Snapshot {
                addresses: [wifi].into(),
                route: None
            }));
            assert!(before.moved(&Snapshot {
                addresses: [wifi, wired].into(),
                route: Some(wired)
            }));
            assert!(before.moved(&Snapshot {
                addresses: [wired].into(),
                route: None
            }));
            assert!(before.moved(&Snapshot {
                addresses: [].into(),
                route: None
            }));
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use linux::monitor;

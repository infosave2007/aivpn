//! Правила ядра для DNS полного туннеля.
//!
//! Локальный релей клиента получает запросы к порту 53, которые уходят мимо
//! туннеля, и запросы к серверам из настроек системы. Сервер за маршрутизатором
//! оказывается за туннелем, где он не отвечает. Прочие запросы внутри туннеля
//! идут без изменений. Отдельные таблицы не меняют правила системы.

use crate::tunnel::Tunnel;
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr},
    process::Stdio,
    time::{Duration, Instant},
};

const LEASE: &str = "dns.lock";
const BUSY: &str = "DNS уже направлен в туннель другого клиента AIVPN";
const CHAIN: &str = "AIVPN_DNS";
/// Раньше правил NAT других программ на том же этапе, например Docker.
const PRIORITY: &str = "-101";

/// Больше серверов не бывает и в самых сложных настройках.
const MAX_SERVERS: usize = 16;

pub(super) struct Rules<'a> {
    pub(super) tun: &'a str,
    pub(super) ipv4: u16,
    pub(super) ipv6: Option<u16>,
    pub(super) mark: Option<u32>,
    pub(super) servers: &'a [Ipv4Addr],
    pub(super) system: &'a [IpAddr],
}

impl Rules<'_> {
    /// Порт релея, серверы внутри VPN и серверы системы для семейства адресов.
    fn family(&self, ipv6: bool) -> Option<(u16, Vec<String>, Vec<String>)> {
        let port = if ipv6 { self.ipv6? } else { self.ipv4 };
        let servers = if ipv6 { &[][..] } else { self.servers };
        let system = self.system.iter().filter(|ip| ip.is_ipv6() == ipv6);
        Some((
            port,
            servers.iter().map(ToString::to_string).collect(),
            system.map(ToString::to_string).collect(),
        ))
    }
}

pub(super) struct Redirect {
    lease: Option<std::fs::File>,
    legacy: bool,
    routes: Vec<[String; 3]>,
}

impl Redirect {
    pub(super) fn install(rules: Rules<'_>) -> io::Result<Self> {
        if rules.ipv4 < 1024
            || rules.ipv6.is_some_and(|port| port < 1024)
            || rules.servers.len() > MAX_SERVERS
            || rules.system.len() > MAX_SERVERS
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let lease = match super::session::open_lease(LEASE, BUSY) {
            Ok(mut file) => {
                // Непустой файл без блокировки означает аварийное завершение.
                file.write_all(b"1\n")?;
                Some(file)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(error),
            // В контейнере или на роутере каталога /run может не быть.
            Err(_) => None,
        };
        let mut redirect = Self {
            lease,
            legacy: false,
            routes: Vec::new(),
        };
        if let Err(first) = nft(&nft_rules(&rules)) {
            redirect.legacy = true;
            iptables_rules(&rules, &mut iptables)
                .map_err(|second| io::Error::other(format!("{first}; {second}")))?;
        }
        // Без IPv6 в VPN полный туннель отбрасывает его до правил NAT. Маршрут к
        // серверу DNS доводит запрос до них и исчезает вместе с TUN.
        for server in rules.system.iter().filter(|ip| ip.is_ipv6()) {
            let route = [format!("{server}/128"), "dev".into(), rules.tun.into()];
            if ipv6_route("add", &route) {
                redirect.routes.push(route);
            }
        }
        flush_resolved_cache();
        Ok(redirect)
    }
}

impl Drop for Redirect {
    fn drop(&mut self) {
        for route in &self.routes {
            ipv6_route("del", route);
        }
        if self.legacy {
            iptables_clear(&mut iptables);
        } else if let Err(error) = nft(&nft_clear()) {
            eprintln!("Сетевой помощник: правила DNS не сняты: {error}");
        }
        if let Some(lease) = &self.lease {
            let _ = lease.set_len(0);
        }
    }
}

/// Снимает правила, оставшиеся после SIGKILL помощника. Они вели бы запросы на
/// закрытый порт. Правила работающего клиента защищает блокировка файла.
pub(super) fn clear_stale() {
    if let Ok(lease) = super::session::open_lease(LEASE, BUSY) {
        if lease.metadata().is_ok_and(|meta| meta.len() > 0) {
            clear();
            let _ = lease.set_len(0);
        }
    }
}

pub(super) fn clear() {
    let _ = nft(&nft_clear());
    iptables_clear(&mut iptables);
}

fn nft_clear() -> String {
    // Удаление после add не дает ошибки, если таблицы еще нет.
    ["ip", "ip6"]
        .map(|family| format!("add table {family} aivpn_dns\ndelete table {family} aivpn_dns\n"))
        .concat()
}

fn nft_rules(rules: &Rules<'_>) -> String {
    let mut text = nft_clear();
    let tun = rules.tun;
    let mark = rules
        .mark
        .map_or_else(String::new, |mark| format!("meta mark 0x{mark:x} accept\n"));
    for (family, ipv6) in [("ip", false), ("ip6", true)] {
        let Some((port, servers, system)) = rules.family(ipv6) else {
            continue;
        };
        text.push_str(&format!(
            "table {family} aivpn_dns {{\n\
             chain output {{\n\
             type nat hook output priority {PRIORITY}; policy accept;\n\
             oifname \"lo\" accept\n\
             {mark}\
             oifname != \"{tun}\" udp dport 53 redirect to :{port}\n\
             oifname != \"{tun}\" tcp dport 53 redirect to :{port}\n"
        ));
        if !servers.is_empty() {
            let servers = servers.join(", ");
            text.push_str(&format!("{family} daddr {{ {servers} }} accept\n"));
        }
        if !system.is_empty() {
            let system = system.join(", ");
            for protocol in ["udp", "tcp"] {
                text.push_str(&format!(
                    "{family} daddr {{ {system} }} {protocol} dport 53 redirect to :{port}\n"
                ));
            }
        }
        text.push_str("}\n}\n");
    }
    text
}

/// Пакет правил применяется целиком или не меняет ничего.
fn nft(rules: &str) -> io::Result<()> {
    let mut child = Tunnel::net_admin_command("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| io::Error::other(format!("nft: {error}")))?;
    let written = child
        .stdin
        .take()
        .ok_or(io::ErrorKind::BrokenPipe)?
        .write_all(rules.as_bytes());
    let mut message = String::new();
    if let Some(errors) = child.stderr.take() {
        let _ = errors.take(4096).read_to_string(&mut message);
    }
    if !child.wait()?.success() {
        let line = message.lines().next().unwrap_or("rules rejected").trim();
        return Err(io::Error::other(format!("nft: {line}")));
    }
    written
}

fn ipv6_route(action: &str, route: &[String; 3]) -> bool {
    Tunnel::net_admin_command("ip")
        .args(["-6", "route", action])
        .args(route)
        .args(["proto", "242", "metric", "1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn iptables(program: &str, args: &[&str]) -> bool {
    Tunnel::net_admin_command(program)
        .args(["-t", "nat"])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn iptables_rules(
    rules: &Rules<'_>,
    run: &mut impl FnMut(&str, &[&str]) -> bool,
) -> io::Result<()> {
    iptables_clear(run);
    let mark = rules.mark.map(|mark| format!("0x{mark:x}"));
    for (program, ipv6) in [("iptables", false), ("ip6tables", true)] {
        let Some((port, servers, system)) = rules.family(ipv6) else {
            continue;
        };
        let port = port.to_string();
        let redirect = |target: &[&'static str], address: &str| {
            ["udp", "tcp"].map(|protocol| {
                let mut command = vec!["-A".to_owned(), CHAIN.into()];
                command.extend(target.iter().map(ToString::to_string));
                command.push(address.into());
                command.extend(
                    [
                        "-p",
                        protocol,
                        "--dport",
                        "53",
                        "-j",
                        "REDIRECT",
                        "--to-ports",
                        &port,
                    ]
                    .map(String::from),
                );
                command
            })
        };
        let accept = |condition: &[&str]| {
            let mut command = vec!["-A", CHAIN];
            command.extend(condition);
            command.extend(["-j", "RETURN"]);
            command.into_iter().map(String::from).collect::<Vec<_>>()
        };
        let mut commands = vec![vec!["-N".to_owned(), CHAIN.into()], accept(&["-o", "lo"])];
        if let Some(mark) = mark.as_deref() {
            commands.push(accept(&["-m", "mark", "--mark", mark]));
        }
        commands.extend(redirect(&["!", "-o"], rules.tun));
        commands.extend(servers.iter().map(|server| accept(&["-d", server])));
        commands.extend(system.iter().flat_map(|server| redirect(&["-d"], server)));
        commands.push(["-I", "OUTPUT", "1", "-j", CHAIN].map(String::from).into());
        for command in commands {
            let command: Vec<&str> = command.iter().map(String::as_str).collect();
            if !run(program, &command) {
                iptables_clear(run);
                return Err(io::Error::other(format!(
                    "{program}: cannot redirect DNS into the tunnel"
                )));
            }
        }
    }
    Ok(())
}

fn iptables_clear(run: &mut impl FnMut(&str, &[&str]) -> bool) {
    for program in ["iptables", "ip6tables"] {
        run(program, &["-D", "OUTPUT", "-j", CHAIN]);
        run(program, &["-F", CHAIN]);
        run(program, &["-X", CHAIN]);
    }
}

/// Ответы провайдера, полученные до подключения, больше не используются.
fn flush_resolved_cache() {
    if !std::path::Path::new("/run/systemd/resolve").is_dir() {
        return;
    }
    let Ok(mut child) = Tunnel::net_admin_command("resolvectl")
        .arg("flush-caches")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules<'a>(servers: &'a [Ipv4Addr], system: &'a [IpAddr]) -> Rules<'a> {
        Rules {
            tun: "tun7",
            ipv4: 40001,
            ipv6: Some(40002),
            mark: Some(0x8000_03e8),
            servers,
            system,
        }
    }

    #[test]
    fn rules_take_system_queries_and_leave_other_tunnel_traffic_alone() {
        let servers = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(10, 0, 0, 1)];
        let system: [IpAddr; 2] = [
            "10.8.0.53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ];
        let text = nft_rules(&rules(&servers, &system));
        for expected in [
            "delete table ip aivpn_dns\n",
            "delete table ip6 aivpn_dns\n",
            "oifname \"lo\" accept\nmeta mark 0x800003e8 accept\noifname != \"tun7\" udp dport 53 redirect to :40001\n",
            // Запросы самого релея не должны вернуться к нему.
            "ip daddr { 1.1.1.1, 10.0.0.1 } accept\nip daddr { 10.8.0.53 } udp dport 53 redirect to :40001\n",
            "ip6 daddr { 2001:db8::53 } tcp dport 53 redirect to :40002\n",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        let text = nft_rules(&Rules {
            ipv6: None,
            mark: None,
            ..rules(&[], &[])
        });
        assert!(!text.contains("table ip6 aivpn_dns {") && !text.contains("mark"));
        assert!(!text.contains("daddr"));

        let mut commands = Vec::new();
        iptables_rules(&rules(&servers, &system), &mut |program, args| {
            commands.push(format!("{program} {}", args.join(" ")));
            true
        })
        .unwrap();
        let position = |command: &str| {
            commands
                .iter()
                .position(|known| known == command)
                .unwrap_or_else(|| panic!("{command}\n{commands:#?}"))
        };
        position("iptables -A AIVPN_DNS ! -o tun7 -p udp --dport 53 -j REDIRECT --to-ports 40001");
        position(
            "ip6tables -A AIVPN_DNS -d 2001:db8::53 -p tcp --dport 53 -j REDIRECT --to-ports 40002",
        );
        assert!(
            position("iptables -A AIVPN_DNS -d 10.0.0.1 -j RETURN")
                < position(
                    "iptables -A AIVPN_DNS -d 10.8.0.53 -p udp --dport 53 -j REDIRECT --to-ports 40001"
                )
        );
    }

    #[test]
    fn failed_iptables_setup_removes_every_added_rule() {
        let mut present = Vec::new();
        let result = iptables_rules(&rules(&[], &[]), &mut |program, args| {
            // ip6tables без поддержки NAT отклоняет перенаправление.
            if program == "ip6tables" && args.contains(&"REDIRECT") {
                return false;
            }
            match args[0] {
                "-N" => present.push(program.to_owned()),
                "-X" => present.retain(|known| known != program),
                _ => {}
            }
            true
        });
        assert!(result.is_err());
        assert!(present.is_empty(), "{present:?}");
    }
}

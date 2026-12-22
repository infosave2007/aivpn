//! Правила ядра для DNS полного туннеля.
//!
//! Запросы к порту 53, которые уходят не в туннель и не на loopback, получает
//! локальный релей клиента. Отдельные таблицы не меняют правила системы.

use crate::tunnel::Tunnel;
use std::{
    io::{self, Read, Write},
    process::Stdio,
    time::{Duration, Instant},
};

const LEASE: &str = "dns.lock";
const BUSY: &str = "DNS уже направлен в туннель другого клиента AIVPN";
const CHAIN: &str = "AIVPN_DNS";
/// Раньше правил NAT других программ на том же этапе, например Docker.
const PRIORITY: &str = "-101";

pub(super) struct Redirect {
    lease: Option<std::fs::File>,
    legacy: bool,
}

impl Redirect {
    pub(super) fn install(
        tun: &str,
        ipv4: u16,
        ipv6: Option<u16>,
        mark: Option<u32>,
    ) -> io::Result<Self> {
        if ipv4 < 1024 || ipv6.is_some_and(|port| port < 1024) {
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
        };
        if let Err(first) = nft(&nft_rules(tun, ipv4, ipv6, mark)) {
            redirect.legacy = true;
            iptables_rules(tun, ipv4, ipv6, mark, &mut iptables)
                .map_err(|second| io::Error::other(format!("{first}; {second}")))?;
        }
        flush_resolved_cache();
        Ok(redirect)
    }
}

impl Drop for Redirect {
    fn drop(&mut self) {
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

fn nft_rules(tun: &str, ipv4: u16, ipv6: Option<u16>, mark: Option<u32>) -> String {
    let mut rules = nft_clear();
    let mark = mark.map_or_else(String::new, |mark| format!("meta mark 0x{mark:x} accept\n"));
    for (family, port) in [("ip", Some(ipv4)), ("ip6", ipv6)] {
        let Some(port) = port else { continue };
        rules.push_str(&format!(
            "table {family} aivpn_dns {{\n\
             chain output {{\n\
             type nat hook output priority {PRIORITY}; policy accept;\n\
             oifname {{ \"lo\", \"{tun}\" }} accept\n\
             {mark}\
             udp dport 53 redirect to :{port}\n\
             tcp dport 53 redirect to :{port}\n\
             }}\n}}\n"
        ));
    }
    rules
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
    tun: &str,
    ipv4: u16,
    ipv6: Option<u16>,
    mark: Option<u32>,
    run: &mut impl FnMut(&str, &[&str]) -> bool,
) -> io::Result<()> {
    iptables_clear(run);
    let mark = mark.map(|mark| format!("0x{mark:x}"));
    for (program, port) in [("iptables", Some(ipv4)), ("ip6tables", ipv6)] {
        let Some(port) = port.map(|port| port.to_string()) else {
            continue;
        };
        let mut commands: Vec<Vec<&str>> = vec![
            vec!["-N", CHAIN],
            vec!["-A", CHAIN, "-o", "lo", "-j", "RETURN"],
            vec!["-A", CHAIN, "-o", tun, "-j", "RETURN"],
        ];
        if let Some(mark) = mark.as_deref() {
            commands.push(vec![
                "-A", CHAIN, "-m", "mark", "--mark", mark, "-j", "RETURN",
            ]);
        }
        for protocol in ["udp", "tcp"] {
            commands.push(vec![
                "-A",
                CHAIN,
                "-p",
                protocol,
                "--dport",
                "53",
                "-j",
                "REDIRECT",
                "--to-ports",
                &port,
            ]);
        }
        commands.push(vec!["-I", "OUTPUT", "1", "-j", CHAIN]);
        for command in commands {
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

    #[test]
    fn rules_leave_the_tunnel_loopback_and_transport_alone() {
        let rules = nft_rules("tun7", 40001, Some(40002), Some(0x8000_03e8));
        for expected in [
            "delete table ip aivpn_dns\n",
            "delete table ip6 aivpn_dns\n",
            "oifname { \"lo\", \"tun7\" } accept\nmeta mark 0x800003e8 accept\nudp dport 53 redirect to :40001\n",
            "tcp dport 53 redirect to :40002\n",
        ] {
            assert!(rules.contains(expected), "{expected}\n{rules}");
        }
        let rules = nft_rules("tun7", 40001, None, None);
        assert!(!rules.contains("table ip6 aivpn_dns {") && !rules.contains("mark"));
    }

    #[test]
    fn failed_iptables_setup_removes_every_added_rule() {
        let mut present = Vec::new();
        let result = iptables_rules("tun7", 40001, Some(40002), None, &mut |program, args| {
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

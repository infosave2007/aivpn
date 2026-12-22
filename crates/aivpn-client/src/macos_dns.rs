//! DNS полного туннеля macOS.
//!
//! Серверы регистрируются временной записью в хранилище конфигурации системы:
//! она исчезает вместе с процессом scutil, который ее создал. Настройки сетевых
//! служб в «Системных настройках» не меняются. Если сервер туннеля не отвечает,
//! macOS опрашивает остальные, поэтому порт 53 мимо туннеля закрывает PF.
//!
//! Всем этим владеет процесс `__macos-route-guard`, а не сам клиент.

use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::unix::process::CommandExt,
    process::{Child, ChildStdin, Command, Stdio},
    time::{Duration, Instant},
};

const SCUTIL: &str = "/usr/sbin/scutil";
const PFCTL: &str = "/sbin/pfctl";
/// Вложен в якорь, который уже подключен в `/etc/pf.conf` каждой macOS.
const ANCHOR: &str = "com.apple/aivpn_dns";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) interface: String,
    /// Пустой список возвращает DNS системы.
    pub(crate) servers: Vec<Ipv4Addr>,
}

pub(crate) struct TunnelDns {
    // Порядок полей задает порядок восстановления: сначала открыть порт 53.
    block: Option<LeakBlock>,
    resolver: Option<Resolver>,
}

impl TunnelDns {
    pub(crate) fn apply(settings: &Settings) -> io::Result<Option<Self>> {
        if settings.servers.is_empty() {
            return Ok(None);
        }
        if !settings.interface.starts_with("utun")
            || !settings
                .interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
            || settings.interface.len() > 15
        {
            return Err(io::Error::other("Недопустимое имя интерфейса DNS"));
        }
        // Сначала рабочий DNS в туннеле, затем запрет остальных.
        let resolver = Resolver::register(settings)?;
        let block = LeakBlock::install(&settings.interface)?;
        flush_cache();
        Ok(Some(Self {
            block: Some(block),
            resolver: Some(resolver),
        }))
    }
}

impl Drop for TunnelDns {
    fn drop(&mut self) {
        drop(self.block.take());
        drop(self.resolver.take());
        flush_cache();
    }
}

/// scutil держит сеанс хранилища, пока открыт его стандартный ввод.
struct Resolver {
    child: Child,
    input: Option<ChildStdin>,
}

impl Resolver {
    fn key(interface: &str) -> String {
        format!("State:/Network/Service/aivpn-{interface}/DNS")
    }

    fn script(settings: &Settings) -> String {
        let servers = settings
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        // Пустой домен делает серверы общими для всех имен. Порядок ставит их
        // раньше других VPN, чьи серверы DNS из полного туннеля недоступны.
        format!(
            "d.init\nd.add ServerAddresses * {servers}\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchOrders * # 1000\nadd {} temporary\n",
            Self::key(&settings.interface)
        )
    }

    fn register(settings: &Settings) -> io::Result<Self> {
        let mut child = Command::new(SCUTIL)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let input = child.stdin.take();
        let mut resolver = Self { child, input };
        let input = resolver.input.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        input.write_all(Self::script(settings).as_bytes())?;
        input.flush()?;
        // scutil не сообщает об ошибке кодом возврата, проверяем саму запись.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !Self::registered(settings)? {
            if Instant::now() >= deadline || resolver.child.try_wait()?.is_some() {
                return Err(io::Error::other("macOS не приняла настройки DNS туннеля"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(resolver)
    }

    fn registered(settings: &Settings) -> io::Result<bool> {
        let output = run(
            SCUTIL,
            &[],
            &format!("show {}\nquit\n", Self::key(&settings.interface)),
        )?;
        Ok(settings
            .servers
            .iter()
            .all(|server| output.contains(&format!(": {server}\n"))))
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Снимает запрет, даже если принудительно завершены сразу все процессы AIVPN.
/// Иначе порт 53 остался бы закрытым до следующего подключения.
struct Watchdog {
    child: Child,
}

impl Watchdog {
    fn start() -> io::Result<Self> {
        let script = format!("trap '' HUP INT TERM; read -r _; {PFCTL} -a {ANCHOR} -F rules");
        // Ввод закрывается вместе с этим процессом, и read возвращает управление.
        let child = Command::new("/bin/sh")
            .args(["-c", &script])
            .env_clear()
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self { child })
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        // Следующая установка не должна встретить запоздалую очистку.
        let _ = self.child.wait();
    }
}

struct LeakBlock {
    /// Ссылка на включенный PF. Другие программы держат свои.
    token: Option<String>,
    _watchdog: Watchdog,
}

impl LeakBlock {
    fn rules(interface: &str) -> String {
        let port = "proto { tcp udp } from any to any port 53";
        format!(
            "pass out quick on lo0 {port}\npass out quick on {interface} {port}\nblock return out quick {port}\n"
        )
    }

    fn install(interface: &str) -> io::Result<Self> {
        if !run(PFCTL, &["-s", "rules"], "")?.contains("anchor \"com.apple/*\"") {
            // Без основного набора правил якорь не проверяется. Чужой набор
            // не заменяется, пустой загружается из системного файла.
            if !run(PFCTL, &["-s", "rules"], "")?.trim().is_empty() {
                return Err(io::Error::other(
                    "В правилах PF нет системного якоря com.apple",
                ));
            }
            run(PFCTL, &["-f", "/etc/pf.conf"], "")?;
        }
        let mut block = Self {
            token: None,
            _watchdog: Watchdog::start()?,
        };
        run(PFCTL, &["-a", ANCHOR, "-f", "-"], &Self::rules(interface))?;
        let enabled = run(PFCTL, &["-E"], "")?;
        block.token = enabled
            .lines()
            .find_map(|line| line.trim().strip_prefix("Token : "))
            .map(|token| token.trim().to_owned());
        if block.token.is_none() {
            return Err(io::Error::other("PF не подтвердил включение"));
        }
        Ok(block)
    }
}

impl Drop for LeakBlock {
    fn drop(&mut self) {
        clear_stale();
        if let Some(token) = self.token.take() {
            let _ = run(PFCTL, &["-X", &token], "");
        }
    }
}

pub(crate) fn clear_stale() {
    let _ = run(PFCTL, &["-a", ANCHOR, "-F", "rules"], "");
}

/// Ответы, полученные до подключения или внутри VPN, больше не используются.
fn flush_cache() {
    let _ = run("/usr/bin/dscacheutil", &["-flushcache"], "");
    let _ = run("/usr/bin/killall", &["-HUP", "mDNSResponder"], "");
}

/// Возвращает общий вывод: pfctl пишет сведения и в stdout, и в stderr.
fn run(program: &str, args: &[&str], input: &str) -> io::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // Программа может завершиться, не читая ввод.
        let _ = stdin.write_all(input.as_bytes());
    }
    let mut text = String::new();
    if let Some(stdout) = child.stdout.take() {
        stdout.take(1024 * 1024).read_to_string(&mut text)?;
    }
    let mut errors = String::new();
    if let Some(stderr) = child.stderr.take() {
        stderr.take(64 * 1024).read_to_string(&mut errors)?;
    }
    if !child.wait()?.success() {
        let line = errors
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .unwrap_or("unknown error");
        return Err(io::Error::other(format!("{program}: {}", line.trim())));
    }
    text.push_str(&errors);
    Ok(text)
}

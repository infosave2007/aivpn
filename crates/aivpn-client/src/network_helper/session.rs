use crate::{
    kill_switch::KillSwitch,
    network_session::{Reply, Request, MAX_REQUEST},
};
use aivpn_desktop_agent::unix::LocalStream;
use std::{
    io::{self, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixListener},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tun::AbstractDevice;

struct SocketPath(PathBuf);
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Device {
    device: tun::Device,
    name: String,
    network: aivpn_common::network_config::ClientNetworkConfig,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn validate(
    name: &str,
    network: &aivpn_common::network_config::ClientNetworkConfig,
) -> io::Result<()> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(invalid("Недопустимое имя TUN"));
    }
    network.validate().map_err(io::Error::other)
}

fn run_request(
    request: Request,
    device: &mut Option<Device>,
    firewall: &mut Option<KillSwitch>,
    routes: &mut Option<crate::transport_routes::TransportRoutes>,
    descriptors: &[OwnedFd],
) -> io::Result<(Vec<(String, i32)>, Option<OwnedFd>)> {
    let expected = usize::from(matches!(request, Request::MarkSocket { .. }));
    if descriptors.len() != expected {
        return Err(invalid("Неподтвержденное число дескрипторов запроса"));
    }
    match request {
        Request::MarkSocket { mark } => {
            if mark == 0 {
                return Err(invalid("Нулевая метка транспорта"));
            }
            let socket = descriptors[0].as_raw_fd();
            let mut domain: libc::c_int = 0;
            let mut length = std::mem::size_of_val(&domain) as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    socket,
                    libc::SOL_SOCKET,
                    libc::SO_DOMAIN,
                    (&mut domain as *mut libc::c_int).cast(),
                    &mut length,
                )
            } < 0
                || !matches!(domain, libc::AF_INET | libc::AF_INET6)
            {
                return Err(invalid("Ожидался сетевой сокет транспорта"));
            }
            if unsafe {
                libc::setsockopt(
                    socket,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    (&mark as *const u32).cast(),
                    std::mem::size_of_val(&mark) as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok((Vec::new(), None))
        }
        Request::Transport { mark } => {
            *routes = None;
            if let Some(mark) = mark {
                *routes = Some(crate::transport_routes::TransportRoutes::install(mark)?);
            }
            Ok((Vec::new(), None))
        }
        Request::Create { name, network } => {
            validate(&name, &network)?;
            if device.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "TUN сеанса уже открыт",
                ));
            }
            let c_name = std::ffi::CString::new(name.as_str()).map_err(io::Error::other)?;
            if unsafe { libc::if_nametoindex(c_name.as_ptr()) } != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Чужой или еще работающий интерфейс не подключается",
                ));
            }
            let mut config = tun::Configuration::default();
            config.tun_name(&name);
            config.platform_config(|value| {
                value.ensure_root_privileges(false);
            });
            let native = tun::create(&config).map_err(io::Error::other)?;
            let raw = unsafe { libc::fcntl(native.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
            *device = Some(Device {
                device: native,
                name,
                network,
            });
            Ok((Vec::new(), Some(descriptor)))
        }
        Request::Configure {} => {
            let current = device
                .as_mut()
                .ok_or_else(|| invalid("TUN еще не создан"))?;
            let mut config = tun::Configuration::default();
            config
                .address(current.network.client_ip)
                .netmask(current.network.netmask())
                .mtu(current.network.mtu)
                .up();
            current
                .device
                .configure(&config)
                .map_err(io::Error::other)?;
            Ok((Vec::new(), None))
        }
        Request::Release {} => {
            *routes = None;
            *device = None;
            Ok((Vec::new(), None))
        }
        Request::Ip { batch } => {
            if batch.len() > MAX_REQUEST {
                return Err(invalid("Превышен размер команд сети"));
            }
            let commands = super::batch::parse_batch(&batch).map_err(io::Error::other)?;
            let mut statuses = Vec::with_capacity(commands.len());
            for command in commands {
                let status = crate::Tunnel::net_admin_command("ip")
                    .args(command.argv)
                    .status()?;
                statuses.push((command.name, status.code().unwrap_or(-1)));
            }
            Ok((statuses, None))
        }
        Request::Firewall { name, peer, mark } => {
            if !device.as_ref().is_some_and(|value| value.name == name) || mark == Some(0) {
                return Err(invalid("Firewall не принадлежит открытому TUN"));
            }
            let mut protection = KillSwitch::new(name, peer.to_string());
            if let Some(mark) = mark {
                protection = protection.with_mark(mark);
            }
            let result = protection.activate().map_err(io::Error::other);
            *firewall = Some(protection);
            result?;
            Ok((Vec::new(), None))
        }
        Request::ClearFirewall {} => {
            if let Some(mut protection) = firewall.take() {
                protection.deactivate();
            }
            Ok((Vec::new(), None))
        }
        Request::OperatorClear {} => {
            KillSwitch::clear_for_operator().map_err(io::Error::other)?;
            *firewall = None;
            Ok((Vec::new(), None))
        }
        Request::Stop {} => Ok((Vec::new(), None)),
    }
}

pub(super) fn serve() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Для сетевого помощника нужны права root",
        ));
    }
    let parent = unsafe { libc::getppid() };
    if parent <= 1 {
        return Err(invalid("Нет процесса владельца"));
    }
    let status = std::fs::read_to_string(format!("/proc/{parent}/status"))?;
    let owner_uid: u32 = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Uid:")
                .and_then(|value| value.split_whitespace().nth(1))
        })
        .ok_or_else(|| invalid("Нет UID владельца"))?
        .parse()
        .map_err(io::Error::other)?;
    if let Some(uid) = std::env::var_os("PKEXEC_UID") {
        if uid.to_str().and_then(|s| s.parse::<u32>().ok()) != Some(owner_uid) {
            return Err(invalid("Не совпал владелец разрешения Polkit"));
        }
    }
    let directory = Path::new("/run/aivpn-network");
    if !directory.exists() {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o711).create(directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    for part in directory.ancestors() {
        let meta = std::fs::symlink_metadata(part)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(invalid("Небезопасный каталог сетевого канала"));
        }
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o711))?;
    let path = SocketPath(directory.join(format!("{:032x}.sock", rand::random::<u128>())));
    let listener = UnixListener::bind(&path.0)?;
    std::fs::set_permissions(&path.0, std::fs::Permissions::from_mode(0o600))?;
    let c_path =
        std::ffi::CString::new(path.0.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    if unsafe { libc::chown(c_path.as_ptr(), owner_uid, u32::MAX) } < 0 {
        return Err(io::Error::last_os_error());
    }
    println!("{}", path.0.display());
    std::io::stdout().flush()?;
    let sink = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    if unsafe { libc::dup2(sink.as_raw_fd(), libc::STDOUT_FILENO) } < 0 {
        return Err(io::Error::last_os_error());
    }
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let socket = loop {
        if unsafe { libc::getppid() } != parent || Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Владелец не подключился к помощнику",
            ));
        }
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(error) => return Err(error),
        }
    };
    let watch = socket.try_clone()?;
    let mut stream = LocalStream::new(socket);
    let credentials = stream.peer_credentials()?;
    if credentials.uid != owner_uid || credentials.pid.get() != parent as u32 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Чужой владелец сетевого канала",
        ));
    }
    let owner_process = stream.peer_process().ok();
    drop(path);
    let mut device = None;
    let mut firewall = None;
    let mut routes = None;
    loop {
        if unsafe { libc::getppid() } != parent {
            break;
        }
        let mut events = vec![libc::pollfd {
            fd: watch.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        if let Some(owner) = &owner_process {
            events.push(libc::pollfd {
                fd: owner.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let timeout = if owner_process.is_some() { -1 } else { 1000 };
        let ready =
            unsafe { libc::poll(events.as_mut_ptr(), events.len() as libc::nfds_t, timeout) };
        if events.get(1).is_some_and(|event| event.revents != 0) {
            break;
        }
        if ready < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        if ready == 0 {
            continue;
        }
        let frame = match stream.receive(Some(Duration::from_secs(5))) {
            Ok(frame) => frame,
            Err(_) => break,
        };
        if frame.payload.len() > MAX_REQUEST || frame.descriptors.len() > 1 {
            return Err(invalid("Недопустимый сетевой запрос"));
        }
        let request: Request = serde_json::from_slice(&frame.payload)?;
        let stop = matches!(request, Request::Stop {});
        let (reply, descriptor) = match run_request(
            request,
            &mut device,
            &mut firewall,
            &mut routes,
            &frame.descriptors,
        ) {
            Ok((statuses, descriptor)) => (
                Reply {
                    error: None,
                    statuses,
                },
                descriptor,
            ),
            Err(error) => (
                Reply {
                    error: Some(error.to_string()),
                    statuses: Vec::new(),
                },
                None,
            ),
        };
        let handles: Vec<_> = descriptor
            .as_ref()
            .map(|fd| fd.as_fd())
            .into_iter()
            .collect();
        let sent = stream.send(&serde_json::to_vec(&reply)?, &handles);
        if stop {
            break;
        }
        sent?;
    }
    Ok(())
}

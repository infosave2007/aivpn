//! Только служба создает сеанс и связывает приватный канал с собственным Child.
use super::{backend::NetworkAssignment, LinuxRoutingBackend};
use crate::{
    control::Control,
    protocol::{BackendState, Request, Response},
    state::StateDirectory,
    unix::LocalStream,
};
use aivpn_desktop_policy::{Authority, ProfileAssignment, ProfileLease};
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct WorkerConfiguration {
    connection: serde_json::Value,
    peer: SocketAddr,
}
impl WorkerConfiguration {
    /// Путь выбирает конфигурация службы, документ GUI его не содержит.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
            || metadata.len() > 65536
        {
            return Err(denied());
        }
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err(denied());
        }
        let connection: serde_json::Value = serde_json::from_slice(&bytes)?;
        let peer = connection["s"]
            .as_str()
            .ok_or_else(denied)?
            .parse()
            .map_err(|_| denied())?;
        Ok(Self { connection, peer })
    }
}

#[derive(Debug)]
pub enum WorkerProgress {
    Idle,
    Reconnecting,
    TransportRegistered { cookie: u64 },
    Assigned { generation: u64 },
    Disconnected,
    Exited,
}
#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
enum WorkerEvent {
    Transport {
        generation: u64,
        peer: SocketAddr,
    },
    Assignment {
        generation: u64,
        network: NetworkAssignment,
    },
    Reconnecting {
        generation: u64,
    },
    Disconnected {
        generation: u64,
    },
}
impl WorkerEvent {
    fn generation(&self) -> u64 {
        match self {
            Self::Transport { generation, .. }
            | Self::Assignment { generation, .. }
            | Self::Reconnecting { generation }
            | Self::Disconnected { generation } => *generation,
        }
    }
}

struct WorkerHome(PathBuf);
impl Drop for WorkerHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Session {
    generation: u64,
    lease: ProfileLease,
    profile: String,
    authority: Authority,
    child: Child,
    pidfd: OwnedFd,
    monitor: OwnedFd,
    channel: LocalStream,
    peer: SocketAddr,
    _home: WorkerHome,
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub struct LinuxCoordinator {
    control: Control<StateDirectory, LinuxRoutingBackend>,
    session: Option<Session>,
    next: u64,
}
impl LinuxCoordinator {
    pub fn new(control: Control<StateDirectory, LinuxRoutingBackend>) -> Self {
        Self {
            control,
            session: None,
            next: 0,
        }
    }
    pub fn handle(&mut self, authority: &Authority, request: Request) -> Response {
        self.control.handle(authority, request)
    }
    pub fn backend_state(&self) -> BackendState {
        self.control.backend_state()
    }
    pub fn publication(&mut self) -> Option<(u64, u64, u32, [u8; 32])> {
        self.control.backend_and_state().1.publication()
    }
    pub fn worker_pid(&self) -> Option<u32> {
        self.session.as_ref().map(|s| s.child.id())
    }
    pub fn start_profile(
        &mut self,
        profile: &str,
        authority: &Authority,
        configuration: WorkerConfiguration,
    ) -> io::Result<u32> {
        self.stop_profile()?;
        let lease = self
            .control
            .begin_profile_session(profile, authority)
            .map_err(|_| denied())?;
        let result = (|| {
            let (state, backend) = self.control.backend_and_state();
            let tunnel = backend.begin_path(state, profile)?;
            let descriptor = tunnel.duplicate_descriptor()?;
            let name = tunnel.name().to_owned();
            self.next = self.next.checked_add(1).ok_or_else(denied)?;
            let mut session = spawn(lease.clone(), configuration.peer, self.next)?;
            let restricted = session.channel.receive(Some(Duration::from_secs(10)))?;
            if restricted.payload != b"RESTRICTED" || !restricted.descriptors.is_empty() {
                return Err(denied());
            }
            verify_restricted(&mut session)?;
            session.channel.send(&serde_json::to_vec(&serde_json::json!({"name":name,"generation":session.generation,"connection":configuration.connection}))?,&[descriptor.as_fd()])?;
            session.profile = profile.into();
            session.authority = authority.clone();
            Ok::<_, io::Error>(session)
        })();
        match result {
            Ok(session) => {
                let pid = session.child.id();
                self.session = Some(session);
                Ok(pid)
            }
            Err(error) => {
                let _ = self.control.backend_and_state().1.revoke_transports();
                let _ = self.control.disconnect_profile_session(&lease);
                Err(error)
            }
        }
    }
    pub fn stop_profile(&mut self) -> io::Result<()> {
        if let Some(session) = self.session.take() {
            let revoked = self.control.backend_and_state().1.revoke_transports();
            let result = self
                .control
                .disconnect_profile_session(&session.lease)
                .map_err(|_| denied());
            drop(session);
            revoked.and(result)?;
        }
        Ok(())
    }
    pub fn step(&mut self, timeout: Duration) -> io::Result<WorkerProgress> {
        let maintenance = (|| {
            self.control.backend_and_state().1.maintain()?;
            self.control.backend_and_state().1.refresh_transport()
        })();
        if let Err(error) = maintenance {
            let _ = self.stop_profile();
            return Err(error);
        }
        let Some(mut session) = self.session.take() else {
            return Ok(WorkerProgress::Idle);
        };
        let result = self.step_session(&mut session, timeout);
        match &result {
            Ok(WorkerProgress::Disconnected | WorkerProgress::Exited) | Err(_) => {
                let _ = self.control.backend_and_state().1.revoke_transports();
                let _ = self.control.disconnect_profile_session(&session.lease);
            }
            _ => self.session = Some(session),
        }
        result
    }
    fn step_session(
        &mut self,
        session: &mut Session,
        timeout: Duration,
    ) -> io::Result<WorkerProgress> {
        let mut fds = [
            libc::pollfd {
                fd: session.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: session.monitor.as_raw_fd(),
                events: libc::POLLIN | libc::POLLRDHUP,
                revents: 0,
            },
        ];
        let result =
            unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout.as_millis().min(5000) as i32) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result == 0 {
            return Ok(WorkerProgress::Idle);
        }
        if fds[0].revents != 0
            || fds[1].revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR) != 0
        {
            return Ok(WorkerProgress::Exited);
        }
        verify_restricted(session)?;
        self.control
            .state()
            .profiles()
            .session_profile(&session.lease)
            .map_err(|_| denied())?;
        let frame = session.channel.receive(None)?;
        let event: WorkerEvent = serde_json::from_slice(&frame.payload)?;
        if event.generation() != session.generation {
            return Err(denied());
        }
        let mut response = b"ACK".to_vec();
        let progress = match event {
            WorkerEvent::Transport { peer, .. } => {
                if peer != session.peer || frame.descriptors.len() != 1 {
                    return Err(denied());
                }
                let descriptor = frame.descriptors.into_iter().next().unwrap();
                let validated = super::transport::ValidatedTransport::inspect(
                    descriptor,
                    peer,
                    session.child.id(),
                    self.control.backend_and_state().1.tunnel()?.verify()?,
                )?;
                let cookie = validated.cookie();
                self.control
                    .backend_and_state()
                    .1
                    .register_transport(validated)?;
                WorkerProgress::TransportRegistered { cookie }
            }
            WorkerEvent::Assignment { network, .. } => {
                if !frame.descriptors.is_empty() {
                    return Err(denied());
                }
                let identity = self.control.backend_and_state().1.tunnel()?.verify()?;
                self.control
                    .backend_and_state()
                    .1
                    .confirm_assignment(network)?;
                let generation = self
                    .control
                    .assign_profile(
                        &session.lease,
                        ProfileAssignment {
                            interface_id: identity.device_identity.get(),
                            ipv4: network.client_ip,
                            ipv6: None,
                        },
                    )
                    .map_err(|error| {
                        io::Error::other(format!(
                            "Назначение Control {error:?}: {}",
                            self.control
                                .backend_and_state()
                                .1
                                .last_failure()
                                .unwrap_or("backend не сообщил ошибку")
                        ))
                    })?;
                WorkerProgress::Assigned { generation }
            }
            WorkerEvent::Reconnecting { .. } => {
                if !frame.descriptors.is_empty() {
                    return Err(denied());
                }
                let revoked = self.control.backend_and_state().1.revoke_transports();
                let disconnected = self
                    .control
                    .disconnect_profile_session(&session.lease)
                    .map_err(|_| denied());
                revoked.and(disconnected)?;
                session.lease = self
                    .control
                    .begin_profile_session(&session.profile, &session.authority)
                    .map_err(|_| denied())?;
                session.generation = session.generation.checked_add(1).ok_or_else(denied)?;
                response =
                    serde_json::to_vec(&serde_json::json!({"next_generation":session.generation}))?;
                WorkerProgress::Reconnecting
            }
            WorkerEvent::Disconnected { .. } => {
                if !frame.descriptors.is_empty() {
                    return Err(denied());
                }
                WorkerProgress::Disconnected
            }
        };
        session.channel.send(&response, &[])?;
        Ok(progress)
    }
}

fn spawn(lease: ProfileLease, peer: SocketAddr, number: u64) -> io::Result<Session> {
    for parent in ["/", "/usr", "/usr/libexec"] {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    let original = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/usr/libexec/aivpn-packet-worker")?;
    let image = reserve_worker_image(&original)?;
    let metadata = original.metadata()?;
    drop(original);
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o7022 != 0
        || metadata.mode() & 0o111 == 0
        || metadata.nlink() != 1
    {
        return Err(denied());
    }
    let home = PathBuf::from(format!("/run/aivpn-worker-{}-{number}", std::process::id()));
    fs::create_dir(&home)?;
    let home = WorkerHome(home);
    fs::set_permissions(&home.0, fs::Permissions::from_mode(0o700))?;
    let home_c =
        std::ffi::CString::new(home.0.to_str().ok_or_else(denied)?).map_err(|_| denied())?;
    if unsafe { libc::chown(home_c.as_ptr(), 65532, 65532) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let (parent, child_channel) = UnixStream::pair()?;
    let control = child_channel.as_raw_fd();
    let monitor = parent.as_fd().try_clone_to_owned()?;
    let mut command = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()));
    command
        .env_clear()
        .env("HOME", &home.0)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(control, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 4u32) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgroups(0, std::ptr::null()) < 0 {
                return Err(io::Error::last_os_error());
            }
            for capability in 0..64 {
                if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) < 0
                    && io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
                {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::setresgid(65532, 65532, 65532) < 0
                || libc::setresuid(65532, 65532, 65532) < 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    drop(child_channel);
    drop(image);
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as i32;
    if raw < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::last_os_error());
    }
    Ok(Session {
        generation: 1,
        lease,
        profile: String::new(),
        authority: Authority {
            user: aivpn_desktop_policy::Owner::LinuxUser { uid: 0 },
            machine_admin: false,
        },
        child,
        pidfd: unsafe { OwnedFd::from_raw_fd(raw) },
        monitor,
        channel: LocalStream::new(parent),
        peer,
        _home: home,
    })
}
fn verify_restricted(session: &mut Session) -> io::Result<()> {
    if session.child.try_wait()?.is_some() {
        return Err(denied());
    }
    let status = fs::read_to_string(format!("/proc/{}/status", session.child.id()))?;
    for (key, expected) in [
        ("Uid:", "65532 65532 65532 65532"),
        ("Gid:", "65532 65532 65532 65532"),
        ("Groups:", ""),
        ("NoNewPrivs:", "1"),
        ("Seccomp:", "2"),
        ("CapInh:", "0000000000000000"),
        ("CapPrm:", "0000000000000000"),
        ("CapEff:", "0000000000000000"),
        ("CapBnd:", "0000000000000000"),
        ("CapAmb:", "0000000000000000"),
    ] {
        let actual = status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .ok_or_else(denied)?
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if actual != expected {
            return Err(denied());
        }
    }
    Ok(())
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Не подтвержден собственный ограниченный работник или его сеанс",
    )
}

fn reserve_worker_image(file: &File) -> io::Result<OwnedFd> {
    let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;
    #[test]
    fn worker_image_survives_descriptor_three_collision() {
        if std::env::var_os("AIVPN_FD_COLLISION_CHILD").is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "linux::coordinator::tests::worker_image_survives_descriptor_three_collision",
                    "--nocapture",
                ])
                .env("AIVPN_FD_COLLISION_CHILD", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let path = std::env::temp_dir().join(format!("aivpn-image-fd-{}", std::process::id()));
        let original = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut &original, b"held-image").unwrap();
        let raw = original.into_raw_fd();
        if raw != 3 {
            assert_eq!(unsafe { libc::dup2(raw, 3) }, 3);
            unsafe {
                libc::close(raw);
            }
        }
        let original = unsafe { File::from_raw_fd(3) };
        let image = reserve_worker_image(&original).unwrap();
        assert!(image.as_raw_fd() >= 64);
        let (channel, _peer) = UnixStream::pair().unwrap();
        assert_eq!(unsafe { libc::dup2(channel.as_raw_fd(), 3) }, 3);
        let mut bytes = [0u8; 10];
        assert_eq!(
            unsafe { libc::pread(image.as_raw_fd(), bytes.as_mut_ptr().cast(), 10, 0) },
            10
        );
        assert_eq!(&bytes, b"held-image");
        fs::remove_file(path).unwrap();
    }
}

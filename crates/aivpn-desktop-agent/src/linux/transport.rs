use super::InterfaceIdentity;
use std::{
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, OwnedFd},
};

/// Возникает только из FD собственного приватного канала после проверки Child.
pub(crate) struct ValidatedTransport {
    pub(super) fd: OwnedFd,
    pub(super) cookie: u64,
    pub(super) netns: u64,
    pub(super) device: u64,
    pub(super) peer: SocketAddr,
    pub(super) pid: u32,
}
impl ValidatedTransport {
    pub(crate) fn cookie(&self) -> u64 {
        self.cookie
    }
    pub(crate) fn verify_lifetime(&self) -> io::Result<()> {
        if property::<u64>(&self.fd, libc::SO_COOKIE)? != self.cookie
            || property::<u64>(&self.fd, libc::SO_NETNS_COOKIE)? != self.netns
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn inspect(
        fd: OwnedFd,
        peer: SocketAddr,
        pid: u32,
        interface: InterfaceIdentity,
    ) -> io::Result<Self> {
        let SocketAddr::V4(peer4) = peer else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let mut local: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of_val(&local) as u32;
        if unsafe {
            libc::getsockname(
                fd.as_raw_fd(),
                (&mut local as *mut libc::sockaddr_in).cast(),
                &mut length,
            )
        } < 0
            || length as usize != std::mem::size_of_val(&local)
            || local.sin_family != libc::AF_INET as u16
            || local.sin_port != 0
            || local.sin_addr.s_addr != 0
        {
            return Err(invalid());
        }
        if unsafe {
            libc::getpeername(
                fd.as_raw_fd(),
                (&mut local as *mut libc::sockaddr_in).cast(),
                &mut length,
            )
        } == 0
        {
            return Err(invalid());
        }
        if property::<i32>(&fd, libc::SO_TYPE)? != libc::SOCK_DGRAM
            || property::<i32>(&fd, libc::SO_PROTOCOL)? != libc::IPPROTO_UDP
        {
            return Err(invalid());
        }
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } < 0
            || stat.st_uid != 65532
            || stat.st_mode & libc::S_IFMT != libc::S_IFSOCK
        {
            return Err(invalid());
        }
        let cookie = property::<u64>(&fd, libc::SO_COOKIE)?;
        let netns = property::<u64>(&fd, libc::SO_NETNS_COOKIE)?;
        if cookie == 0 || netns != interface.network_namespace.get() {
            return Err(invalid());
        }
        let route: serde_json::Value = serde_json::from_slice(&super::backend::path::run(
            "ip",
            &[
                "-4",
                "-j",
                "route",
                "get",
                &peer4.ip().to_string(),
                "uid",
                "65532",
            ],
            None,
        )?)?;
        let name = route[0]["dev"].as_str().ok_or_else(invalid)?;
        if name.contains('/') || name.is_empty() {
            return Err(invalid());
        }
        use std::os::unix::fs::MetadataExt;
        let device = std::fs::metadata(format!("/sys/class/net/{name}"))?.ino();
        if device == interface.device_identity.get() {
            return Err(invalid());
        }
        Ok(Self {
            fd,
            cookie,
            netns,
            device,
            peer,
            pid,
        })
    }
}
fn property<T: Default>(fd: &OwnedFd, option: i32) -> io::Result<T> {
    let mut value = T::default();
    let mut size = std::mem::size_of::<T>() as u32;
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut T).cast(),
            &mut size,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of::<T>() {
        return Err(invalid());
    }
    Ok(value)
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "FD не является новым транспортом собственного работника",
    )
}

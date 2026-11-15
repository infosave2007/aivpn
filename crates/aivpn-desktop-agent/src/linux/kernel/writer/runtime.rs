//! Типизированная публикация сетевого пути после проверки принадлежащего службе TUN.
use super::KernelWriter;
use crate::linux::{InterfaceIdentity, OwnedTunnel};
use aivpn_desktop_policy::{Authority, RuntimeProfile};
use std::{
    ffi::{c_void, CStr},
    io,
    os::fd::{AsRawFd, OwnedFd},
};

pub(crate) const PROFILE_MARK_MASK: u32 = 0xffff0000;
pub(crate) struct ProfilePath {
    pub slot: u32,
    pub mark: u32,
    pub zone: u32,
    pub identity: InterfaceIdentity,
}

impl KernelWriter {
    pub(crate) fn register_transport(
        &mut self,
        transport: &crate::linux::transport::ValidatedTransport,
        slot: u32,
        lease: u64,
    ) -> io::Result<()> {
        self.check_owner()?;
        transport.verify_lifetime()?;
        if slot == 0 || lease == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let std::net::SocketAddr::V4(peer) = transport.peer else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let expires = (clock.tv_sec as u64)
            .checked_mul(1_000_000_000)
            .and_then(|n| n.checked_add(clock.tv_nsec as u64))
            .and_then(|n| n.checked_add(10_000_000_000))
            .ok_or_else(|| io::Error::other("Исчерпано время регистрации"))?;
        let mut record = [0u8; 72];
        for (offset, value) in [
            (0, lease),
            (8, transport.netns),
            (16, transport.device),
            (24, expires),
        ] {
            record[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
        }
        for (offset, value) in [
            (32, slot),
            (36, transport.pid),
            (40, 65532),
            (44, 4),
            (48, 17),
            (52, peer.port() as u32),
        ] {
            record[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        record[56..60].copy_from_slice(&peer.ip().octets());
        let mut owner = [0u8; 16];
        owner[..8].copy_from_slice(&lease.to_ne_bytes());
        owner[8..12].copy_from_slice(&transport.pid.to_ne_bytes());
        owner[12..16].copy_from_slice(&65532u32.to_ne_bytes());
        self.write_runtime(
            c"transport_sockets",
            &transport.cookie.to_ne_bytes(),
            &record,
        )?;
        self.write_runtime(c"transport_leases", &slot.to_ne_bytes(), &owner)
    }
    pub(crate) fn revoke_all_transport_leases(&mut self) -> io::Result<()> {
        self.emergency_owner()?;
        let fd = self.kernel.map(c"transport_leases")?;
        for _ in 0..257 {
            let mut key = 0u32;
            let status = unsafe {
                bpf_map_get_next_key(
                    fd.as_raw_fd(),
                    std::ptr::null(),
                    (&mut key as *mut u32).cast(),
                )
            };
            if status == -libc::ENOENT {
                return Ok(());
            }
            super::super::image::result(status)?;
            super::super::image::result(unsafe {
                super::bpf_map_delete_elem(fd.as_raw_fd(), (&key as *const u32).cast())
            })?;
        }
        Err(io::ErrorKind::InvalidData.into())
    }
    pub(crate) fn object_id(&self, fd: &OwnedFd) -> io::Result<u32> {
        self.check_owner()?;
        Ok(super::super::objects::ObjectInfo::read(fd)?.words[1])
    }
    pub(crate) fn verify_profile_matcher(&self, slot: u32, expected: u32) -> io::Result<()> {
        self.check_owner()?;
        if slot == 0 || expected == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let root = super::super::pins::bpffs_root()?;
        let base = super::super::pins::open_directory_at(&root, c"aivpn_app_profile_programs")?;
        let namespace = self
            .slots
            .namespace()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let name = std::ffi::CString::new(format!("{namespace}_{slot:08x}")).unwrap();
        let fd = super::super::objects::open_pin(&base, &name)?;
        let info = super::super::objects::ObjectInfo::read(&fd)?;
        if info.words[0] != 1 || info.words[1] != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
    pub(crate) fn pin_profile_matcher(&self, slot: u32, matcher: &OwnedFd) -> io::Result<String> {
        self.check_owner()?;
        let root = super::super::pins::bpffs_root()?;
        let directory = c"aivpn_app_profile_programs";
        if unsafe { libc::mkdirat(root.as_raw_fd(), directory.as_ptr(), 0o700) } < 0
            && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
        {
            return Err(io::Error::last_os_error());
        }
        let base = super::super::pins::open_directory_at(&root, directory)?;
        let namespace = self
            .slots
            .namespace()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let name = std::ffi::CString::new(format!("{namespace}_{slot:08x}")).unwrap();
        let pin = std::ffi::CString::new(format!(
            "/proc/thread-self/fd/{}/{}",
            base.as_raw_fd(),
            name.to_str().unwrap()
        ))
        .unwrap();
        unsafe extern "C" {
            fn bpf_obj_pin(fd: i32, path: *const i8) -> i32;
        }
        super::super::image::result(unsafe { bpf_obj_pin(matcher.as_raw_fd(), pin.as_ptr()) })?;
        if unsafe { libc::fchmodat(base.as_raw_fd(), name.as_ptr(), 0o600, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let actual = super::super::objects::open_pin(&base, &name)?;
        if super::super::objects::ObjectInfo::read(&actual)?.words[1]
            != super::super::objects::ObjectInfo::read(matcher)?.words[1]
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(format!(
            "/sys/fs/bpf/aivpn_app_profile_programs/{}",
            name.to_str().unwrap()
        ))
    }
    pub(crate) fn profile_slot(
        &mut self,
        desired: &crate::control::ControlState,
        profile: &str,
    ) -> io::Result<u32> {
        self.check_owner()?;
        let authority = Authority {
            user: aivpn_desktop_policy::Owner::LinuxUser { uid: 0 },
            machine_admin: true,
        };
        let plan = crate::bindings::BindingPlan::prepare_with(
            desired.policies(),
            desired.profiles(),
            &authority,
            &mut self.slots,
            true,
        )?;
        plan.bindings()
            .profiles
            .get(profile)
            .map(|slot| slot.get())
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    pub(crate) fn profile_matcher(&self, slot: u32) -> io::Result<OwnedFd> {
        self.check_owner()?;
        let image = super::super::KernelImage::open_mode(self.kernel.mode())?;
        image
            .load_profile_match(slot, |name| Ok(self.kernel.map(name)?.as_raw_fd()))?
            .duplicate_program(c"match_profile")
    }
    pub(crate) fn publish_profile(
        &mut self,
        profile: &RuntimeProfile,
        path: &ProfilePath,
        tunnel: &OwnedTunnel,
    ) -> io::Result<()> {
        self.check_owner()?;
        if tunnel.verify()? != path.identity
            || path.slot == 0
            || path.mark == 0
            || path.mark & !PROFILE_MARK_MASK != 0
            || path.zone == 0
            || path.zone > 65535
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut value = [0u8; 64];
        value[..4].copy_from_slice(&path.mark.to_ne_bytes());
        value[4..8].copy_from_slice(&u32::from(profile.ready_ipv4).to_ne_bytes());
        value[8..12].copy_from_slice(&u32::from(profile.ready_ipv6).to_ne_bytes());
        value[12..16].copy_from_slice(&path.identity.index.get().to_ne_bytes());
        value[16..24].copy_from_slice(&profile.assignment_generation.to_ne_bytes());
        if let Some(assignment) = profile.assignment {
            if assignment.interface_id != path.identity.device_identity.get() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            value[24..28].copy_from_slice(&assignment.ipv4.octets());
            if let Some(address) = assignment.ipv6 {
                value[28..44].copy_from_slice(&address.octets());
            }
        } else if profile.ready_ipv4 || profile.ready_ipv6 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        value[44..48].copy_from_slice(&PROFILE_MARK_MASK.to_ne_bytes());
        value[48..56].copy_from_slice(&path.identity.network_namespace.get().to_ne_bytes());
        value[56..64].copy_from_slice(&path.identity.device_identity.get().to_ne_bytes());
        let mut interface = [0u8; 16];
        interface[..8].copy_from_slice(&path.identity.network_namespace.get().to_ne_bytes());
        interface[8..12].copy_from_slice(&path.identity.index.get().to_ne_bytes());
        let mut mark = [0u8; 16];
        mark[..8].copy_from_slice(&path.identity.network_namespace.get().to_ne_bytes());
        mark[8..12].copy_from_slice(&path.mark.to_ne_bytes());
        self.write_runtime(c"interface_profiles", &interface, &path.slot.to_ne_bytes())?;
        self.write_runtime(c"mark_profiles", &mark, &path.slot.to_ne_bytes())?;
        self.write_runtime(
            c"profile_zones",
            &path.slot.to_ne_bytes(),
            &path.zone.to_ne_bytes(),
        )?;
        // Единственный update с ready=1 идет после остальных readback.
        self.write_runtime(c"profiles", &path.slot.to_ne_bytes(), &value)
    }
    pub(crate) fn block_profiles(&mut self) -> io::Result<()> {
        self.emergency_owner()?;
        let fd = self.kernel.map(c"profiles")?;
        if super::super::objects::ObjectInfo::read(fd)?.map_shape() != [1, 4, 64, 256, 0] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut previous: Option<[u8; 4]> = None;
        for _ in 0..257 {
            let mut key = [0u8; 4];
            let status = unsafe {
                bpf_map_get_next_key(
                    fd.as_raw_fd(),
                    previous
                        .as_ref()
                        .map_or(std::ptr::null(), |k| k.as_ptr().cast()),
                    key.as_mut_ptr().cast(),
                )
            };
            if status == -libc::ENOENT {
                return Ok(());
            }
            super::super::image::result(status)?;
            let mut value = [0u8; 64];
            super::super::image::result(unsafe {
                bpf_map_lookup_elem(
                    fd.as_raw_fd(),
                    key.as_ptr().cast(),
                    value.as_mut_ptr().cast(),
                )
            })?;
            value[4..12].fill(0);
            self.write_runtime(c"profiles", &key, &value)?;
            previous = Some(key);
        }
        Err(io::ErrorKind::InvalidData.into())
    }
    fn emergency_owner(&self) -> io::Result<()> {
        if self.owner_pid != std::process::id() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        super::super::hooks::require_system_namespaces()
    }
    fn write_runtime(&self, name: &CStr, key: &[u8], value: &[u8]) -> io::Result<()> {
        let fd = self.kernel.map(name)?;
        let info = super::super::objects::ObjectInfo::read(fd)?;
        if info.words[2] as usize != key.len() || info.words[3] as usize != value.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        super::super::image::result(unsafe {
            super::bpf_map_update_elem(
                fd.as_raw_fd(),
                key.as_ptr().cast(),
                value.as_ptr().cast(),
                0,
            )
        })?;
        let mut actual = vec![0; value.len()];
        super::super::image::result(unsafe {
            bpf_map_lookup_elem(
                fd.as_raw_fd(),
                key.as_ptr().cast(),
                actual.as_mut_ptr().cast(),
            )
        })?;
        if actual != value {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}
unsafe extern "C" {
    fn bpf_map_lookup_elem(fd: i32, key: *const c_void, value: *mut c_void) -> i32;
    fn bpf_map_get_next_key(fd: i32, key: *const c_void, next: *mut c_void) -> i32;
}

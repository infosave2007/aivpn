//! Конкретный writer Linux. Полный DNS gate здесь не заявляется.
pub(super) mod path;
use super::worker_protocol::InterfaceAssignment;
use super::{
    kernel::{KernelWriter, ProfilePath},
    ExecutableFile, MountSnapshot, OwnedTunnel,
};
use crate::{
    control::{ControlState, InstalledState, RoutingBackend},
    state::{StateDirectory, StateFile},
};
use aivpn_desktop_policy::{Authority, Owner, ProfileCatalog, Selector};
use std::{collections::BTreeSet, io, path::Path};

pub struct LinuxRoutingBackend {
    writer: KernelWriter,
    path: path::DataPath,
    namespace: [u8; 16],
    publication: Option<(u64, u64, u32, [u8; 32])>,
    transport: Option<super::transport::ValidatedTransport>,
    transport_epoch: u64,
    last_failure: Option<String>,
    sweep: super::kernel::CacheSweep,
    swept_at: std::time::Instant,
}
impl LinuxRoutingBackend {
    pub fn open(
        namespace: [u8; 16],
        slots: StateDirectory,
        bindings: StateDirectory,
        resources: StateDirectory,
    ) -> io::Result<Self> {
        let mut writer = if slots.load(StateFile::Committed)?.is_some() {
            KernelWriter::open_existing_snapshot(namespace, slots)?
        } else {
            KernelWriter::install_new_snapshot(namespace, slots)?
        };
        writer.block_profiles()?;
        writer.open_verified_bindings(bindings)?;
        let path = path::DataPath::open(namespace, resources)?;
        path.verify_kernel(&writer)?;
        writer.revoke_all_transport_leases()?;
        Ok(Self {
            writer,
            path,
            namespace,
            publication: None,
            transport: None,
            transport_epoch: 0,
            last_failure: None,
            sweep: Default::default(),
            swept_at: std::time::Instant::now(),
        })
    }
    pub(crate) fn last_failure(&self) -> Option<&str> {
        self.last_failure.as_deref()
    }
    pub fn publication(&self) -> Option<(u64, u64, u32, [u8; 32])> {
        self.publication
    }
    pub(crate) fn begin_path(
        &mut self,
        state: &ControlState,
        profile: &str,
    ) -> io::Result<&OwnedTunnel> {
        self.writer.block_profiles()?;
        let slot = self.writer.profile_slot(state, profile)?;
        let matcher = self
            .writer
            .profile_matcher(slot)
            .map_err(|e| io::Error::new(e.kind(), format!("Загрузка matcher профиля: {e}")))?;
        self.path.begin(&self.writer, profile, slot, matcher)
    }
    pub(crate) fn tunnel(&self) -> io::Result<&OwnedTunnel> {
        self.path.tunnel()
    }
    pub(crate) fn register_transport(
        &mut self,
        transport: super::transport::ValidatedTransport,
    ) -> io::Result<()> {
        self.revoke_transports()?;
        self.transport_epoch = self
            .transport_epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Исчерпана lease транспорта"))?;
        self.writer
            .register_transport(&transport, self.path.slot(), self.transport_epoch)?;
        self.transport = Some(transport);
        Ok(())
    }
    pub(crate) fn maintain(&mut self) -> io::Result<()> {
        if self.swept_at.elapsed() >= std::time::Duration::from_millis(250) {
            self.writer.sweep_cache(&mut self.sweep)?;
            self.swept_at = std::time::Instant::now();
        }
        Ok(())
    }
    pub(crate) fn refresh_transport(&mut self) -> io::Result<()> {
        if let Some(transport) = &self.transport {
            self.writer
                .register_transport(transport, self.path.slot(), self.transport_epoch)?;
        }
        Ok(())
    }
    pub(crate) fn revoke_transports(&mut self) -> io::Result<()> {
        self.writer.revoke_all_transport_leases()?;
        self.transport = None;
        Ok(())
    }
    pub(crate) fn confirm_assignment(&mut self, network: InterfaceAssignment) -> io::Result<()> {
        self.writer.block_profiles()?;
        self.path.stage_network(network)
    }
    fn install_target(
        &mut self,
        store: &StateDirectory,
        desired: &ControlState,
        live: &ProfileCatalog,
    ) -> io::Result<()> {
        if desired.profiles().namespace() != self.namespace {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if desired.serial() == 0 {
            self.writer.block_profiles()?;
            return Ok(());
        }
        let target = desired.durable_linux_target(store)?;
        self.writer.recover_durable_bindings(&target)?;
        let authority = Authority {
            user: Owner::LinuxUser { uid: 0 },
            machine_admin: true,
        };
        let request = self.writer.selected_executables(
            desired.policies(),
            desired.profiles(),
            &authority,
            desired.serial(),
        )?;
        let paths: BTreeSet<_> = desired
            .policies()
            .policies()
            .flat_map(|p| &p.document().rules)
            .filter_map(|rule| match &rule.application {
                Selector::Executable { path } => Some(path),
                _ => None,
            })
            .collect();
        let mounts = MountSnapshot::read_current()?;
        let files = paths
            .into_iter()
            .map(|path| mounts.locate(ExecutableFile::resolve_selected(Path::new(path))?))
            .collect::<io::Result<_>>()?;
        // Capture core работает до открытия selected executable и его удержания.
        let set = unsafe { self.writer.stage_verified_bindings(&request, files) }?;
        self.path.verify_kernel(&self.writer)?;
        self.path.prepare(desired, live, &authority).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("Подготовка собственного сетевого пути: {e}"),
            )
        })?;
        let published = self
            .writer
            .publish_durable_bindings(&target, &request, &set)?;
        self.writer.complete_snapshot_installation()?;
        if let Some((runtime, path)) = self.path.ready_profile(desired, live, &authority)? {
            self.writer
                .publish_profile(&runtime, &path, self.path.tunnel()?)?;
        }
        self.publication = Some((
            published.epoch(),
            published.serial(),
            published.map_id(),
            published.bundle_digest(),
        ));
        Ok(())
    }
}
impl RoutingBackend<StateDirectory> for LinuxRoutingBackend {
    fn supported(&self) -> bool {
        true
    }
    fn installed_state(&self) -> InstalledState {
        InstalledState::Guarded
    }
    fn install(
        &mut self,
        store: &StateDirectory,
        desired: &ControlState,
        live: &ProfileCatalog,
    ) -> io::Result<()> {
        let result = self.install_target(store, desired, live);
        if let Err(error) = &result {
            self.last_failure = Some(error.to_string());
            let _ = self.writer.block_profiles();
        } else {
            self.last_failure = None;
        }
        result
    }
    fn block(&mut self) -> io::Result<()> {
        self.writer.block_profiles()
    }
}

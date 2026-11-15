//! Один владелец записи. Готовность сетевого пути и транзакции Control проверяются отдельно.

use super::image::result;
use super::{BindingMode, PinnedKernel, RecoveredKernel};
use crate::bindings::BindingPlan;
use crate::slots::{KernelSlotStore, KernelState};
use crate::state::StateDirectory;
use aivpn_desktop_policy::{Authority, KernelPolicy, Owner, PolicyRegistry, ProfileCatalog};
use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::AsRawFd;

mod executable;
pub use executable::{PinnedRetention, PreparedExecutable};
mod verified;
pub use verified::{
    BindingRecovery, BindingTxnId, FileGroupId, LinuxBindingRequest, SealedBindingManifest,
    SelectorId, VerifiedAlias, VerifiedBindingSet, VerifiedGroup, VerifiedMembership,
};

unsafe extern "C" {
    fn bpf_map_update_elem(
        descriptor: c_int,
        key: *const c_void,
        value: *const c_void,
        flags: u64,
    ) -> c_int;
    fn bpf_map_delete_elem(descriptor: c_int, key: *const c_void) -> c_int;
}

/// Каталог нумерации принадлежит только этому namespace и удерживает блокировку
/// единственного писателя. Backend использует один фиксированный каталог службы.
pub struct KernelWriter {
    kernel: RecoveredKernel,
    slots: KernelSlotStore<StateDirectory>,
    owner_pid: u32,
    verified_store: Option<verified::Registry>,
}

impl KernelWriter {
    pub fn install_new(namespace: [u8; 16], store: StateDirectory) -> io::Result<Self> {
        Self::install_mode(namespace, store, BindingMode::Legacy)
    }

    /// Создает отдельный экземпляр Snapshot без активного корня и без readiness.
    pub fn install_new_snapshot(namespace: [u8; 16], store: StateDirectory) -> io::Result<Self> {
        Self::install_mode(namespace, store, BindingMode::Snapshot)
    }

    fn install_mode(
        namespace: [u8; 16],
        store: StateDirectory,
        mode: BindingMode,
    ) -> io::Result<Self> {
        super::hooks::require_system_namespaces()?;
        // Сначала доказываем отсутствие прежних pins, потом сохраняем счетчик,
        // затем загружаем hooks. Отказ новой установки не создает Fresh для старого ядра.
        let (kernel, slots) = PinnedKernel::install_reserved_mode(namespace, mode, || {
            KernelSlotStore::open(store, namespace, KernelState::Fresh)
        })?;
        drop(kernel);
        Self::adopt(namespace, slots, mode)
    }

    pub fn open_existing(namespace: [u8; 16], store: StateDirectory) -> io::Result<Self> {
        Self::open_mode(namespace, store, BindingMode::Legacy)
    }

    /// Проверяет прежний экземпляр Snapshot, не публикуя политики.
    pub fn open_existing_snapshot(namespace: [u8; 16], store: StateDirectory) -> io::Result<Self> {
        Self::open_mode(namespace, store, BindingMode::Snapshot)
    }

    fn open_mode(
        namespace: [u8; 16],
        store: StateDirectory,
        mode: BindingMode,
    ) -> io::Result<Self> {
        super::hooks::require_system_namespaces()?;
        let slots = KernelSlotStore::open(store, namespace, KernelState::Existing)?;
        Self::adopt(namespace, slots, mode)
    }

    fn adopt(
        namespace: [u8; 16],
        slots: KernelSlotStore<StateDirectory>,
        mode: BindingMode,
    ) -> io::Result<Self> {
        Ok(Self {
            kernel: RecoveredKernel::open_mode(namespace, mode)?,
            slots,
            owner_pid: std::process::id(),
            verified_store: None,
        })
    }

    pub fn prepare(
        &mut self,
        registry: &PolicyRegistry,
        catalog: &ProfileCatalog,
        authority: &Authority,
    ) -> io::Result<BindingPlan> {
        self.check_owner()?;
        BindingPlan::prepare(registry, catalog, authority, &mut self.slots)
    }

    /// Атомарно меняет одну политику. Служба сначала сохраняет журнал Control
    /// и проверяет привязки файлов, защиту, общий DNS и готовность маршрутов.
    /// Метод не подтверждает установку всей конфигурации backend.
    pub fn write_policy(&mut self, policy: &KernelPolicy) -> io::Result<()> {
        self.check_owner()?;
        let bytes = policy.to_native_bytes();
        let kind = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
        let owner = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
        let key = linux_key(kind, owner)?;
        result(unsafe {
            bpf_map_update_elem(
                self.kernel.map(c"policies")?.as_raw_fd(),
                (&key as *const u64).cast(),
                bytes.as_ptr().cast(),
                0,
            )
        })
    }

    /// Решения уже принятых потоков остаются в socket storage и conntrack caches.
    pub fn withdraw_policy(&mut self, owner: &Owner) -> io::Result<()> {
        self.check_owner()?;
        let key = match owner {
            Owner::LinuxUser { uid } => linux_key(1, *uid)?,
            Owner::Machine {} => linux_key(3, 0)?,
            Owner::WindowsUser { .. } => return Err(unsupported_owner()),
        };
        let status = unsafe {
            bpf_map_delete_elem(
                self.kernel.map(c"policies")?.as_raw_fd(),
                (&key as *const u64).cast(),
            )
        };
        if status == -libc::ENOENT {
            return Ok(());
        }
        result(status)
    }

    fn check_owner(&self) -> io::Result<()> {
        if self.owner_pid != std::process::id() {
            // После fork отказ не выделяет память и предшествует другим операциям.
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.slots.ensure_available()?;
        if let Some(registry) = &self.verified_store {
            registry.available()?;
        }
        super::hooks::require_system_namespaces()
    }
}

fn linux_key(kind: u32, owner: u32) -> io::Result<u64> {
    match kind {
        1 => Ok((1u64 << 32) | u64::from(owner)),
        3 if owner == 0 => Ok(3u64 << 32),
        _ => Err(unsupported_owner()),
    }
}

fn unsupported_owner() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Владелец не поддерживается Linux",
    )
}

mod snapshot;
pub use snapshot::FrozenBindingSnapshot;

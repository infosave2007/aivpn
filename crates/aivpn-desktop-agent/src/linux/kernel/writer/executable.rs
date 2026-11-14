//! Подготовленный файл не подтверждает установку привязки или готовность маршрута.

use super::super::objects::{read_array, ObjectInfo};
use super::KernelWriter;
use crate::bindings::BindingPlan;
use crate::linux::LocatedExecutable;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

mod path_key;
use path_key::PathKey;

mod retention;
pub use retention::PinnedRetention;

/// Удерживает проверенные файл и экземпляр карты. Перед установкой привязки
/// backend повторяет verify; сам объект не меняет правила ядра.
pub struct PreparedExecutable {
    executable: LocatedExecutable,
    instance: OwnedFd,
    application: NonZeroU32,
    keys: [PathKey; 2],
}

impl KernelWriter {
    pub fn prepare_executable(
        &self,
        plan: &BindingPlan,
        path: &str,
        executable: LocatedExecutable,
    ) -> io::Result<PreparedExecutable> {
        self.check_owner()?;
        let application = plan.executable_slot(&self.slots, path)?;
        if executable.source_path().as_os_str() != Path::new(path).as_os_str() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        executable.verify()?;
        let prepared = PreparedExecutable::new(self, executable, application)?;
        prepared.verify(self, plan)?;
        Ok(prepared)
    }
}

impl PreparedExecutable {
    fn new(
        writer: &KernelWriter,
        executable: LocatedExecutable,
        application: NonZeroU32,
    ) -> io::Result<Self> {
        let instance = writer
            .kernel
            .map(c"path_key")?
            .as_fd()
            .try_clone_to_owned()?;
        let keys = path_keys(read_array::<16>(&instance)?, &executable)?;
        Ok(Self {
            executable,
            instance,
            application,
            keys,
        })
    }

    pub fn verify(&self, writer: &KernelWriter, plan: &BindingPlan) -> io::Result<()> {
        writer.check_owner()?;
        self.verify_binding(writer, plan)?;
        self.executable.verify()?;
        if self.keys != path_keys(read_array::<16>(&self.instance)?, &self.executable)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    fn verify_binding(&self, writer: &KernelWriter, plan: &BindingPlan) -> io::Result<()> {
        let path = self
            .executable
            .source_path()
            .to_str()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let application = plan.executable_slot(&writer.slots, path)?;
        if application != self.application
            || ObjectInfo::read(&self.instance)?.words[1]
                != ObjectInfo::read(writer.kernel.map(c"path_key")?)?.words[1]
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

fn path_keys(seed: [u8; 16], executable: &LocatedExecutable) -> io::Result<[PathKey; 2]> {
    Ok([
        PathKey::new(
            seed,
            executable.filesystem_path(),
            executable.filesystem_device(),
        )?,
        PathKey::new(
            seed,
            executable.canonical_path().as_os_str().as_bytes(),
            u64::MAX,
        )?,
    ])
}

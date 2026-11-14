//! Удерживаемый файл запуска. Привязка к картам ядра выполняется отдельно.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub struct ExecutableFile {
    descriptor: File,
    source: PathBuf,
    canonical: PathBuf,
    stamp: FileStamp,
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    mode: u32,
}

impl FileStamp {
    fn read(metadata: Metadata) -> io::Result<Self> {
        if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
            return Err(invalid_executable());
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            mode: metadata.mode(),
        })
    }
}

impl ExecutableFile {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid_executable());
        }
        let descriptor = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let stamp = FileStamp::read(descriptor.metadata()?)?;
        let prepared = Self {
            descriptor,
            source: path.into(),
            canonical: path.canonicalize()?,
            stamp,
        };
        prepared.verify()?;
        Ok(prepared)
    }

    pub fn canonical_path(&self) -> &Path {
        &self.canonical
    }

    #[cfg(feature = "linux-kernel")]
    pub(crate) fn source_path(&self) -> &Path {
        &self.source
    }

    /// Проверяется и удерживаемый inode, и текущее имя. Замена не становится
    /// доверенной только потому, что путь совпал с прежним.
    pub fn verify(&self) -> io::Result<()> {
        if self.source.canonicalize()? != self.canonical {
            return Err(invalid_executable());
        }
        self.verify_stamp(self.descriptor.metadata())?;
        self.verify_stamp(self.source.symlink_metadata())?;
        self.verify_stamp(self.canonical.symlink_metadata())
    }

    fn verify_stamp(&self, metadata: io::Result<Metadata>) -> io::Result<()> {
        if FileStamp::read(metadata?)? != self.stamp {
            return Err(invalid_executable());
        }
        Ok(())
    }
}

impl AsFd for ExecutableFile {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

fn invalid_executable() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Исполняемый файл не прошел проверку",
    )
}

//! Файл журнала открывается до записи заголовка и установки обработчика panic.
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};

pub(crate) struct LogFile {
    file: File,
    _parents: Vec<File>,
}
impl LogFile {
    pub(crate) fn try_clone(&self) -> io::Result<File> {
        self.file.try_clone()
    }
}
impl Write for LogFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Небезопасный путь журнала")
}

fn local_path(path: &Path) -> io::Result<()> {
    use std::path::{Component, Prefix};
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || !matches!(parts.next(), Some(Component::RootDir))
        || path.file_name().is_none()
        || parts.any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(invalid());
    }
    Ok(())
}

// Удержанные каталоги нельзя переименовать или заменить junction между проверкой
// и записью. Лист открывается без truncate и без права удаления общими дескрипторами.
pub(crate) fn open(path: &Path) -> io::Result<LogFile> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use std::path::Component;
    use windows_sys::Win32::Storage::FileSystem::*;
    local_path(path)?;
    let mut parents = Vec::new();
    let mut current = std::path::PathBuf::new();
    for part in path.parent().ok_or_else(invalid)?.components() {
        current.push(part.as_os_str());
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        let open_directory = || {
            std::fs::OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&current)
        };
        let directory = match open_directory() {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match std::fs::create_dir(&current) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(error) => return Err(error),
                }
                open_directory()?
            }
            Err(error) => return Err(error),
        };
        let meta = directory.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid());
        }
        parents.push(directory);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if !file.metadata()?.is_file()
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(invalid());
    }
    file.set_len(0)?;
    Ok(LogFile {
        file,
        _parents: parents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("aivpn-log-guard-{:032x}", rand::random::<u128>()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn remote_and_relative_names_are_rejected_before_io() {
        for name in [
            r"\\127.0.0.1\unavailable\client.log",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\client.log",
            r"client.log",
            r"C:\logs\..\client.log",
        ] {
            assert!(local_path(Path::new(name)).is_err());
        }
    }
    #[test]
    fn refuses_hard_link_before_truncating_the_victim() {
        let directory = Scratch::new();
        let victim = directory.0.join("victim");
        let link = directory.0.join("client.log");
        std::fs::write(&victim, b"keep original").unwrap();
        std::fs::hard_link(&victim, &link).unwrap();
        let result = open(&link);
        assert!(result.is_err(), "Журнал принял чужую жесткую ссылку");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep original");
    }
    #[test]
    fn refuses_a_reparse_parent_before_truncating_the_victim() {
        let directory = Scratch::new();
        let real = directory.0.join("real");
        std::fs::create_dir(&real).unwrap();
        let victim = real.join("client.log");
        std::fs::write(&victim, b"keep original").unwrap();
        let link = directory.0.join("alias");
        std::os::windows::fs::symlink_dir(&real, &link).unwrap();
        let result = open(&link.join("client.log"));
        assert!(result.is_err(), "Журнал принял каталог-ссылку");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep original");
    }
    #[test]
    fn ordinary_log_and_panic_clone_keep_writing_to_one_file() {
        let directory = Scratch::new();
        let path = directory.0.join("new").join("client.log");
        let mut file = open(&path).unwrap();
        file.write_all(b"header\n").unwrap();
        file.try_clone().unwrap().write_all(b"panic\n").unwrap();
        file.flush().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"header\npanic\n");
    }
}

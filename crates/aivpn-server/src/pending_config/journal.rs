//! Один журнал на файл. Путь назначения всегда определяет сервер.
//! Блокировка переживает замену файла журнала и снимается ядром при выходе.
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SUFFIX: &str = ".aivpn-trial";

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    original: Option<String>,
    previous: Option<[u8; 32]>,
    candidate: [u8; 32],
}

fn sidecar(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(SUFFIX);
    PathBuf::from(name)
}

/// Журнал пробы, которую отменила внешняя правка. Имя не совпадает с SUFFIX,
/// поэтому при запуске он не обрабатывается.
fn superseded(path: &Path) -> PathBuf {
    let mut name = sidecar(path).into_os_string();
    name.push(".superseded");
    PathBuf::from(name)
}

#[derive(Debug)]
struct Owner(File);

impl Drop for Owner {
    fn drop(&mut self) {
        // Между fork и exec дочерний процесс еще держит копию дескриптора.
        let _ = self.0.unlock();
    }
}

fn lock(path: &Path) -> io::Result<Option<Owner>> {
    let mut name = sidecar(path).into_os_string();
    name.push(".lock");
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(name)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Owner(file))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::client_db::write_bytes_atomic(path, bytes).map_err(io::Error::other)?;
    crate::client_db::fsync_parent(path)
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    crate::client_db::fsync_parent(path)
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(meta) if !meta.is_file() => Err(io::Error::other("Ожидался обычный файл")),
        Ok(_) => fs::read(path).map(Some),
    }
}

#[derive(Clone, Debug)]
pub(super) struct Trial {
    _lock: Arc<Owner>,
    candidate: [u8; 32],
}

impl Trial {
    pub(super) fn apply(
        path: &Path,
        original: Option<&[u8]>,
        previous: Option<&[u8]>,
        candidate: &[u8],
        active: Option<&Self>,
    ) -> io::Result<Self> {
        let journal = sidecar(path);
        let owner = match active {
            Some(active) => {
                if previous.map(hash) != Some(active.candidate) {
                    return Err(io::Error::other("Пробная конфигурация изменена извне"));
                }
                active._lock.clone()
            }
            None => {
                let owner = lock(path)?.ok_or_else(|| io::Error::other("Файл уже изменяется"))?;
                if journal.try_exists()? {
                    return Err(io::Error::other("Не завершен предыдущий откат"));
                }
                Arc::new(owner)
            }
        };
        if read(path)?.as_deref() != previous {
            return Err(io::Error::other("Конфигурация изменилась во время записи"));
        }
        let record = Record {
            original: original.map(hex::encode),
            previous: previous.map(hash),
            candidate: hash(candidate),
        };
        // При сбое между двумя rename допустимо любое из двух состояний.
        write(&journal, &serde_json::to_vec(&record)?)?;
        if let Err(error) = write(path, candidate) {
            // До первого успешного применения нет таймера для повторного отката.
            if active.is_none() {
                restore(path)?;
            }
            return Err(error);
        }
        Ok(Self {
            _lock: owner,
            candidate: record.candidate,
        })
    }

    pub(super) fn confirm(&self, path: &Path) -> io::Result<()> {
        if read(path)?.as_deref().map(hash) != Some(self.candidate) {
            return Err(io::Error::other("Подтверждаемая конфигурация изменена"));
        }
        remove(&sidecar(path))
    }
}

pub(super) fn restore(path: &Path) -> io::Result<()> {
    let journal = sidecar(path);
    let Some(bytes) = read(&journal)? else {
        return Err(io::Error::other("Отсутствует журнал пробной конфигурации"));
    };
    let record: Record = serde_json::from_slice(&bytes)?;
    let original = record
        .original
        .map(hex::decode)
        .transpose()
        .map_err(io::Error::other)?;
    let current = read(path)?;
    if current != original {
        let digest = current.as_deref().map(hash);
        if digest != Some(record.candidate) && digest != record.previous {
            // Файл уже заменил администратор или CLI. Его значение важнее пробы.
            // Незакрытый журнал запрещал бы запуск сервера и новые настройки.
            let kept = superseded(path);
            fs::rename(&journal, &kept)?;
            crate::client_db::fsync_parent(path)?;
            // При восстановлении на старте tracing еще не настроен.
            eprintln!(
                "Файл {} изменен вне пробной настройки и оставлен без отката. Прежний журнал: {}",
                path.display(),
                kept.display()
            );
            return Ok(());
        }
        match original {
            Some(content) => write(path, &content)?,
            None => remove(path)?,
        }
    }
    remove(&journal)
}

pub fn recover_trial(path: &Path) -> io::Result<bool> {
    let journal = sidecar(path);
    if !journal.try_exists()? {
        return Ok(false);
    }
    let Some(_owner) = lock(path)? else {
        // Сервер еще ожидает подтверждения. Запуск CLI не отменяет пробу.
        return Ok(false);
    };
    if !journal.try_exists()? {
        return Ok(false);
    }
    restore(path)?;
    Ok(true)
}

pub fn recover_mask_trials(mask_dir: &Path) -> io::Result<()> {
    let dir = mask_dir.join(".overrides");
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(target) = name.to_str().and_then(|n| n.strip_suffix(SUFFIX)) {
            if target.ends_with(".mask") {
                recover_trial(&dir.join(target))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pending_config::{PendingConfig, PendingConfigManager, PENDING_CONFIG_TIMEOUT};
    use std::time::Instant;

    fn apply(manager: &PendingConfigManager, path: &Path, value: &str) {
        let pending = PendingConfig::begin(
            value.into(),
            path.into(),
            read(path).unwrap(),
            "test".into(),
            Instant::now(),
            PENDING_CONFIG_TIMEOUT,
        );
        let guard = manager.lock_mutation();
        manager
            .apply_locked(pending, value.as_bytes(), &guard)
            .unwrap();
    }

    #[test]
    fn cli_does_not_cancel_live_change_and_recovery_restores_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.json");
        fs::write(&path, "before").unwrap();
        let manager = PendingConfigManager::new();
        apply(&manager, &path, "first");
        apply(&manager, &path, "second");
        assert!(!manager.confirm("first"));
        assert!(!recover_trial(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(sidecar(&path)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(manager);
        assert!(recover_trial(&path).unwrap());
        assert!(!recover_trial(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"before");
    }

    #[test]
    fn confirmed_file_survives_and_new_override_is_removed_after_crash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.json");
        let overrides = dir.path().join(".overrides");
        fs::create_dir(&overrides).unwrap();
        let mask = overrides.join("client.mask");
        let manager = PendingConfigManager::new();
        apply(&manager, &path, "confirmed");
        apply(&manager, &mask, "trial");
        assert!(manager.confirm("confirmed"));
        assert!(!sidecar(&path).exists());
        drop(manager);
        recover_mask_trials(dir.path()).unwrap();
        assert!(!mask.exists());
        assert!(!sidecar(&mask).exists());
        assert!(!recover_trial(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"confirmed");
    }

    #[test]
    fn external_change_is_kept_and_does_not_block_startup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.json");
        fs::write(&path, "before").unwrap();
        let manager = PendingConfigManager::new();
        apply(&manager, &path, "trial");
        fs::write(&path, "external").unwrap();
        assert!(manager.try_confirm("trial").is_err());
        drop(manager);
        assert!(recover_trial(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"external");
        assert!(!sidecar(&path).exists());
        assert!(superseded(&path).exists());
        assert!(!recover_trial(&path).unwrap());
    }

    #[test]
    fn external_mask_change_ends_the_trial_without_blocking_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let overrides = dir.path().join(".overrides");
        fs::create_dir(&overrides).unwrap();
        let mask = overrides.join("client.mask");
        let manager = PendingConfigManager::new();
        apply(&manager, &mask, "trial");
        fs::write(&mask, "from-cli").unwrap();
        let late = Instant::now() + PENDING_CONFIG_TIMEOUT;
        let swept = manager.rollback_expired(late);
        assert_eq!(swept.len(), 1);
        assert!(swept[0].1.is_ok());
        assert!(manager.rollback_expired(late).is_empty());
        assert_eq!(fs::read(&mask).unwrap(), b"from-cli");
        drop(swept);
        apply(&manager, &mask, "next");
        assert!(manager.confirm("next"));
        recover_mask_trials(dir.path()).unwrap();
        assert_eq!(fs::read(&mask).unwrap(), b"next");
    }

    #[test]
    fn restart_between_journal_and_target_rename_and_after_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.json");
        fs::write(&path, "before").unwrap();
        let manager = PendingConfigManager::new();
        apply(&manager, &path, "first");
        apply(&manager, &path, "second");
        drop(manager);
        fs::write(&path, "first").unwrap();
        let journal = fs::read(sidecar(&path)).unwrap();
        assert!(recover_trial(&path).unwrap());
        fs::write(sidecar(&path), journal).unwrap();
        assert!(recover_trial(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"before");
    }

    #[cfg(unix)]
    #[test]
    fn abrupt_exit_during_trial_releases_the_lock_for_recovery() {
        const CHILD: &str = "AIVPN_TRIAL_CRASH_TEST";
        if let Some(dir) = std::env::var_os(CHILD) {
            let path = PathBuf::from(dir).join("server.json");
            let manager = PendingConfigManager::new();
            apply(&manager, &path, "unconfirmed");
            std::process::exit(87);
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.json");
        fs::write(&path, "original").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, dir.path())
            .arg("abrupt_exit_during_trial_releases_the_lock_for_recovery")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(87));
        assert_eq!(fs::read(&path).unwrap(), b"unconfirmed");
        assert!(recover_trial(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }
}

use serde::Serialize;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(crate) fn save(path: &Path, data: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(data)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        // Файл создается с правами 0600. Каталог на vfat, NTFS или CIFS может не
        // принимать chmod, и это не должно мешать сохранению.
        if let Err(error) = fs::set_permissions(parent, Permissions::from_mode(0o700)) {
            eprintln!("aivpn: cannot restrict {}: {error}", parent.display());
        }
    }
    let nonce = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        aivpn_common::crypto::random_bytes(16),
    );
    let tmp = path.with_extension(format!("{nonce}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let written = file.write_all(&bytes).and_then(|_| file.sync_all());
    drop(file);
    let result = written.and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// Убирает в сторону существующий файл, который не удалось прочитать, чтобы
/// следующее сохранение не заменило его пустыми данными.
pub(crate) fn set_aside_unreadable(path: &Path) {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".unreadable-{seconds}"));
    let target = path.with_file_name(name);
    match fs::rename(path, &target) {
        Ok(()) => eprintln!(
            "aivpn: {} could not be read and was kept as {}",
            path.display(),
            target.display()
        ),
        Err(error) => eprintln!("aivpn: {} could not be read: {error}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_file_is_kept_aside_for_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "aivpn-unreadable-{:x}",
            u64::from_ne_bytes(aivpn_common::crypto::random_bytes(8).try_into().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.json");
        fs::write(&path, "{not json").unwrap();
        set_aside_unreadable(&path);
        assert!(!path.exists());
        let kept: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].to_string_lossy().contains("keys.json.unreadable-"));
        assert_eq!(fs::read_to_string(&kept[0]).unwrap(), "{not json");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn replaces_private_files_and_reports_failed_rename_without_leaving_a_copy() {
        let dir = std::env::temp_dir().join(format!(
            "aivpn-settings-{:x}",
            u64::from_ne_bytes(aivpn_common::crypto::random_bytes(8).try_into().unwrap())
        ));
        let path = dir.join("settings.json");
        save(&path, &"first").unwrap();
        save(&path, &"second").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), r#""second""#);
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(save(&path, &"private").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}

#![cfg(target_os = "linux")]

use aivpn_desktop_agent::linux::ExecutableFile;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "aivpn-executable-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn write(&self, bytes: &[u8]) -> PathBuf {
        let path = self.0.join("program");
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn image() -> Vec<u8> {
    b"#!/bin/sh\nexit 0\n".to_vec()
}

#[test]
fn files_keep_their_identity_and_canonical_path() {
    let fixture = Fixture::new();
    let path = fixture.write(&image());
    let executable = ExecutableFile::open(&path).unwrap();
    executable.verify().unwrap();
    assert_eq!(executable.canonical_path(), path.canonicalize().unwrap());
    let executable = ExecutableFile::open(&std::env::current_exe().unwrap()).unwrap();
    executable.verify().unwrap();
}

#[test]
fn replacement_or_in_place_change_invalidates_the_prepared_file() {
    for replace in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.write(&image());
        let executable = ExecutableFile::open(&path).unwrap();
        if replace {
            fs::rename(&path, fixture.0.join("old-program")).unwrap();
        }
        let mut modified = image();
        modified.push(0);
        fixture.write(&modified);
        assert!(executable.verify().is_err());
    }
}

#[test]
fn renaming_a_parent_cannot_leave_a_verified_path_pointing_at_another_inode() {
    let fixture = Fixture::new();
    let first = fixture.0.join("first");
    let moved = fixture.0.join("moved");
    fs::create_dir(&first).unwrap();
    let program = first.join("program");
    fs::write(&program, image()).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = fixture.0.join("alias");
    std::os::unix::fs::symlink(&first, &alias).unwrap();
    let source = alias.join("program");
    let executable = ExecutableFile::open(&source).unwrap();
    fs::rename(&first, &moved).unwrap();
    fs::create_dir(&first).unwrap();
    fs::write(&program, image()).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&moved, &alias).unwrap();
    assert_ne!(executable.canonical_path(), source.canonicalize().unwrap());
    assert!(
        executable.verify().is_err(),
        "Исходный alias и FD еще совпадают, но сохраненный canonical указывает на другой файл"
    );
}

#[test]
fn symbolic_nonexecutable_special_and_relative_paths_are_refused() {
    let fixture = Fixture::new();
    let path = fixture.write(&image());
    let alias = fixture.0.join("alias");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(ExecutableFile::open(&alias).is_err());
    assert!(ExecutableFile::open(&fixture.0).is_err());
    assert!(ExecutableFile::open(std::path::Path::new("program")).is_err());
    assert!(ExecutableFile::open(std::path::Path::new("/dev/null")).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ExecutableFile::open(&path).is_err());
}

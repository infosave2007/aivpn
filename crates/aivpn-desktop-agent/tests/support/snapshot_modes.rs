use super::lab;
use aivpn_desktop_agent::{linux::kernel::KernelWriter, state::StateDirectory};
use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::DirBuilderExt,
    },
    path::{Path, PathBuf},
};
unsafe extern "C" {
    fn bpf_obj_get_info_by_fd(fd: i32, info: *mut c_void, length: *mut u32) -> i32;
}
fn files(root: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            result.extend(files(&path));
        } else {
            result.push(path);
        }
    }
    result.sort();
    result
}
fn identities(root: &Path) -> BTreeMap<PathBuf, u32> {
    files(root)
        .into_iter()
        .map(|path| {
            let fd = lab::open(&path);
            let mut info = [0u32; 64];
            let mut length = std::mem::size_of_val(&info) as u32;
            assert_eq!(
                unsafe {
                    bpf_obj_get_info_by_fd(fd.as_raw_fd(), info.as_mut_ptr().cast(), &mut length)
                },
                0
            );
            (path, info[1])
        })
        .collect()
}
fn state(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    files(root)
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}
fn open(namespace: [u8; 16], root: &Path, snapshot: bool) -> io::Result<KernelWriter> {
    let store = StateDirectory::open(root)?;
    if snapshot {
        KernelWriter::open_existing_snapshot(namespace, store)
    } else {
        KernelWriter::open_existing(namespace, store)
    }
}
fn refusal(namespace: [u8; 16], root: &Path, snapshot: bool, label: &str) {
    let error = match open(namespace, root, snapshot) {
        Ok(_) => panic!("Принят чужой режим: {label}"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{label}: {error}");
    assert_eq!(
        error.to_string(),
        "Объекты ядра не соответствуют службе маршрутизации"
    );
    println!(
        "MODE_REFUSAL {label} kind={:?} reason={error}",
        error.kind()
    );
}
fn fake_metadata(bytes: &[u8; 64]) -> OwnedFd {
    let raw =
        unsafe { lab::bpf_map_create(2, c"mode_fixture".as_ptr(), 4, 64, 1, std::ptr::null()) };
    assert!(raw >= 0);
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let zero = 0u32;
    assert_eq!(
        unsafe {
            lab::bpf_map_update_elem(raw, (&zero as *const u32).cast(), bytes.as_ptr().cast(), 0)
        },
        0
    );
    assert_eq!(unsafe { lab::bpf_map_freeze(raw) }, 0);
    fd
}
fn check_metadata(namespace: [u8; 16], root: &Path, pins: &Path, snapshot: bool) {
    let path = pins.join("metadata");
    let original = lab::open(&path);
    let mut bytes = [0u8; 64];
    let zero = 0u32;
    assert_eq!(
        unsafe {
            lab::bpf_map_lookup_elem(
                original.as_raw_fd(),
                (&zero as *const u32).cast(),
                bytes.as_mut_ptr().cast(),
            )
        },
        0
    );
    let before = identities(pins);
    let saved = state(root);
    for (offset, value, label) in [
        (0, 2u32, "v2-refused-by-v3"),
        (4, u32::from(!snapshot), "wrong-v3-mode"),
    ] {
        let mut changed = bytes;
        changed[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        fs::remove_file(&path).unwrap();
        let replacement = fake_metadata(&changed);
        lab::pin(&replacement, &path);
        let expected = identities(pins);
        refusal(namespace, root, snapshot, label);
        assert_eq!(identities(pins), expected);
        assert_eq!(state(root), saved);
        fs::remove_file(&path).unwrap();
        lab::pin(&original, &path);
        drop(open(namespace, root, snapshot).unwrap());
        assert_eq!(identities(pins), before);
        assert_eq!(state(root), saved);
    }
}
pub fn run() {
    super::snapshot_fixture::require_guest();
    for snapshot in [false, true] {
        let byte = if snapshot { 0x7c } else { 0x7b };
        let namespace = [byte; 16];
        let root = PathBuf::from(format!("/lab/mode-{byte}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let pins = PathBuf::from(format!(
            "/sys/fs/bpf/aivpn_app_routes/{}",
            format!("{byte:02x}").repeat(16)
        ));
        let store = StateDirectory::open(&root).unwrap();
        let mut writer = if snapshot {
            KernelWriter::install_new_snapshot(namespace, store)
        } else {
            KernelWriter::install_new(namespace, store)
        }
        .unwrap();
        let (catalog, registry, authority) = lab::inputs(Path::new("/usr/bin/true"), namespace);
        let plan = writer.prepare(&registry, &catalog, &authority).unwrap();
        let slots = plan.bindings().executables.clone();
        drop(writer); // Важно: отрицательный результат не может быть отказом state-directory lock.
        let saved = state(&root);
        let ids = identities(&pins);
        refusal(namespace, &root, !snapshot, "opposite-open-api");
        assert_eq!(state(&root), saved);
        assert_eq!(identities(&pins), ids);
        check_metadata(namespace, &root, &pins, snapshot);
        let mut restored = open(namespace, &root, snapshot).unwrap();
        assert_eq!(
            restored
                .prepare(&registry, &catalog, &authority)
                .unwrap()
                .bindings()
                .executables,
            slots
        );
        drop(restored);
        assert_eq!(state(&root), saved);
        assert_eq!(identities(&pins), ids);
        println!(
            "MODE_PRESERVED {}",
            serde_json::json!({"snapshot":snapshot,"pin_ids":ids.iter().map(|(p,id)|(p.to_string_lossy(),id)).collect::<Vec<_>>(),"slot_files":saved.len(),"slots":slots.len()})
        );
        fs::remove_dir_all(&pins).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
    println!("MODE_CLEANED");
}

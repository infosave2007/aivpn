#![cfg(all(target_os = "linux", feature = "linux-kernel"))]

use aivpn_desktop_agent::linux::kernel::{embedded_programs, PinnedKernel};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, c_void, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

unsafe extern "C" {
    fn bpf_obj_get(path: *const c_char) -> c_int;
    fn bpf_obj_get_info_by_fd(fd: c_int, info: *mut c_void, size: *mut u32) -> c_int;
    fn bpf_map_lookup_elem(fd: c_int, key: *const c_void, value: *mut c_void) -> c_int;
    fn bpf_map_update_elem(
        fd: c_int,
        key: *const c_void,
        value: *const c_void,
        flags: u64,
    ) -> c_int;
    fn bpf_map_delete_elem(fd: c_int, key: *const c_void) -> c_int;
}

#[test]
#[ignore = "Нужен изолированный стенд с bpffs и BPF LSM"]
fn a_killed_owner_keeps_enforcing_the_pinned_policy() {
    require_native_guest();
    user_probe(false);
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "pin_crash_child",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("AIVPN_PIN_CRASH_CHILD", "1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = ChildOwner(child);
    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(child.0.stdout.take().unwrap());
    loop {
        let mut line = String::new();
        assert_ne!(
            reader.read_line(&mut line).unwrap(),
            0,
            "Владелец должен завершить установку"
        );
        if line.contains("PIN_CRASH_READY") {
            break;
        }
    }
    let path = PathBuf::from("/sys/fs/bpf/aivpn_app_routes").join("34".repeat(16));
    let _cleanup = OwnPins(path.clone());
    let before = identity(&path.join("links/root_00"));
    user_probe(true);
    child.0.kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    assert_eq!(identity(&path.join("links/root_00")), before);
    user_probe(true);
    let policies = open_pin(&path.join("maps/policies"));
    let key = (1u64 << 32) | 1000;
    assert_eq!(
        unsafe { bpf_map_delete_elem(policies.as_raw_fd(), (&key as *const u64).cast()) },
        0
    );
    user_probe(false);
}

#[test]
#[ignore = "Нужен изолированный стенд с bpffs и BPF LSM"]
fn killing_during_pin_prefix_does_not_break_system_sockets() {
    require_native_guest();
    use std::os::unix::process::ExitStatusExt;
    for cut in ["maps/path_key", "links/root_16", "links/root_28"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "pin_cut_child",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("LD_PRELOAD", "/lab/kernel-pin-faults.so")
            .env("AIVPN_KERNEL_PIN_KILL", cut)
            .output()
            .unwrap();
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGKILL),
            "{cut}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let path = PathBuf::from("/sys/fs/bpf/aivpn_app_routes").join("35".repeat(16));
        let cleanup = OwnPins(path.clone());
        assert!(path.exists());
        assert!(!path.join("metadata").exists());
        user_probe(false);
        drop(cleanup);
        user_probe(false);
    }
}

#[test]
#[ignore = "Дочерний процесс проверки гибели посреди pinning"]
fn pin_cut_child() {
    require_native_guest();
    assert!(std::env::var_os("AIVPN_KERNEL_PIN_KILL").is_some());
    let _pinned = PinnedKernel::install_new([0x35; 16]).unwrap();
    panic!("Стенд должен завершить процесс до публикации metadata");
}

#[test]
#[ignore = "Дочерний процесс проверки SIGKILL"]
fn pin_crash_child() {
    require_native_guest();
    assert_eq!(std::env::var("AIVPN_PIN_CRASH_CHILD").as_deref(), Ok("1"));
    let _pinned = PinnedKernel::install_new([0x34; 16]).unwrap();
    let policy = blocking_policy();
    let policies = open_pin(
        &Path::new("/sys/fs/bpf/aivpn_app_routes")
            .join("34".repeat(16))
            .join("maps/policies"),
    );
    let key = (1u64 << 32) | 1000;
    assert_eq!(
        unsafe {
            bpf_map_update_elem(
                policies.as_raw_fd(),
                (&key as *const u64).cast(),
                policy.as_ptr().cast(),
                0,
            )
        },
        0
    );
    println!("PIN_CRASH_READY");
    use std::io::Write;
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "Дочерний процесс проверки пользовательского трафика"]
fn pin_user_probe_child() {
    require_native_guest();
    assert_eq!(unsafe { libc::geteuid() }, 1000);
    let blocked = std::env::var("AIVPN_PIN_USER_BLOCKED").unwrap() == "1";
    for address in ["127.0.0.1:9", "[::1]:9"] {
        let local = if address.starts_with('[') {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let socket = std::net::UdpSocket::bind(local).unwrap();
        let result = socket.send_to(b"pinned-policy", address);
        if blocked {
            assert_eq!(
                result.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        } else {
            assert_eq!(result.unwrap(), 13);
        }
    }
}

fn blocking_policy() -> Vec<u8> {
    use aivpn_desktop_policy::*;
    let authority = Authority {
        user: Owner::LinuxUser { uid: 1000 },
        machine_admin: false,
    };
    let mut catalog = ProfileCatalog::new(Platform::Linux, [0x34; 16]);
    let id = catalog
        .register(&authority, authority.user.clone(), vec![])
        .unwrap();
    catalog
        .set_global_dns(
            &id,
            &Authority {
                machine_admin: true,
                ..authority.clone()
            },
        )
        .unwrap();
    let policy = Policy::validate(
        PolicyDocument {
            version: 1,
            id: "crash-gate".into(),
            generation: 1,
            platform: Platform::Linux,
            owner: authority.user.clone(),
            default_action: Action::Block {},
            dns: DnsPolicy::SharedVpn {
                profile: id.clone(),
                acknowledge_outage: true,
            },
            rules: vec![],
        },
        &authority,
    )
    .unwrap();
    let mut bindings = KernelBindings::default();
    bindings
        .profiles
        .insert(id, std::num::NonZeroU32::new(1).unwrap());
    KernelPolicy::compile(&policy, &catalog, &authority, &bindings)
        .unwrap()
        .to_native_bytes()
}

fn user_probe(blocked: bool) {
    use std::os::unix::process::CommandExt;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "pin_user_probe_child",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("AIVPN_PIN_USER_BLOCKED", if blocked { "1" } else { "0" })
        .uid(1000)
        .gid(1000)
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

struct ChildOwner(std::process::Child);
impl Drop for ChildOwner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "Нужен изолированный стенд с bpffs и BPF LSM"]
fn a_private_bpffs_cannot_claim_persistent_system_protection() {
    require_native_guest();
    std::thread::spawn(|| {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                libc::mount(
                    c"bpf".as_ptr(),
                    c"/sys/fs/bpf".as_ptr(),
                    c"bpf".as_ptr(),
                    0,
                    c"mode=0700".as_ptr().cast(),
                )
            },
            0
        );
        let error = PinnedKernel::install_new([0x32; 16])
            .err()
            .expect("Временный bpffs не подтверждает сохранение защиты");
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    })
    .join()
    .unwrap();
}

#[test]
#[ignore = "Нужен изолированный стенд с bpffs и BPF LSM"]
fn pin_failures_remove_only_the_new_instance_and_preserve_system_sockets() {
    require_native_guest();
    for needle in [
        "maps/path_key",
        "programs/prepare_socket",
        "links/root_00",
        "links/root_16",
        "metadata",
    ] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "pin_failure_child",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("LD_PRELOAD", "/lab/kernel-pin-faults.so")
            .env("AIVPN_KERNEL_PIN_FAIL", needle)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{needle}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[ignore = "Дочерний процесс проверки отказа pinning"]
fn pin_failure_child() {
    require_native_guest();
    assert!(std::env::var_os("AIVPN_KERNEL_PIN_FAIL").is_some());
    let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
    let error = PinnedKernel::install_new([0x33; 16])
        .err()
        .expect("Стенд отклоняет выбранный pin");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        std::fs::read_dir("/proc/self/fd").unwrap().count(),
        before,
        "Отказ установки должен закрывать дескрипторы links, программ, карт и каталогов"
    );
    assert!(!Path::new("/sys/fs/bpf/aivpn_app_routes")
        .join("33".repeat(16))
        .exists());
    for family in [libc::AF_INET, libc::AF_INET6] {
        let descriptor = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        assert!(descriptor >= 0, "Откат не должен запрещать SYSTEM-сокеты");
        drop(unsafe { OwnedFd::from_raw_fd(descriptor) });
    }
}

#[test]
#[ignore = "Нужен изолированный стенд с bpffs и BPF LSM"]
fn persisted_guards_survive_owner_drop_and_duplicate_installation() {
    require_native_guest();
    let namespace = [0x31; 16];
    let path = PathBuf::from("/sys/fs/bpf/aivpn_app_routes").join("31".repeat(16));
    let pinned = PinnedKernel::install_new(namespace).unwrap();
    let _cleanup = OwnPins(path.clone());
    assert_network_guard_placement(&path);
    let before = identity(&path.join("links/root_00"));
    let profile = identity(&path.join("maps/profiles"));
    let duplicate = PinnedKernel::install_new(namespace)
        .err()
        .expect("Существующие pins нельзя заменять");
    assert_eq!(duplicate.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(identity(&path.join("links/root_00")), before);
    assert_eq!(identity(&path.join("maps/profiles")), profile);
    drop(pinned);
    assert_eq!(identity(&path.join("links/root_00")), before);
    assert_eq!(identity(&path.join("maps/profiles")), profile);

    let descriptor = open_pin(&path.join("metadata"));
    let zero = 0u32;
    let mut metadata = [0u8; 64];
    assert_eq!(
        unsafe {
            bpf_map_lookup_elem(
                descriptor.as_raw_fd(),
                (&zero as *const u32).cast(),
                metadata.as_mut_ptr().cast(),
            )
        },
        0
    );
    assert_eq!(&metadata[..4], &1u32.to_ne_bytes());
    assert_eq!(&metadata[8..24], &namespace);
    assert_eq!(&metadata[24..56], &Sha256::digest(embedded_programs())[..]);
    assert!(
        unsafe {
            bpf_map_update_elem(
                descriptor.as_raw_fd(),
                (&zero as *const u32).cast(),
                metadata.as_ptr().cast(),
                0,
            )
        } < 0,
        "Метаданные должны быть закрыты от записи даже для открытого root FD"
    );
}

fn open_pin(path: &Path) -> OwnedFd {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let fd = unsafe { bpf_obj_get(path.as_ptr()) };
    assert!(
        fd >= 0,
        "Не удалось открыть собственный pin: {}",
        std::io::Error::last_os_error()
    );
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn identity(path: &Path) -> u32 {
    (kernel_info(path)[0] >> 32) as u32
}

fn kernel_info(path: &Path) -> [u64; 32] {
    let descriptor = open_pin(path);
    let mut info = [0u64; 32];
    let mut size = std::mem::size_of_val(&info) as u32;
    assert_eq!(
        unsafe {
            bpf_obj_get_info_by_fd(descriptor.as_raw_fd(), info.as_mut_ptr().cast(), &mut size)
        },
        0
    );
    let id = (info[0] >> 32) as u32;
    assert_ne!(id, 0);
    info
}

fn assert_network_guard_placement(path: &Path) {
    use std::collections::BTreeSet;
    let mut expected = BTreeSet::new();
    for (name, hook, priority) in [
        ("guard_profile_input", 0, -150),
        ("guard_profile_forward", 2, -150),
        ("guard_marked_output", 4, i32::MAX - 2),
        ("guard_final_output", 4, i32::MAX - 1),
    ] {
        let program = identity(&path.join("programs").join(name));
        for family in [libc::AF_INET as u32, libc::AF_INET6 as u32] {
            expected.insert((program, family, hook, priority, 0u32));
        }
    }
    let mut actual = BTreeSet::new();
    for entry in std::fs::read_dir(path.join("links")).unwrap() {
        let info = kernel_info(&entry.unwrap().path());
        if info[0] as u32 == 10 {
            // Linux UAPI bpf_link_info.netfilter: pf, hooknum, priority, flags.
            actual.insert((
                info[1] as u32,
                info[2] as u32,
                (info[2] >> 32) as u32,
                info[3] as u32 as i32,
                (info[3] >> 32) as u32,
            ));
        }
    }
    assert_eq!(
        actual, expected,
        "Проверяем фактические точки и порядок фильтрации в ядре"
    );
}

struct OwnPins(PathBuf);
impl Drop for OwnPins {
    fn drop(&mut self) {
        for group in ["links", "programs", "maps"] {
            let path = self.0.join(group);
            if let Ok(entries) = std::fs::read_dir(&path) {
                let mut entries: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
                entries.sort();
                for entry in entries.into_iter().rev() {
                    let _ = std::fs::remove_file(entry);
                }
            }
            let _ = std::fs::remove_dir(path);
        }
        let _ = std::fs::remove_file(self.0.join("metadata"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn require_native_guest() {
    assert!(std::fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_ascii_whitespace()
        .any(|word| word == "aivpn.app-routing-lab=1"));
    assert_eq!(
        std::fs::read_to_string("/lab/.app-routing-guest").unwrap(),
        "aivpn-offline-routing-lab\n"
    );
}

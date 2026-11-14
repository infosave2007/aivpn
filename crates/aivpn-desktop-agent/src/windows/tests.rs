use super::*;

#[test]
fn rejects_pipe_path_injection() {
    for name in ["", "..", "a/b", "a\\b", "a\0b", "имя", &"a".repeat(129)] {
        assert!(pipe_name(name, false).is_err());
    }
    assert!(pipe_name("Agent_123-abc", true).is_ok());
}

#[test]
fn deadline_and_stop_are_absolute() {
    let stopped = AtomicBool::new(true);
    assert_eq!(
        api::remaining(Instant::now() + TIMEOUT, &stopped)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    let running = AtomicBool::new(false);
    assert_eq!(
        api::remaining(Instant::now() - TIMEOUT, &running)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn impersonated_system_cannot_open_state() {
    use windows_sys::Win32::Security::*;
    check(unsafe { ImpersonateSelf(SecurityIdentification) }).unwrap();
    let denied = security::service_authority().is_err();
    check(unsafe { RevertToSelf() }).unwrap();
    assert!(denied);
    security::service_authority().unwrap();
}

#[test]
fn both_ready_reserve_admin_without_starving_public() {
    assert_eq!(select_endpoint(true, true, false), Some(true));
    assert_eq!(select_endpoint(true, true, true), Some(false));
    assert_eq!(select_endpoint(false, true, true), Some(true));
    assert_eq!(select_endpoint(true, false, false), Some(false));
    assert_eq!(select_endpoint(false, false, false), None);
}

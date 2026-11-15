use super::*;
use crate::state::StateFile;
use aivpn_desktop_policy::{Platform, ProfileCatalog};

struct Store;
impl ControlStore for Store {
    fn load(&self, _: StateFile) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn replace(&mut self, _: StateFile, _: &[u8]) -> io::Result<()> {
        unreachable!("Проверка надзора не меняет состояние")
    }
    fn clear_pending(&mut self) -> io::Result<()> {
        unreachable!("Проверка надзора не меняет состояние")
    }
}
struct Backend;
impl<S: crate::control::ControlStore> RoutingBackend<S> for Backend {
    fn installed_state(&self) -> crate::control::InstalledState {
        crate::control::InstalledState::Active
    }
    fn supported(&self) -> bool {
        true
    }
    fn install(
        &mut self,
        _store: &S,
        _: &crate::control::ControlState,
        _: &ProfileCatalog,
    ) -> io::Result<()> {
        Ok(())
    }
    fn block(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn unexpected_acceptor_or_io_exit_is_reported_without_an_external_stop() {
    for accept_failed in [false, true] {
        let (listener, _) = ControlServer::new(UnixListener::bind("").unwrap()).unwrap();
        let stop = listener.stop.clone();
        let cleanup = stop.clone();
        let (accept_release, accept_wait) = mpsc::channel::<()>();
        let (io_release, io_wait) = mpsc::channel::<()>();
        let acceptor = thread::spawn(move || {
            if !accept_failed {
                let _ = accept_wait.recv();
            }
            Ok(())
        });
        let worker = thread::spawn(move || {
            if accept_failed {
                let _ = io_wait.recv();
            }
        });
        let (events, receiver) = mpsc::sync_channel(1);
        let (result, completed) = mpsc::channel();
        let driver = thread::spawn(move || {
            let workers = vec![worker];
            let mut control = Control::open(Platform::Linux, [91; 16], Store, Backend).unwrap();
            let response = write_state(&mut control, &receiver, &stop, &acceptor, &workers);
            result.send(response).unwrap();
            let _ = acceptor.join();
            join_workers(workers).unwrap();
        });
        let response = completed.recv_timeout(Duration::from_secs(1));
        cleanup.stop();
        drop(accept_release);
        drop(io_release);
        drop(events);
        driver.join().unwrap();
        assert!(response.unwrap().is_err(), "accept_failed={accept_failed}");
    }
}

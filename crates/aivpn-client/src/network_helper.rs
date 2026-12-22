//! Встроенные сетевые операции с фиксированными режимами и ограниченным вводом.
mod batch;
mod dns;
mod owned;
mod session;

pub fn run(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> std::process::ExitCode {
    let arguments: Vec<_> = arguments.into_iter().collect();
    // С отдельным именем процесс переживает `killall -9 aivpn-client` и убирает
    // за клиентом TUN, маршруты и правила DNS.
    unsafe { libc::prctl(libc::PR_SET_NAME, b"aivpn-nethelper\0".as_ptr()) };
    let result = match arguments.as_slice() {
        [mode] if mode == "--tun-session" => session::serve(),
        [mode] if mode == "--privileged-tun-session" => session::serve_privileged(),
        _ => {
            eprintln!("Неизвестный режим сетевого помощника");
            return std::process::ExitCode::from(64);
        }
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Сетевой помощник: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

pub(crate) fn clear_owned_routes() -> std::io::Result<()> {
    owned::clear_stale()
}

pub(crate) fn clear_dns() {
    dns::clear();
}

pub(crate) fn acquire_firewall(uid: Option<u32>) -> std::io::Result<std::fs::File> {
    session::acquire_firewall(uid)
}

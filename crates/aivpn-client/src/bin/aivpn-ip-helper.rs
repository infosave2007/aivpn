#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    aivpn_client::network_helper::run(std::env::args_os().skip(1))
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Сетевой помощник этой сборки предназначен для Linux");
    std::process::ExitCode::FAILURE
}

fn main() {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Err(error) = aivpn_client::routing_service::run() {
        eprintln!("Служба маршрутизации завершилась: {error}");
        std::process::exit(1);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    std::process::exit(1);
}

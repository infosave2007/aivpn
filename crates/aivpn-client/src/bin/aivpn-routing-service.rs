#[cfg(target_os = "linux")]
#[path = "../routing_service/linux.rs"]
mod service;
#[cfg(target_os = "windows")]
#[path = "../routing_service/windows.rs"]
mod service;

fn main() {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Err(error) = service::run() {
        eprintln!("Служба маршрутизации завершилась: {error}");
        std::process::exit(1);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        eprintln!("Для этой платформы требуется нативный запуск службы");
        std::process::exit(1);
    }
}

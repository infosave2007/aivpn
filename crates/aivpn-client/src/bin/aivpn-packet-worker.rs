#[cfg(target_os = "linux")]
#[path = "../managed_worker.rs"]
mod managed_worker;

#[cfg(target_os = "windows")]
#[path = "../managed_worker_windows.rs"]
mod managed_worker;

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[path = "../managed_worker_config.rs"]
mod managed_worker_config;

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[path = "../managed_administration.rs"]
mod managed_administration;

fn main() {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Err(error) = managed_worker::run() {
        eprintln!("Работник завершился: {error}");
        std::process::exit(1);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[path = "../managed_worker.rs"]
mod managed_worker;

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(error) = managed_worker::run() {
        eprintln!("Работник завершился: {error}");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    std::process::exit(1);
}

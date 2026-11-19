#[cfg(any(target_os = "linux", target_os = "windows"))]
mod app_control;

fn main() -> std::process::ExitCode {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        app_control::run()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        eprintln!("Управление split по приложениям поддерживается в Linux и Windows");
        std::process::ExitCode::FAILURE
    }
}

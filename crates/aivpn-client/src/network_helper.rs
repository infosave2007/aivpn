//! Встроенные сетевые операции с фиксированными режимами и ограниченным вводом.
mod batch;
mod session;

pub fn run(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> std::process::ExitCode {
    let arguments: Vec<_> = arguments.into_iter().collect();
    if arguments == [std::ffi::OsString::from("--tun-session")] {
        return match session::serve() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Сетевой помощник: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    batch::run(arguments)
}

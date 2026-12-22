use std::ffi::OsStr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// Флаг запуска GUI не наследуется консольными утилитами клиента.
pub(crate) fn without_console(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible;

    #[test]
    fn no_visible_console_and_output_is_preserved() {
        const CHILD: &str = "AIVPN_TEST_CONSOLE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let window = unsafe { GetConsoleWindow() };
            assert!(window.is_null() || unsafe { IsWindowVisible(window) } == 0);
            println!("stdout-ok");
            eprintln!("stderr-ok");
            return;
        }

        let output = without_console(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_command::tests::no_visible_console_and_output_is_preserved",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("stdout-ok"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("stderr-ok"));
    }
}

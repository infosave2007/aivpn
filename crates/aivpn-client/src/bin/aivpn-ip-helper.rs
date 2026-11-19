fn main() -> std::process::ExitCode {
    aivpn_client::network_helper::run(std::env::args_os().skip(1))
}

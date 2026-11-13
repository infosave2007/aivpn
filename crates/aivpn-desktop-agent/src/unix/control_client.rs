use super::{rpc::invalid_message, Frame, LocalStream};
use crate::protocol::{Request, Response};
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Один запрос к root-службе. Соединение закрывается после ответа или ошибки.
pub fn call_root_control(stream: UnixStream, request: &Request) -> io::Result<Response> {
    require_initial_namespace()?;
    let mut stream = LocalStream::new(stream);
    if stream.peer_credentials()?.uid != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Управляющее соединение не принадлежит root-службе",
        ));
    }
    let payload = request.to_json().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Некорректный управляющий запрос",
        )
    })?;
    stream.send(&payload, &[])?;
    check_response(stream.receive(Some(Duration::from_secs(5)))?, request)
}

fn require_initial_namespace() -> io::Result<()> {
    // В дочернем user namespace UID 0 может принадлежать обычному пользователю.
    let mapping = std::fs::File::open("/proc/thread-self/uid_map")?;
    check_mapping(mapping)
}

fn check_mapping(mapping: impl Read) -> io::Result<()> {
    let mut bytes = Vec::new();
    mapping.take(129).read_to_end(&mut bytes)?;
    if bytes.len() > 128 || !initial_mapping(&bytes) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Управляющий клиент требует исходное пространство UID",
        ));
    }
    Ok(())
}

fn initial_mapping(bytes: &[u8]) -> bool {
    bytes
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .eq([b"0".as_slice(), b"0", b"4294967295"])
}

fn check_response(frame: Frame, request: &Request) -> io::Result<Response> {
    if !frame.descriptors.is_empty() {
        return Err(invalid_message());
    }
    let response = Response::from_json(&frame.payload).map_err(|_| invalid_message())?;
    if response.id() != request.id() {
        return Err(invalid_message());
    }
    Ok(response)
}

#[cfg(test)]
#[path = "../../tests/support/control_client_unit.rs"]
mod tests;

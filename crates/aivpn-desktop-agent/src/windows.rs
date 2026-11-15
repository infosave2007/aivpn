//! Локальное управление Windows с проверкой учетных данных ОС.
//!
//! Два постоянных экземпляра pipe ограничивают admission без очереди потоков.
//! Готовые user/admin соединения чередуются; первый выбор отдан admin.
mod api;
pub mod driver;
mod security;

use crate::{
    control::{Control, ControlStore, RoutingBackend},
    protocol::{Request, Response},
    state::StateDirectory,
};
use aivpn_desktop_policy::Platform;
use api::{check, invalid, Handle, Operation, TIMEOUT};
use std::{
    io,
    path::Path,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::SetEvent},
};

/// Control и хранилище создаются на потоке службы после проверки LocalSystem.
/// Библиотека не создает фоновых потоков и не устанавливает Windows-службу.
pub struct ControlServer<S, B> {
    ordinary: Handle,
    admin: Handle,
    control: Control<S, B>,
}
impl<B: RoutingBackend<StateDirectory>> ControlServer<StateDirectory, B> {
    pub fn open(name: &str, directory: &Path, namespace: [u8; 16], backend: B) -> io::Result<Self> {
        Self::bind(name, || {
            Control::open(
                Platform::Windows,
                namespace,
                StateDirectory::open(directory)?,
                backend,
            )
        })
    }
}
impl<S: ControlStore, B: RoutingBackend<S>> ControlServer<S, B> {
    /// Фабрика исполняется только в проверенном контексте службы, после захвата обоих имен.
    pub fn bind(
        name: &str,
        create: impl FnOnce() -> io::Result<Control<S, B>>,
    ) -> io::Result<Self> {
        security::service_authority()?;
        let ordinary = create_pipe(name, false)?;
        let admin = create_pipe(name, true)?;
        let control = create()?;
        security::service_authority()?;
        Ok(Self {
            ordinary,
            admin,
            control,
        })
    }

    /// Один запрос и один ответ на соединение, общий срок обмена две секунды.
    /// stop прерывает ожидания I/O; начатая транзакция Control заканчивается синхронно.
    pub fn run(&mut self, stop: &AtomicBool) -> io::Result<()> {
        security::service_authority()?;
        let result = serve(&self.ordinary, &self.admin, &mut self.control, stop);
        unsafe {
            DisconnectNamedPipe(self.ordinary.raw());
            DisconnectNamedPipe(self.admin.raw());
        }
        result
    }
}

fn serve<S: ControlStore, B: RoutingBackend<S>>(
    ordinary: &Handle,
    admin: &Handle,
    control: &mut Control<S, B>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut public_accept = accept(ordinary)?;
    let mut admin_accept = accept(admin)?;
    let mut previous_admin = false;
    while !stop.load(Ordering::Acquire) {
        let next = ready_endpoint(&public_accept, &admin_accept, previous_admin)?;
        if next == Some(true) {
            previous_admin = true;
            admin_accept = exchange(admin, admin_accept, control, stop)?;
        } else if next == Some(false) {
            previous_admin = false;
            public_accept = exchange(ordinary, public_accept, control, stop)?;
        } else {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    Ok(())
}

fn ready_endpoint(
    public: &Operation<'_>,
    admin: &Operation<'_>,
    previous_admin: bool,
) -> io::Result<Option<bool>> {
    Ok(select_endpoint(
        public.ready()?,
        admin.ready()?,
        previous_admin,
    ))
}

fn select_endpoint(public: bool, admin: bool, previous_admin: bool) -> Option<bool> {
    if admin && (!public || !previous_admin) {
        Some(true)
    } else if public {
        Some(false)
    } else {
        None
    }
}

fn exchange<'a, S: ControlStore, B: RoutingBackend<S>>(
    pipe: &'a Handle,
    accepted: Operation<'a>,
    control: &mut Control<S, B>,
    stop: &AtomicBool,
) -> io::Result<Operation<'a>> {
    // Ошибка клиента завершает только его соединение. Следующий запрос идет в новый кадр.
    let _ = request_response(pipe, control, stop);
    drop(accepted);
    check(unsafe { DisconnectNamedPipe(pipe.raw()) })?;
    accept(pipe)
}

fn request_response<S: ControlStore, B: RoutingBackend<S>>(
    pipe: &Handle,
    control: &mut Control<S, B>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    let payload = api::receive(pipe, deadline, stop)?;
    let authority = security::client_authority(pipe.raw())?;
    let request = Request::from_json(&payload).map_err(|_| invalid())?;
    api::remaining(deadline, stop)?;
    security::service_authority()?;
    let response = control.handle(&authority, request);
    send_response(pipe, &response, deadline, stop)
}

fn send_response(
    pipe: &Handle,
    response: &Response,
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<()> {
    let payload = response.to_json().map_err(|_| invalid())?;
    api::send(pipe, &payload, deadline, stop)?;
    let mut ack = [0];
    api::read(pipe, &mut ack, deadline, stop)?;
    if ack != [0xa1] {
        return Err(invalid());
    }
    Ok(())
}

fn pipe_name(name: &str, admin: bool) -> io::Result<Vec<u16>> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(format!(
        "\\\\.\\pipe\\aivpn-{name}-{}\0",
        if admin { "admin" } else { "user" }
    )
    .encode_utf16()
    .collect())
}

fn create_pipe(name: &str, admin: bool) -> io::Result<Handle> {
    let name = pipe_name(name, admin)?;
    let descriptor = security::Descriptor::new(admin)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    Handle::new(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            &attributes,
        )
    })
}

fn accept(pipe: &Handle) -> io::Result<Operation<'_>> {
    let mut op = Operation::new(pipe)?;
    let result = unsafe { ConnectNamedPipe(pipe.raw(), op.pointer()) };
    if result == 0
        && matches!(
            unsafe { GetLastError() },
            ERROR_PIPE_CONNECTED | ERROR_NO_DATA
        )
    {
        // Ранний disconnect обрабатывается как готовое соединение с ошибкой чтения.
        // Общий exchange выполнит DisconnectNamedPipe и rearm, сохраняя stop и fairness.
        check(unsafe { SetEvent((*op.pointer()).hEvent) })?;
    } else {
        op.started(result)?;
    }
    Ok(op)
}

pub struct ControlClient;
impl ControlClient {
    /// Проверка защищенного SYSTEM endpoint завершается до передачи JSON.
    pub fn call(name: &str, request: &Request) -> io::Result<Response> {
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let stop = AtomicBool::new(false);
        let admin = security::is_admin()?;
        let pipe = connect(name, admin, deadline, &stop)?;
        security::authenticate_server(pipe.raw(), admin)?;
        let payload = request.to_json().map_err(|_| invalid())?;
        api::send(&pipe, &payload, deadline, &stop)?;
        receive_response(&pipe, request, deadline, &stop)
    }
}

fn receive_response(
    pipe: &Handle,
    request: &Request,
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<Response> {
    let payload = api::receive(pipe, deadline, stop)?;
    let response = Response::from_json(&payload).map_err(|_| invalid())?;
    if response.id() != request.id() {
        return Err(invalid());
    }
    api::write(pipe, &[0xa1], deadline, stop)?;
    Ok(response)
}

fn connect(name: &str, admin: bool, deadline: Instant, stop: &AtomicBool) -> io::Result<Handle> {
    let name = pipe_name(name, admin)?;
    loop {
        api::remaining(deadline, stop)?;
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                security::CLIENT_ACCESS,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE {
            return Handle::new(raw);
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_PIPE_BUSY {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests;

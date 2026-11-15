use super::rpc::{IncomingControl, OutgoingControl};
use super::LocalStream;
use crate::control::{Control, ControlStore, RoutingBackend};
use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_INFLIGHT: usize = 32;
const PER_OWNER: usize = 4;
const ADMIN_RESERVE: usize = 2;
const REPLY_BUFFER_BYTES: libc::c_int = 32 * 1024;

/// Чтение и отправка ограничены отдельным пулом; состояние меняет вызывающий поток.
pub struct ControlServer {
    listener: Arc<UnixListener>,
    stop: ControlStop,
}

#[derive(Clone)]
pub struct ControlStop {
    listener: Arc<UnixListener>,
    stopped: Arc<AtomicBool>,
}

#[derive(Default)]
struct Counts {
    total: usize,
    owners: BTreeMap<u32, usize>,
}

struct Quota {
    counts: Mutex<Counts>,
    stop: ControlStop,
}

struct Permit {
    quota: Arc<Quota>,
    uid: u32,
}

struct Job {
    stream: UnixStream,
    _permit: Permit,
}

struct Pending {
    incoming: IncomingControl,
    reply: SyncSender<OutgoingControl>,
}

type Inbox = Arc<Mutex<Receiver<Job>>>;

struct StartFailure {
    error: io::Error,
    workers: Vec<JoinHandle<()>>,
}

struct StopOnExit(ControlStop);
impl Drop for StopOnExit {
    fn drop(&mut self) {
        self.0.stop();
    }
}

impl ControlServer {
    pub fn new(listener: UnixListener) -> io::Result<(Self, ControlStop)> {
        listener.set_nonblocking(false)?;
        let listener = Arc::new(listener);
        let stop = ControlStop {
            listener: listener.clone(),
            stopped: Arc::new(AtomicBool::new(false)),
        };
        Ok((
            Self {
                listener,
                stop: stop.clone(),
            },
            stop,
        ))
    }

    pub fn run<S: ControlStore, B: RoutingBackend<S>>(
        self,
        control: &mut Control<S, B>,
    ) -> io::Result<()> {
        let _stop_on_exit = StopOnExit(self.stop.clone());
        let (jobs, inbox) = mpsc::sync_channel(MAX_INFLIGHT);
        let (events, receiver) = mpsc::sync_channel(MAX_INFLIGHT);
        let quota = Arc::new(Quota {
            counts: Mutex::new(Counts::default()),
            stop: self.stop.clone(),
        });
        let workers = match start_workers(Arc::new(Mutex::new(inbox)), events, &self.stop) {
            Ok(workers) => workers,
            Err(failure) => {
                self.stop.stop();
                drop(jobs);
                let _ = join_workers(failure.workers);
                return Err(failure.error);
            }
        };
        let listener = self.listener.clone();
        let stop = self.stop.clone();
        let acceptor = thread::Builder::new()
            .name("aivpn-control-accept".into())
            .spawn(move || accept_connections(listener, stop, quota, jobs));
        let acceptor = match acceptor {
            Ok(acceptor) => acceptor,
            Err(error) => {
                self.stop.stop();
                let _ = join_workers(workers);
                return Err(error);
            }
        };
        let written = write_state(control, &receiver, &self.stop, &acceptor, &workers);
        self.stop.stop();
        drop(receiver);
        let accepted = acceptor
            .join()
            .map_err(|_| worker_failure())
            .and_then(|result| result);
        let handled = join_workers(workers);
        accepted.and(handled).and(written)
    }
}

impl ControlStop {
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        // shutdown будит accept, сохраняя владение клонированным listener.
        unsafe { libc::shutdown(self.listener.as_raw_fd(), libc::SHUT_RDWR) };
    }

    fn requested(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl Quota {
    fn claim(self: &Arc<Self>, uid: u32) -> Option<Permit> {
        let mut counts = match self.counts.lock() {
            Ok(counts) => counts,
            Err(_) => {
                self.stop.stop();
                return None;
            }
        };
        let owner = counts.owners.get(&uid).copied().unwrap_or(0);
        let ordinary = counts.total - counts.owners.get(&0).copied().unwrap_or(0);
        if counts.total >= MAX_INFLIGHT
            || owner >= PER_OWNER
            || (uid != 0 && ordinary >= MAX_INFLIGHT - ADMIN_RESERVE)
        {
            return None;
        }
        counts.total += 1;
        *counts.owners.entry(uid).or_default() += 1;
        Some(Permit {
            quota: self.clone(),
            uid,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let Ok(mut counts) = self.quota.counts.lock() else {
            self.quota.stop.stop();
            return;
        };
        counts.total -= 1;
        if let Some(owner) = counts.owners.get_mut(&self.uid) {
            *owner -= 1;
            if *owner == 0 {
                counts.owners.remove(&self.uid);
            }
        }
    }
}

fn accept_connections(
    listener: Arc<UnixListener>,
    stop: ControlStop,
    quota: Arc<Quota>,
    jobs: SyncSender<Job>,
) -> io::Result<()> {
    while !stop.requested() {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(job) = admit(stream, &quota) {
                    if jobs.send(job).is_err() {
                        break;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) if stop.requested() => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn admit(stream: UnixStream, quota: &Arc<Quota>) -> Option<Job> {
    let stream = LocalStream::new(stream);
    let uid = stream.peer_credentials().ok()?.uid;
    Some(Job {
        stream: stream.stream,
        _permit: quota.claim(uid)?,
    })
}

fn start_workers(
    inbox: Inbox,
    events: SyncSender<Pending>,
    stop: &ControlStop,
) -> Result<Vec<JoinHandle<()>>, StartFailure> {
    let mut workers = Vec::with_capacity(MAX_INFLIGHT);
    for index in 0..MAX_INFLIGHT {
        let inbox = inbox.clone();
        let events = events.clone();
        let stop = stop.clone();
        match thread::Builder::new()
            .name(format!("aivpn-control-io-{index}"))
            .spawn(move || read_requests(inbox, events, stop))
        {
            Ok(worker) => workers.push(worker),
            Err(error) => return Err(StartFailure { error, workers }),
        }
    }
    Ok(workers)
}

fn read_requests(inbox: Inbox, events: SyncSender<Pending>, stop: ControlStop) {
    loop {
        let job = {
            let Ok(inbox) = inbox.lock() else {
                return;
            };
            inbox.recv()
        };
        let Ok(job) = job else {
            return;
        };
        if stop.requested() {
            return;
        }
        handle_connection(job, &events);
    }
}

fn handle_connection(job: Job, events: &SyncSender<Pending>) {
    if reply_buffer(&job.stream).is_err() {
        return;
    }
    let Ok(incoming) = IncomingControl::receive(job.stream) else {
        return;
    };
    let (reply, response) = mpsc::sync_channel(1);
    if events.send(Pending { incoming, reply }).is_err() {
        return;
    }
    if let Ok(outgoing) = response.recv() {
        let _ = outgoing.send();
    }
}

fn reply_buffer(stream: &UnixStream) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&REPLY_BUFFER_BYTES as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn write_state<S: ControlStore, B: RoutingBackend<S>>(
    control: &mut Control<S, B>,
    receiver: &Receiver<Pending>,
    stop: &ControlStop,
    acceptor: &JoinHandle<io::Result<()>>,
    workers: &[JoinHandle<()>],
) -> io::Result<()> {
    while !stop.requested()
        && !acceptor.is_finished()
        && !workers.iter().any(JoinHandle::is_finished)
    {
        match receiver.recv_timeout(Duration::from_millis(250)) {
            Ok(pending) => {
                let _ = pending.reply.send(pending.incoming.execute(control));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if stop.requested() {
        Ok(())
    } else {
        Err(worker_failure())
    }
}

fn join_workers(workers: Vec<JoinHandle<()>>) -> io::Result<()> {
    let mut failed = false;
    for worker in workers {
        failed |= worker.join().is_err();
    }
    if failed {
        Err(worker_failure())
    } else {
        Ok(())
    }
}

fn worker_failure() -> io::Error {
    io::Error::other("Сбой обработчика локального управления")
}

#[cfg(test)]
#[path = "../../tests/support/control_service_supervision.rs"]
mod tests;

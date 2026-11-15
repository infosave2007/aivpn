//! Единственный вход работника - унаследованный приватный канал службы.

use aivpn_client::{
    client::ClientConfig, tunnel::TunnelConfig, AivpnClient, ConfirmedAssignment, ManagedEndpoint,
};
use aivpn_common::{
    error::{Error, Result},
    network_config::ClientNetworkConfig,
    transport::SocketGuard,
};
use aivpn_desktop_agent::{
    linux::{restrict_packet_worker, worker_protocol::InterfaceAssignment},
    unix::LocalStream,
};
use base64::Engine;
use std::{
    io,
    net::SocketAddr,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

struct ServiceChannel {
    stream: Arc<Mutex<LocalStream>>,
    generation: u64,
    peer: SocketAddr,
}

impl ServiceChannel {
    fn exchange(
        &self,
        mut event: serde_json::Value,
        descriptor: Option<BorrowedFd<'_>>,
    ) -> Result<Vec<u8>> {
        event["generation"] = self.generation.into();
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| Error::Session("Канал службы поврежден".into()))?;
        stream.send(
            &serde_json::to_vec(&event).map_err(io::Error::other)?,
            &descriptor.into_iter().collect::<Vec<_>>(),
        )?;
        let response = stream.receive(Some(Duration::from_secs(5)))?;
        if !response.descriptors.is_empty() {
            return Err(Error::Session(
                "Служба отказала в операции работника".into(),
            ));
        }
        Ok(response.payload)
    }
    fn call(&self, event: serde_json::Value, descriptor: Option<BorrowedFd<'_>>) -> Result<()> {
        if self.exchange(event, descriptor)? != b"ACK" {
            return Err(Error::InvalidPacket("Нет подтверждения службы"));
        }
        Ok(())
    }
    fn reconnect(&self) -> Result<u64> {
        let bytes = self.exchange(serde_json::json!({"event":"reconnecting"}), None)?;
        let reply: serde_json::Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let next = reply["next_generation"]
            .as_u64()
            .ok_or(Error::InvalidPacket("Нет нового поколения службы"))?;
        if next
            != self
                .generation
                .checked_add(1)
                .ok_or(Error::InvalidPacket("Исчерпано поколение службы"))?
        {
            return Err(Error::InvalidPacket("Чужое поколение службы"));
        }
        Ok(next)
    }
}

impl SocketGuard for ServiceChannel {
    fn allow_peer(&self, peer: SocketAddr) -> Result<()> {
        if peer != self.peer {
            return Err(Error::InvalidPacket("Чужой адрес транспорта"));
        }
        Ok(())
    }
    fn protect(&self, descriptor: i32) -> Result<()> {
        self.call(
            serde_json::json!({"event":"transport","peer":self.peer}),
            Some(unsafe { BorrowedFd::borrow_raw(descriptor) }),
        )
    }
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> aivpn_common::transport::ResolveFuture<'a> {
        Box::pin(async move {
            let address = SocketAddr::new(
                host.parse()
                    .map_err(|_| Error::InvalidPacket("Работник принимает только numeric адрес"))?,
                port,
            );
            self.allow_peer(address)?;
            Ok(vec![address])
        })
    }
}

impl ConfirmedAssignment for ServiceChannel {
    fn confirmed_assignment(&self, config: &ClientNetworkConfig) -> Result<()> {
        let assignment = InterfaceAssignment {
            client_ip: config.client_ip,
            server_vpn_ip: config.server_vpn_ip,
            prefix_len: config.prefix_len,
            mtu: config.mtu,
            mdh_len: config.mdh_len,
        };
        self.call(
            serde_json::json!({"event":"assignment","network":assignment}),
            None,
        )
    }
}

fn key(value: &serde_json::Value, field: &str) -> io::Result<[u8; 32]> {
    base64::engine::general_purpose::STANDARD
        .decode(
            value[field]
                .as_str()
                .ok_or_else(|| io::Error::other("Нет поля ключа профиля"))?,
        )
        .map_err(|_| io::Error::other("Некорректный формат ключа профиля"))?
        .try_into()
        .map_err(|_| io::Error::other("Некорректный размер ключа профиля"))
}

fn client_config(value: &serde_json::Value, name: String) -> io::Result<ClientConfig> {
    let psk = key(value, "p")?;
    let presets = aivpn_common::mask::preset_masks::all();
    let hash = blake3::derive_key("aivpn-bootstrap-mask-v1", &psk);
    let mask = presets[hash[0] as usize % presets.len()].clone();
    let network = serde_json::from_value(value["n"].clone()).map_err(io::Error::other)?;
    Ok(ClientConfig {
        server_addr: value["s"]
            .as_str()
            .ok_or_else(|| io::Error::other("Нет адреса сервера"))?
            .into(),
        server_public_key: key(value, "k")?,
        server_signing_key: Some(key(value, "sk")?),
        preshared_key: Some(psk),
        initial_mask: mask,
        tun_config: TunnelConfig::from_network_config(name, network, false),
        proxy_listen: None,
        proxy_dns: Vec::new(),
        mtls_cert: None,
        initial_adaptive_level: aivpn_common::quality::AdaptiveLevel::Off,
        polymorphic_base: None,
        share_mask_feedback: false,
        receive_mask_hints: false,
        country_code: None,
        mask_operator_pubkey: None,
        mask_verify_mode: Default::default(),
        network_change_notify: None,
        is_bootstrap_fallback: false,
        control_only: false,
        inbound_control_tap: None,
        node_identity: None,
        pool_node_id: None,
        remote_verified_node: None,
        remote_enroll_hook: None,
        transport: None,
    })
}

pub fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    // Descriptor 3 имеет только один владелец. Exec/env/FD allowlist задает служба.
    let control = unsafe { OwnedFd::from_raw_fd(3) };
    if unsafe { libc::geteuid() } == 0
        && (unsafe { libc::setgroups(0, std::ptr::null()) } != 0
            || unsafe { libc::setresgid(65532, 65532, 65532) } != 0
            || unsafe { libc::setresuid(65532, 65532, 65532) } != 0)
    {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { libc::geteuid() } != 65532 {
        return Err(Error::InvalidPacket("Работник запускается службой"));
    }
    restrict_packet_worker(control.as_fd())?;
    let monitor = control.try_clone()?;
    let mut stream = LocalStream::new(UnixStream::from(control));
    stream.send(b"RESTRICTED", &[])?;
    let mut start = stream.receive(Some(Duration::from_secs(5)))?;
    if start.descriptors.len() != 1 {
        return Err(Error::InvalidPacket("Нет пакетного канала"));
    }
    let profile: serde_json::Value =
        serde_json::from_slice(&start.payload).map_err(io::Error::other)?;
    let name = profile["name"]
        .as_str()
        .ok_or_else(|| io::Error::other("Нет имени интерфейса"))?
        .to_owned();
    let config = client_config(&profile["connection"], name.clone())?;
    let peer = config
        .server_addr
        .parse()
        .map_err(|_| io::Error::other("Некорректный numeric peer"))?;
    let generation = profile["generation"]
        .as_u64()
        .filter(|n| *n != 0)
        .ok_or(Error::InvalidPacket("Нет поколения службы"))?;
    let mut channel = Arc::new(ServiceChannel {
        stream: Arc::new(Mutex::new(stream)),
        generation,
        peer,
    });
    let shutdown = Arc::new(AtomicBool::new(false));
    let end = shutdown.clone();
    let observer = std::thread::spawn(move || {
        while !end.load(Ordering::Acquire) {
            let mut descriptor = libc::pollfd {
                fd: monitor.as_raw_fd(),
                events: libc::POLLHUP | libc::POLLRDHUP,
                revents: 0,
            };
            if unsafe { libc::poll(&mut descriptor, 1, 100) } < 0 || descriptor.revents != 0 {
                end.store(true, Ordering::Release);
                break;
            }
        }
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        use aivpn_client::reconnect::{
            should_reset_backoff, wait_reconnect_backoff, INITIAL_BACKOFF, MAX_BACKOFF,
        };
        let descriptor = start.descriptors.remove(0);
        let mut backoff = INITIAL_BACKOFF;
        loop {
            let endpoint =
                ManagedEndpoint::new(descriptor.try_clone()?, name.clone(), channel.clone())?;
            let config = client_config(&profile["connection"], name.clone())?;
            let mut client = AivpnClient::new_managed(config, endpoint, channel.clone())?;
            let started = std::time::Instant::now();
            let result = client.run(shutdown.clone()).await;
            client.disconnect().await;
            drop(client);
            if shutdown.load(Ordering::Acquire) {
                return result;
            }
            // ACK доказывает ready=0, отзыв cookie и новую service-owned lease.
            let next = channel.reconnect()?;
            channel = Arc::new(ServiceChannel {
                stream: channel.stream.clone(),
                generation: next,
                peer,
            });
            if should_reset_backoff(started.elapsed()) {
                backoff = INITIAL_BACKOFF;
            }
            wait_reconnect_backoff(backoff, &shutdown).await;
            if shutdown.load(Ordering::Acquire) {
                return Ok(());
            }
            backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
        }
    });
    shutdown.store(true, Ordering::Release);
    let _ = observer.join();
    let _ = channel.call(serde_json::json!({"event":"disconnected"}), None);
    result
}

#[cfg(test)]
mod assignment_tests {
    use super::*;
    use aivpn_common::network_config::VpnNetworkConfig;
    use aivpn_desktop_agent::linux::worker_protocol::WorkerEvent;

    fn round_trip(keepalive: Option<u8>) {
        let network = VpnNetworkConfig {
            server_vpn_ip: "10.77.0.1".parse().unwrap(),
            prefix_len: 24,
            mtu: 1280,
            ..Default::default()
        };
        let mut config = network.client_config("10.77.0.2".parse().unwrap()).unwrap();
        config.keepalive_secs = keepalive;
        config.validate().unwrap();
        let original = config.clone();
        let (worker, service) = UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            let mut service = LocalStream::new(service);
            let frame = service.receive(Some(Duration::from_secs(5))).unwrap();
            assert!(frame.descriptors.is_empty());
            let event = serde_json::from_slice::<WorkerEvent>(&frame.payload);
            let value: serde_json::Value = serde_json::from_slice(&frame.payload).unwrap();
            let mut unknown_event = value.clone();
            unknown_event["not_allowed"] = true.into();
            assert!(serde_json::from_value::<WorkerEvent>(unknown_event).is_err());
            let mut unknown_assignment = value;
            unknown_assignment["network"]["not_allowed"] = true.into();
            assert!(serde_json::from_value::<WorkerEvent>(unknown_assignment).is_err());
            service
                .send(if event.is_ok() { b"ACK" } else { b"REJECT" }, &[])
                .unwrap();
            event.map_err(|error| error.to_string())
        });
        let channel = ServiceChannel {
            stream: Arc::new(Mutex::new(LocalStream::new(worker))),
            generation: 7,
            peer: "192.0.2.1:443".parse().unwrap(),
        };
        let result = channel.confirmed_assignment(&config);
        let event = reader.join().unwrap();
        assert!(
            event.is_ok(),
            "Служба отклонила настоящий assignment: {:?}",
            event.err()
        );
        let WorkerEvent::Assignment {
            generation,
            network,
        } = event.unwrap()
        else {
            panic!("Чужое событие");
        };
        assert!(result.is_ok());
        assert_eq!(generation, 7);
        assert_eq!(network.client_ip, config.client_ip);
        assert_eq!(network.server_vpn_ip, config.server_vpn_ip);
        assert_eq!(network.prefix_len, config.prefix_len);
        assert_eq!(network.mtu, config.mtu);
        assert_eq!(network.mdh_len, config.mdh_len);
        assert_eq!(config, original);
    }

    #[test]
    fn assignment_without_keepalive_crosses_service_codec() {
        round_trip(None);
    }

    #[test]
    fn assignment_with_keepalive_crosses_service_codec() {
        round_trip(Some(10));
    }
}

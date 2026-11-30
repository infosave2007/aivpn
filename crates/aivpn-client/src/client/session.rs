use super::*;

#[cfg(test)]
mod rekey_counter_tests {
    use super::*;

    fn client() -> AivpnClient {
        AivpnClient::new(ClientConfig {
            server_addr: "127.0.0.1:443".into(),
            server_public_key: [0; 32],
            server_signing_key: None,
            preshared_key: None,
            initial_mask: aivpn_common::mask::preset_masks::bootstrap_default(),
            tun_config: TunnelConfig::default(),
            proxy_listen: None,
            proxy_dns: Vec::new(),
            mtls_cert: None,
            initial_adaptive_level: AdaptiveLevel::Off,
            polymorphic_base: None,
            share_mask_feedback: false,
            receive_mask_hints: false,
            country_code: None,
            mask_operator_pubkey: None,
            mask_verify_mode: Default::default(),
            network_change_notify: None,
            is_bootstrap_fallback: false,
            control_only: true,
            inbound_control_tap: None,
            node_identity: None,
            pool_node_id: None,
            remote_verified_node: None,
            remote_enroll_hook: None,
            transport: None,
        })
        .unwrap()
    }

    fn packet(keys: &SessionKeys, mut counter: u64, mdh_len: usize) -> Vec<u8> {
        let mut downlink = keys.clone();
        downlink.session_key = keys.session_key_s2c;
        aivpn_common::client_wire::build_random_mdh_packet(
            &downlink,
            &mut counter,
            &build_inner_packet(InnerType::Data, 0, &[0x45; 20]),
            None,
            mdh_len,
        )
        .unwrap()
    }

    #[test]
    fn authenticated_data_cache_write_waits_for_cache_test_guard() {
        use crate::bootstrap_cache::{LAST_GOOD_MASK, STICKY_MASK_TEST_LOCK};
        use std::sync::mpsc as sync_mpsc;

        let guard = STICKY_MASK_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = LAST_GOOD_MASK.lock().unwrap().take();
        let (ready_tx, ready_rx) = sync_mpsc::channel();
        let (done_tx, done_rx) = sync_mpsc::channel();
        let writer = std::thread::spawn(move || {
            let mut client = client();
            let keys = crypto::derive_session_keys(&[27; 32], None, &[28; 32]);
            client.session_keys = Some(keys.clone());
            let data = packet(&keys, 0, client.recv_mdh_len);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            ready_tx.send(()).unwrap();
            runtime
                .block_on(client.receive_and_write_packet(&data))
                .unwrap();
            done_tx.send(client.data_plane_proven).unwrap();
        });
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let early = done_rx.recv_timeout(Duration::from_millis(100));
        drop(guard);
        let isolated = matches!(early, Err(sync_mpsc::RecvTimeoutError::Timeout));
        let proven =
            early.unwrap_or_else(|_| done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        writer.join().unwrap();
        let _guard = STICKY_MASK_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *LAST_GOOD_MASK.lock().unwrap() = previous;
        assert!(proven, "Проверяется настоящий аутентифицированный DATA");
        assert!(
            isolated,
            "DATA другой fixture не должен менять кеш во время проверки stall"
        );
    }

    async fn staged_rekey() -> (AivpnClient, SessionKeys) {
        let mut client = client();
        let old_keys = crypto::derive_session_keys(&[7; 32], None, &[8; 32]);
        client.session_keys = Some(old_keys.clone());
        client
            .receive_and_write_packet(&packet(&old_keys, 1000, client.recv_mdh_len))
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        client.control_tx = Some(tx);
        let upload = Arc::new(Mutex::new(UploadCryptoState {
            keys: old_keys.clone(),
            counter: 1001,
            seq: 0,
            rekey_ack: VecDeque::new(),
        }));
        client.upload_state = Some(upload.clone());
        let sender = tokio::spawn(async move {
            assert!(matches!(
                rx.recv().await,
                Some(ControlPayload::KeyRotate { .. })
            ));
            upload
                .lock()
                .unwrap()
                .rekey_ack
                .pop_front()
                .unwrap()
                .send(())
                .unwrap();
        });
        client
            .handle_server_control(ControlPayload::KeyRotate {
                new_eph_pub: KeyPair::generate().public_key_bytes(),
            })
            .await
            .unwrap();
        sender.await.unwrap();
        assert!(client.pending_upload_keys.is_some());
        (client, old_keys)
    }

    #[tokio::test]
    async fn inline_rekey_tracks_more_than_512_authenticated_old_packets() {
        let (mut client, old_keys) = staged_rekey().await;
        for counter in 1001..=1700 {
            client
                .receive_and_write_packet(&packet(&old_keys, counter, client.recv_mdh_len))
                .await
                .unwrap();
        }
        assert_eq!(client.transition_recv_window.highest(), Some(1700));
        assert_eq!(client.recv_window.highest(), Some(1000));
        let keys = client.session_keys.clone().unwrap();
        client
            .receive_and_write_packet(&packet(&keys, 1701, client.recv_mdh_len))
            .await
            .expect("Новая эпоха должна видеть общий счетчик после старой очереди");
        assert_eq!(client.recv_window.highest(), Some(1701));
        assert!(client.pending_upload_keys.is_none());
    }

    fn can_find(client: &AivpnClient, counter: u64) -> bool {
        let keys = client.session_keys.as_ref().unwrap();
        let tag = crypto::generate_resonance_tag(
            &keys.tag_secret,
            counter,
            crypto::compute_time_window(crypto::current_timestamp_ms(), crypto::DEFAULT_WINDOW_MS),
        );
        client.recv_window.find_counter(&tag, keys) == Some(counter)
    }

    #[tokio::test]
    async fn inline_rekey_tamper_foreign_epoch_and_old_replay_do_not_advance_search() {
        let (mut client, old_keys) = staged_rekey().await;
        let foreign = crypto::derive_session_keys(&[17; 32], None, &[18; 32]);
        assert!(client
            .receive_and_write_packet(&packet(&foreign, 1200, client.recv_mdh_len))
            .await
            .is_err());
        let valid = packet(&old_keys, 1200, client.recv_mdh_len);
        let mut corrupt = valid.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(client.receive_and_write_packet(&corrupt).await.is_err());
        assert!(!can_find(&client, 1600));
        assert_eq!(client.recv_window.highest(), Some(1000));
        assert_eq!(client.transition_recv_window.highest(), Some(1000));

        client.receive_and_write_packet(&valid).await.unwrap();
        assert!(can_find(&client, 1600));
        assert_eq!(client.recv_window.highest(), Some(1000));
        assert!(client.receive_and_write_packet(&valid).await.is_err());
        assert!(client.pending_upload_keys.is_some());
        let keys = client.session_keys.clone().unwrap();
        // Hint старой эпохи не расходует тот же counter у нового ключа.
        let committed = packet(&keys, 1200, client.recv_mdh_len);
        client.receive_and_write_packet(&committed).await.unwrap();
        assert!(client.receive_and_write_packet(&committed).await.is_err());
        assert!(client.receive_and_write_packet(&valid).await.is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inline_rekey_kernel_rejection_does_not_advance_search() {
        let (mut client, old_keys) = staged_rekey().await;
        // Привязанное окно без доступного claim закрывает пакет тем же
        // условием, что и отказ replay_claim. Модуль ядра тест не загружает.
        client.kernel_replay_bound = true;
        client.kernel_prev_epoch = 1;
        client.kernel_accel = None;
        let rejected = packet(&old_keys, 1200, client.recv_mdh_len);
        client.receive_and_write_packet(&rejected).await.unwrap();
        assert_eq!(client.transition_recv_window.highest(), Some(1200));
        assert_eq!(client.recv_window.highest(), Some(1000));
        assert!(!can_find(&client, 1600));
        assert!(client.pending_upload_keys.is_some());
        // Отказ ядра не разрешает повтор уже проверенного старого пакета.
        client.kernel_replay_bound = false;
        assert!(client.receive_and_write_packet(&rejected).await.is_err());
        assert!(!can_find(&client, 1600));
    }

    #[tokio::test]
    async fn initial_pfs_transition_does_not_lend_its_old_counter() {
        let mut client = client();
        let old_keys = crypto::derive_session_keys(&[7; 32], None, &[8; 32]);
        client.session_keys = Some(crypto::derive_session_keys(&[9; 32], None, &[10; 32]));
        client.transition_recv_keys = Some(old_keys.clone());
        client.transition_recv_deadline = Some(Instant::now() + Duration::from_secs(2));
        client.transition_recv_window.mark(1000);
        assert!(client.pending_upload_keys.is_none());
        client
            .receive_and_write_packet(&packet(&old_keys, 1001, client.recv_mdh_len))
            .await
            .unwrap();
        assert_eq!(client.recv_window.highest(), None);
        assert!(!can_find(&client, 1513));
        let keys = client.session_keys.clone().unwrap();
        client
            .receive_and_write_packet(&packet(&keys, 0, client.recv_mdh_len))
            .await
            .unwrap();
        assert_eq!(client.recv_window.highest(), Some(0));
    }

    #[tokio::test]
    async fn inline_rekey_expiry_preserves_authenticated_search_cursor() {
        let (mut client, old_keys) = staged_rekey().await;
        for counter in 1001..=1700 {
            client
                .receive_and_write_packet(&packet(&old_keys, counter, client.recv_mdh_len))
                .await
                .unwrap();
        }
        assert_eq!(client.recv_window.highest(), Some(1000));
        client.transition_recv_deadline = Some(Instant::now() - Duration::from_secs(1));
        let keys = client.session_keys.clone().unwrap();
        client
            .receive_and_write_packet(&packet(&keys, 1701, client.recv_mdh_len))
            .await
            .expect("Истечение fallback не должно терять подтвержденный счетчик");
        assert_eq!(client.recv_window.highest(), Some(1701));
        assert!(client.pending_upload_keys.is_none());
        assert!(client.transition_recv_keys.is_none());
    }
}

#[cfg(test)]
mod initial_upload_tests {
    use super::*;

    #[tokio::test]
    async fn initial_retry_carries_ephemeral_and_advances_crypto() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        client.connect(server.local_addr().unwrap()).await.unwrap();
        let keys = crypto::derive_initial_session_keys(&[7; 32], None, &[8; 32]);
        let state = Arc::new(Mutex::new(UploadCryptoState {
            keys: keys.clone(),
            counter: 0,
            seq: 0,
            rekey_ack: VecDeque::new(),
        }));
        let mask = aivpn_common::mask::preset_masks::webrtc_zoom_v3();
        let (_data_tx, data_rx) = mpsc::channel(8);
        let (_control_tx, control_rx) = mpsc::channel(8);
        let task = tokio::spawn(AivpnClient::spawn_upload(
            data_rx,
            control_rx,
            aivpn_common::transport::udp_transport(client),
            MimicryEngine::new(mask.clone()),
            state.clone(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Duration::from_secs(8),
            aivpn_common::pacing::PacingMode::Full,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU8::new(0)),
            Arc::new(AtomicU64::new(8000)),
            Arc::new(AtomicU64::new(0)),
            Some([42; 32]),
            aivpn_common::mgmt::MgmtClient::new(),
            None,
        ));
        let mut nonces = Vec::new();
        for _ in 0..3 {
            let mut buf = [0; 2048];
            let n = tokio::time::timeout(Duration::from_millis(1500), server.recv(&mut buf))
                .await
                .expect("Повтор init не должен ждать keepalive")
                .unwrap();
            let eph_offset = mask.eph_pub_offset as usize;
            assert_eq!(&buf[eph_offset..eph_offset + 32], &[42; 32]);
            let nonce_offset = eph_offset + 32;
            assert!(n >= nonce_offset + 24);
            let nonce = buf[nonce_offset..nonce_offset + 24].to_vec();
            assert!(!nonces.contains(&nonce), "Nonce повторился");
            nonces.push(nonce);
        }
        assert!(state.lock().unwrap().counter >= 3);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn max_mtu_data_waits_for_hello_and_reassembles_with_fec() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        client.connect(server.local_addr().unwrap()).await.unwrap();
        let initial = crypto::derive_initial_session_keys(&[7; 32], None, &[8; 32]);
        let established = crypto::derive_session_keys(&[9; 32], None, &[8; 32]);
        let state = Arc::new(Mutex::new(UploadCryptoState {
            keys: initial.clone(),
            counter: 0,
            seq: 0,
            rekey_ack: VecDeque::new(),
        }));
        let sent = Arc::new(AtomicU64::new(0));
        let mask = aivpn_common::mask::preset_masks::webrtc_zoom_v3();
        let (data_tx, data_rx) = mpsc::channel(8);
        let (control_tx, control_rx) = mpsc::channel(8);
        data_tx.send(vec![0x45; 1500]).await.unwrap();
        control_tx
            .send(ControlPayload::Keepalive { send_ts: 17 })
            .await
            .unwrap();
        let mut task = tokio::spawn(AivpnClient::spawn_upload(
            data_rx,
            control_rx,
            aivpn_common::transport::udp_transport(client),
            MimicryEngine::new(mask.clone()),
            state.clone(),
            sent.clone(),
            Arc::new(Mutex::new(None)),
            Duration::from_secs(60),
            aivpn_common::pacing::PacingMode::Full,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU8::new(2)),
            Arc::new(AtomicU64::new(60000)),
            Arc::new(AtomicU64::new(0)),
            None,
            aivpn_common::mgmt::MgmtClient::new(),
            None,
        ));
        // До Hello идут только управляющие сообщения, DATA остается в очереди.
        for _ in 0..2 {
            let kind = tokio::select! {
                result = &mut task => panic!("Uploader остановился до Hello: {result:?}"),
                kind = recv_kind(&server, &initial, &mask) => kind,
            };
            assert_eq!(kind, InnerType::Control);
        }
        assert!(!task.is_finished());
        assert_eq!(sent.load(Ordering::Relaxed), 0);
        {
            let mut upload = state.lock().unwrap();
            upload.keys = established.clone();
            upload.counter = 0;
        }
        data_tx.send(vec![0x45; 1280]).await.unwrap();
        data_tx.send(vec![0x45; 1280]).await.unwrap();
        data_tx.send(vec![0x46; 1000]).await.unwrap();
        data_tx.send(vec![0x46; 1000]).await.unwrap();
        let mut reassembler = aivpn_common::fragment::Reassembler::default();
        let mut restored = Vec::new();
        let mut repairs = 0;
        while restored.len() < 5 || repairs < 2 {
            let (kind, payload) = recv_inner(&server, &established, &mask).await;
            match kind {
                InnerType::Fragment => {
                    if let Some((kind, packet)) = reassembler
                        .accept(&payload, std::time::Instant::now())
                        .unwrap()
                    {
                        match kind {
                            InnerType::Data => restored.push(packet),
                            InnerType::FecRepair => {
                                let repair = aivpn_common::fec::FecRepair::decode(&packet).unwrap();
                                assert_eq!(repair.group_size, 2);
                                let (left, right) = if repairs == 0 {
                                    (vec![0x45; 1500], vec![0x45; 1280])
                                } else {
                                    (vec![0x45; 1280], vec![0x46; 1000])
                                };
                                assert_eq!(repair.recover(&left), {
                                    let mut padded = right;
                                    padded.resize(left.len(), 0);
                                    padded
                                });
                                repairs += 1;
                            }
                            other => panic!("Unexpected fragmented type: {other:?}"),
                        }
                    }
                }
                InnerType::Data => restored.push(payload),
                InnerType::FecRepair => repairs += 1,
                InnerType::Control => {}
                other => panic!("Неожиданный тип после Hello: {other:?}"),
            }
        }
        assert_eq!(
            restored,
            vec![
                vec![0x45; 1500],
                vec![0x45; 1280],
                vec![0x45; 1280],
                vec![0x46; 1000],
                vec![0x46; 1000]
            ]
        );
        assert_eq!(sent.load(Ordering::Relaxed), 6060);
        assert!(!task.is_finished());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    async fn recv_kind(server: &UdpSocket, keys: &SessionKeys, mask: &MaskProfile) -> InnerType {
        recv_inner(server, keys, mask).await.0
    }

    async fn recv_inner(
        server: &UdpSocket,
        keys: &SessionKeys,
        mask: &MaskProfile,
    ) -> (InnerType, Vec<u8>) {
        let mut buf = [0; 65536];
        let n = tokio::time::timeout(Duration::from_secs(2), server.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let start = mask.tag_offset as usize;
        let tag = buf[start..start + 8].try_into().unwrap();
        let tw =
            crypto::compute_time_window(crypto::current_timestamp_ms(), crypto::DEFAULT_WINDOW_MS);
        let counter = (0..16)
            .find(|counter| {
                [tw, tw.saturating_sub(1), tw + 1]
                    .into_iter()
                    .any(|window| {
                        crypto::generate_resonance_tag(&keys.tag_secret, *counter, window) == tag
                    })
            })
            .unwrap();
        let plain = crypto::decrypt_session_payload(
            keys,
            crypto::PacketDirection::ClientToServer,
            counter,
            &tag,
            &buf[mask.mdh_len()..n],
        )
        .unwrap();
        let padding = u16::from_le_bytes(plain[..2].try_into().unwrap()) as usize;
        let header = aivpn_common::protocol::InnerHeader::decode(&plain[2..]).unwrap();
        (header.inner_type, plain[6..plain.len() - padding].to_vec())
    }
}

impl super::AivpnClient {
    /// Run the client main loop
    pub async fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<()> {
        let _dns_session = self.dns_proxy_gate.as_ref().map(|gate| gate.session());
        let admin_binding = if self.config.control_only || self.tunnel.is_managed() {
            None
        } else {
            let binding = crate::record_cmd::bind_admin(self.admin_listen).await.map_err(|e| {
                error!("Cannot bind admin IPC at {}: {}. Choose a separate --admin-listen for each client", self.admin_listen, e);
                Error::Io(e)
            })?;
            self.recording_status.reset_local_status();
            Some(binding)
        };
        self.connect().await?;

        // Send initial handshake packet with eph_pub to establish session
        self.send_init().await?;

        // Session start (post-handshake) — tells a working sticky mask (long
        // healthy session) from a throttled one (repeated short data stalls).
        let session_established = std::time::Instant::now();

        info!("Starting client main loop");
        info!("Routing traffic through AIVPN tunnel...");

        // Create channels for TUN -> upload pipeline and UDP -> main loop
        let (tun_to_udp_tx, tun_to_udp_rx) = mpsc::channel::<Vec<u8>>(512);
        let _diagnostic_sender = self.mgmt.install_diagnostic_sender(tun_to_udp_tx.clone());
        let (udp_to_tun_tx, mut udp_to_tun_rx) = mpsc::channel::<Bytes>(512);
        let (admin_tx, mut admin_rx) = self
            .preset_administration
            .take()
            .unwrap_or_else(|| mpsc::channel(16));
        let session_since_ms = epoch_ms();
        // If `control_handle()` was called before `run()`, its receiver is
        // preset here and reused verbatim (and `self.control_tx` is already
        // set to a clone of the same sender) — otherwise, preserve the
        // original behavior exactly: create a fresh channel and set
        // `self.control_tx` from it.
        let (control_tx, control_rx) = if let Some(rx) = self.preset_control_rx.take() {
            let tx = self
                .control_tx
                .clone()
                .expect("preset_control_rx implies control_tx was set by control_handle()");
            (tx, rx)
        } else {
            let (tx, rx) = mpsc::channel::<ControlPayload>(32);
            self.control_tx = Some(tx.clone());
            (tx, rx)
        };

        // mTLS ClientCert is sent inside the ServerHello handler, after the PFS
        // ratchet completes, so it is protected by the ratcheted session keys.

        // Обе локальные службы завершаются вместе с текущей VPN-сессией.
        let mut admin_task = if let Some((udp, tcp, token)) = admin_binding {
            AbortOnDrop(tokio::spawn(crate::admin_ipc::serve(
                udp,
                tcp,
                token,
                self.mgmt.clone(),
                control_tx.clone(),
                admin_tx,
            )))
        } else {
            AbortOnDrop(tokio::spawn(std::future::pending::<()>()))
        };

        // Proxy mode: start smoltcp + SOCKS5 instead of creating a TUN device
        if let Some(listen_addr) = self.config.proxy_listen {
            let vpn_ip = self
                .config
                .tun_config
                .tun_addr
                .parse::<std::net::Ipv4Addr>()
                .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;
            let gateway_ip = self
                .config
                .tun_config
                .server_vpn_ip
                .parse::<std::net::Ipv4Addr>()
                .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;
            let proxy_cfg = crate::proxy::ProxyConfig {
                listen_addr,
                vpn_ip,
                gateway_ip,
                prefix_len: self.config.tun_config.prefix_len,
                dns_servers: self.config.proxy_dns.clone(),
            };
            let handle = crate::proxy::spawn_proxy(proxy_cfg, tun_to_udp_tx.clone())
                .await
                .map_err(Error::Io)?;
            self.proxy_handle = Some(handle);
        }

        // Take the TUN reader for the spawned task (skipped in proxy mode and
        // in headless control-only mode, where no TUN device was created).
        let tun_task = if self.config.proxy_listen.is_none() && !self.config.control_only {
            let mut tun_reader = self
                .tunnel
                .take_reader()
                .ok_or(Error::Session("TUN reader not available".into()))?;
            let tun_to_udp_tx_clone = tun_to_udp_tx.clone();
            let shutdown_for_tasks = shutdown.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
                loop {
                    if shutdown_for_tasks.load(Ordering::SeqCst) {
                        break;
                    }

                    match tun_reader.read(&mut buf).await {
                        Ok(n) => {
                            if n > 0 {
                                debug!("TUN read {} bytes", n);

                                #[cfg(target_os = "macos")]
                                let payload: Vec<u8> = if n > 4 && buf[0] == 0 && buf[1] == 0 {
                                    buf[4..n].to_vec()
                                } else {
                                    buf[..n].to_vec()
                                };

                                #[cfg(not(target_os = "macos"))]
                                let payload: Vec<u8> = buf[..n].to_vec();

                                let _ = tun_to_udp_tx_clone.send(payload).await;
                            }
                        }
                        Err(e) => {
                            error!("TUN read error: {}", e);
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            })
        } else {
            tokio::spawn(std::future::pending::<()>())
        };

        // Spawn UDP reader task
        let rx_transport = self
            .transport
            .as_ref()
            .ok_or(Error::Session(
                "UDP socket not initialized before run()".into(),
            ))?
            .clone();
        let udp_to_tun_tx_clone = udp_to_tun_tx.clone();
        let shutdown_for_tasks = shutdown.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
            let mut consecutive_errors: u32 = 0;

            loop {
                if shutdown_for_tasks.load(Ordering::SeqCst) {
                    break;
                }

                match rx_transport.recv(&mut buf).await {
                    Ok(n) => {
                        consecutive_errors = 0;
                        if n > 0 {
                            let _ = udp_to_tun_tx_clone
                                .send(Bytes::copy_from_slice(&buf[..n]))
                                .await;
                        }
                    }
                    Err(e) => {
                        consecutive_errors += 1;
                        error!("UDP recv error: {}", e);
                        if consecutive_errors >= 20 {
                            // Socket is likely dead; let the main loop handle reconnect.
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        });

        // Spawn stats writer task
        let stats_shutdown = shutdown.clone();
        let stats_bytes_sent = self.bytes_sent.clone();
        let stats_bytes_received = self.bytes_received.clone();
        let stats_current_vpn_ip = self.current_vpn_ip.clone();
        // 3c: whether THIS run's initial_mask came from main.rs's
        // "3 consecutive dead handshakes" resilience fallback rather than
        // normal bootstrap selection. Constant for the run's lifetime (set
        // once by main.rs before constructing this ClientConfig), so a
        // plain captured bool is enough — no need for an Arc<AtomicBool>
        // like the live-updated `ip:` field above.
        let stats_bootstrap_fallback = self.config.is_bootstrap_fallback;
        let stats_task = if self.config.control_only || self.tunnel.is_managed() {
            // Headless control-only mode: no stats file — there is no GUI or
            // CLI observing this in-process pool-peer dialer.
            tokio::spawn(std::future::pending::<()>())
        } else {
            let stats_paths =
                crate::record_cmd::local_status_paths(self.admin_listen, "traffic.stats");
            tokio::spawn(async move {
                // Session epoch (unix ms), captured ONCE when this session's stats
                // task starts. GUIs key on a CHANGE in `since` to detect a silent
                // in-process reconnect: it tells them to accept the new (lower)
                // counters and restart the displayed uptime together, instead of
                // freezing on the old totals.
                let session_since_ms = epoch_ms();

                // Write initial stats. O_NOFOLLOW/create_new-hardened atomic write
                // (secure_write.rs): these paths fall back to predictable
                // world-writable /tmp locations, which a local attacker could
                // pre-plant as a symlink to a file this (possibly root-run)
                // process can write. Uses spawn_blocking (mirroring what
                // tokio::fs::write already does internally) since the hardened
                // write is a handful of sync syscalls, not the tokio async-fs API.
                let initial_ip = stats_current_vpn_ip
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let initial = format!(
                    "sent:0,received:0,since:{},ip:{},fallback:{}",
                    session_since_ms, initial_ip, stats_bootstrap_fallback as u8
                );
                for path in &stats_paths {
                    let p = path.clone();
                    let data = initial.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        crate::secure_write::write_status_best_effort(&p, data.as_bytes())
                    })
                    .await;
                }
                info!("Initial stats written");

                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    if stats_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let sent = stats_bytes_sent.load(Ordering::Relaxed);
                    let received = stats_bytes_received.load(Ordering::Relaxed);
                    // Re-read on every tick (not just once at task start): a pool
                    // re-home updates `current_vpn_ip` live via
                    // `apply_server_network_override` while this task keeps
                    // running, so the stats file must reflect the change within
                    // one tick for file-polling GUIs (Windows) to pick it up.
                    let ip = stats_current_vpn_ip
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let stats = format!(
                        "sent:{},received:{},since:{},ip:{},fallback:{}",
                        sent, received, session_since_ms, ip, stats_bootstrap_fallback as u8
                    );
                    for path in &stats_paths {
                        let p = path.clone();
                        let data = stats.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            crate::secure_write::write_status_best_effort(&p, data.as_bytes())
                        })
                        .await;
                    }
                }
            })
        };

        // ── Spawn upload task using the shared pipeline ──
        let upload_transport = self
            .transport
            .as_ref()
            .ok_or(Error::Session(
                "UDP socket not initialized before upload task".into(),
            ))?
            .clone();
        let upload_keys = self
            .session_keys
            .clone()
            .ok_or(Error::Session("No session keys".into()))?;
        let upload_engine = self
            .mimicry_engine
            .take()
            .ok_or(Error::Session("No mimicry engine".into()))?;
        let upload_seq = self.send_seq as u16;
        let upload_counter = self.counter;
        let upload_bytes_sent = self.bytes_sent.clone();
        let upload_state = Arc::new(Mutex::new(UploadCryptoState {
            keys: upload_keys,
            counter: upload_counter,
            seq: upload_seq,
            rekey_ack: VecDeque::new(),
        }));
        self.upload_state = Some(upload_state.clone());

        let upload_pending_mask = self.pending_mask.clone();

        let mut upload_task = tokio::spawn(Self::spawn_upload(
            tun_to_udp_rx,
            control_rx,
            upload_transport,
            upload_engine,
            upload_state,
            upload_bytes_sent,
            upload_pending_mask,
            self.keepalive_interval,
            self.upload_shaping,
            self.keepalive_sent_ms.clone(),
            self.fec_group.clone(),
            self.keepalive_interval_ms.clone(),
            self.last_tx_ms.clone(),
            Some(obfuscate_client_eph_pub(
                &self.keypair,
                &self.config.server_public_key,
            )),
            self.mgmt.clone(),
            self.proxy_handle
                .as_ref()
                .map(|handle| handle.wake_tx.clone()),
        ));

        // Main loop: download + shutdown + upload health
        let mut shutdown_tick = tokio::time::interval(Duration::from_secs(1));
        shutdown_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // RX silence watchdog: detect silent path failure (NAT rebind, carrier drop).
        // The UDP socket stays open and recv() blocks indefinitely when the path dies,
        // so we track the last received packet and reconnect on silence. The tick is
        // 5 s because the asymmetric threshold below can be as low as 12 s (A4).
        let mut rx_watchdog = tokio::time::interval(Duration::from_secs(5));
        rx_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_rx = std::time::Instant::now();
        // Post-freeze/suspend liveness probe state (see WAKE_GAP_THRESHOLD):
        // stamp of the previous watchdog tick, and, when a gap was detected,
        // (deadline, armed_at, gap) of the pending probe.
        let mut last_watchdog_tick = std::time::Instant::now();
        let mut wake_probe: Option<(Instant, Instant, Duration)> = None;
        // Reset the DATA-plane liveness markers for THIS connection: they are
        // struct fields (stamped inside process_decoded) and would otherwise
        // carry a stale stall over from a previous session.
        self.last_data_rx = Instant::now();
        self.upload_at_last_data_rx = self.bytes_sent.load(Ordering::Relaxed);
        self.data_stall_started = None;
        self.data_stall_strikes = 0;
        self.data_plane_proven = false;
        // First-contact anchor: a rejected/unmatched handshake (e.g. the client's
        // cached bootstrap descriptor doesn't match the server's) gets NO server
        // packets at all, so `last_rx` never moves off this instant. Detect that
        // in ~10 s (matching the mobile cores' HANDSHAKE_TIMEOUT) instead of
        // waiting the full 24–45 s RX-silence threshold, so main.rs's reconnect
        // loop reaches the bootstrap_default fallback in ~30 s, not ~72 s.
        let connect_instant = last_rx;
        // A4: seed last_tx at loop start so a fresh connection isn't instantly
        // treated as "TX stalled" before the first keepalive goes out.
        self.last_tx_ms.store(epoch_ms(), Ordering::Relaxed);
        // A4: rate-limit for the proactive warmup burst below.
        let mut last_warmup = std::time::Instant::now();
        // Path A carrier-change baseline (iOS/Windows/Linux only — see
        // probe_underlying_source_ip). `server_ep` is the connected socket's
        // peer; `underlying_src_ip` is the physical source IP the kernel picks
        // for it right now. Each watchdog tick re-probes and, on a persistent
        // change (a real interface handover), forces a reconnect long before
        // the passive RX-silence threshold would.
        #[cfg(any(target_os = "ios", target_os = "windows", target_os = "linux"))]
        let server_ep = self.transport.as_ref().and_then(|t| t.peer_addr());
        #[cfg(any(target_os = "ios", target_os = "windows", target_os = "linux"))]
        let mut underlying_src_ip = server_ep.and_then(probe_underlying_source_ip);
        #[cfg(any(target_os = "ios", target_os = "windows", target_os = "linux"))]
        let mut path_change_strikes: u8 = 0;
        // Set when the `join_res` select branch consumes upload_task's output,
        // so the teardown below knows it must not poll the handle again.
        let mut upload_joined = false;

        let run_res: Result<()> = loop {
            tokio::select! {
                // Allow fast shutdown.
                _ = shutdown_tick.tick() => {
                    self.refresh_tx_fec_at(Instant::now());
                    if shutdown.load(Ordering::SeqCst) {
                        info!("Shutdown requested");
                        stats_task.abort();
                        break Ok(());
                    }
                    if let Some(receipt) = self.mask_receiver.pending() {
                        if let Err(error) = self.send_control(&receipt.control()).await { break Err(error); }
                    }
                    if let Err(error) = self.send_mask_state_offer().await { break Err(error); }
                }

                // 3b: native OS network-change listener (see net_change.rs).
                // Best-effort — `None` when unsupported/unavailable, in
                // which case this branch never fires and the existing
                // poll-based watchdogs below are the only reconnect trigger
                // (today's behavior, unchanged). When it DOES fire, react
                // immediately instead of waiting the 5-10s+ these watchdogs
                // need to notice the same change passively.
                _ = async {
                    match self.config.network_change_notify.as_ref() {
                        Some(n) => n.notified().await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // The Linux listener subscribes to LINK + IPv4/IPv6 IFADDR
                    // groups, so bringing up OUR OWN tun (link up + its v4 addr
                    // + kernel-assigned v6 link-local) emits exactly those
                    // events every connect. Reacting to them would tear the
                    // session down microseconds after the init handshake goes
                    // out — before the server reply can arrive — and each retry
                    // rebuilds the tun, re-emitting the events: an unbreakable
                    // reconnect loop that never establishes. Only honor the
                    // signal once the tunnel is actually up (≥1 authenticated
                    // RX advanced last_rx off connect_instant); until then the
                    // burst is self-inflicted setup churn — drain and ignore it.
                    // A genuine change during the pre-establishment window is
                    // still covered by the handshake-fallback path and the
                    // poll-based carrier-change watchdog below.
                    if !crate::net_change::has_foreign_pending_change() {
                        tracing::debug!(
                            "Network-change notification belongs to the client TUN; ignoring"
                        );
                    } else if last_rx == connect_instant {
                        tracing::debug!(
                            "Network-change event during connection setup — \
                             ignoring self-inflicted tun churn (tunnel not yet established)"
                        );
                    } else {
                        warn!("Native network-change event detected — reconnecting immediately");
                        break Err(Error::Session("network change detected".into()));
                    }
                }

                _ = rx_watchdog.tick() => {
                    #[cfg(target_os = "linux")]
                    if self.kernel_harvest() { last_rx = Instant::now(); }
                    // Post-freeze/suspend liveness probe (see WAKE_GAP_THRESHOLD):
                    // a tick gap ≫ the 5 s watchdog cadence means the process
                    // was frozen or the machine suspended. Arm a probe: unless
                    // ANY decodable RX arrives within the window (keepalives
                    // fire immediately after wake), the session is condemned
                    // now instead of lingering dead until RX silence.
                    let tick_now = Instant::now();
                    let tick_gap = tick_now.duration_since(last_watchdog_tick);
                    last_watchdog_tick = tick_now;
                    if tick_gap > WAKE_GAP_THRESHOLD && wake_probe.is_none() {
                        let window = Duration::from_millis(
                            self.keepalive_interval_ms.load(Ordering::Relaxed),
                        )
                        .saturating_mul(2)
                        .clamp(WAKE_PROBE_WINDOW_MIN, WAKE_PROBE_WINDOW_MAX);
                        info!(
                            "Watchdog tick gap {tick_gap:?} (process frozen or system suspended) — \
                             post-wake liveness probe armed ({window:?})"
                        );
                        wake_probe = Some((tick_now + window, tick_now, tick_gap));
                    }
                    if let Some((deadline, armed_at, gap)) = wake_probe {
                        if last_rx >= armed_at {
                            // Decodable RX after the wake moment — session alive.
                            wake_probe = None;
                        } else if tick_now >= deadline {
                            warn!(
                                "post-wake liveness probe: no RX for {:?} after a {:?} \
                                 freeze/suspend gap — reconnecting",
                                last_rx.elapsed(),
                                gap,
                            );
                            break Err(Error::Session(format!(
                                "post-wake liveness probe: no RX for {:?} after a {:?} \
                                 freeze/suspend gap — reconnecting",
                                last_rx.elapsed(),
                                gap,
                            )));
                        }
                    }

                    // K6: periodic kernel tag-window upkeep. The resonance time
                    // window rotates every 10 s and idle/quiet periods deliver
                    // no fallback packets to drive the receive-path refresh, so
                    // this 5 s tick bounds tag staleness at half a window.
                    #[cfg(target_os = "linux")]
                    self.kernel_push_tags(false);

                    // Path A: proactive reconnect on a real carrier/interface
                    // handover (iOS/Windows/Linux; Android and macOS use their
                    // OS path callbacks). Only armed once the session is
                    // ESTABLISHED (a ServerHello was processed) so a carrier
                    // change DURING the initial handshake is left to the
                    // first-contact timeout below. Requires TWO consecutive
                    // disagreeing probes (~5-10 s) so a momentary route flap
                    // mid-handover — or a transient dual-stack source flip —
                    // does not reconnect prematurely.
                    #[cfg(any(target_os = "ios", target_os = "windows", target_os = "linux"))]
                    if self.ever_connected.load(Ordering::Relaxed) {
                        if let (Some(server), Some(baseline)) = (server_ep, underlying_src_ip) {
                            match probe_underlying_source_ip(server) {
                                Some(now_ip) if now_ip != baseline => {
                                    path_change_strikes = path_change_strikes.saturating_add(1);
                                    if path_change_strikes >= 2 {
                                        warn!(
                                            "Underlying source address changed {} -> {} — \
                                             carrier/interface handover, reconnecting",
                                            baseline, now_ip
                                        );
                                        break Err(Error::Session(
                                            "underlying interface changed".into(),
                                        ));
                                    }
                                }
                                // Back on the baseline path — clear a transient strike.
                                Some(_) => path_change_strikes = 0,
                                // No route right now (interface mid-handover): don't
                                // count it as a change, wait for a definitive new IP.
                                None => {}
                            }
                        } else if underlying_src_ip.is_none() {
                            // Baseline was unavailable at loop start (probe failed
                            // then). Establish it now so later ticks have a reference.
                            underlying_src_ip = server_ep.and_then(probe_underlying_source_ip);
                        }
                    }

                    // A4 asymmetric silence detection. 45 s stays the ceiling
                    // for an idle uplink, but when we are actively SENDING
                    // (keepalives flow every interval) and the server has gone
                    // quiet, the path is dead — NAT rebind or carrier drop —
                    // and waiting the full 45 s only hurts interactivity. Cut
                    // the threshold to ~3× the live keepalive interval, with a
                    // 12 s floor so a server-pushed 1–2 s interval can't make
                    // the watchdog trigger-happy. Satellite (15 s keepalive):
                    // 3×15 = 45 s — behavior there is unchanged by design.
                    const RX_SILENCE_MAX: Duration = Duration::from_secs(45);
                    const RX_SILENCE_MIN: Duration = Duration::from_secs(12);
                    let now_ms = epoch_ms();
                    let ka = Duration::from_millis(
                        self.keepalive_interval_ms.load(Ordering::Relaxed).max(1),
                    );
                    let tx_gap_ms =
                        now_ms.saturating_sub(self.last_tx_ms.load(Ordering::Relaxed));
                    // "Recently sent" = within 2 keepalive intervals (min 10 s).
                    let uplink_active =
                        tx_gap_ms <= (2 * ka.as_millis() as u64).max(10_000);
                    let rx_silence = if uplink_active {
                        (3 * ka).clamp(RX_SILENCE_MIN, RX_SILENCE_MAX)
                    } else {
                        RX_SILENCE_MAX
                    };
                    if last_rx.elapsed() > rx_silence {
                        warn!(
                            "No server traffic for {:?} (threshold {:?}, uplink_active={}) — reconnecting",
                            last_rx.elapsed(),
                            rx_silence,
                            uplink_active
                        );
                        break Err(Error::Session("RX silence timeout".into()));
                    }

                    // Data-plane watchdog: clocked on DATA delivered to the
                    // TUN/proxy, not on any decode — a downlink where only
                    // keepalive-acks / KeyRotate retransmits still
                    // authenticate is DEAD for the user and must reconnect in
                    // tens of seconds (see `data_watchdog_verdict`). Skipped
                    // while kernel RX offload is active: in-kernel-consumed
                    // DATA never reaches process_decoded, so user-space data
                    // liveness would be a false negative there.
                    #[cfg(target_os = "linux")]
                    let data_watchdog_active = !self.kernel_installed;
                    #[cfg(not(target_os = "linux"))]
                    let data_watchdog_active = true;
                    if data_watchdog_active {
                        let uploaded_total = self.bytes_sent.load(Ordering::Relaxed);
                        let data_up_since =
                            uploaded_total.saturating_sub(self.upload_at_last_data_rx);
                        if data_up_since > 0 && self.data_stall_started.is_none() {
                            self.data_stall_started = Some(Instant::now());
                        }
                        let stalled_for = if self.data_plane_proven {
                            self.data_stall_started.map(|t| t.elapsed())
                        } else {
                            // Data plane never proven this session —
                            // unanswerable TUN junk must not condemn a
                            // healthy idle tunnel.
                            None
                        };
                        let verdict = data_watchdog_verdict(stalled_for, data_up_since);
                        let stall_pending = verdict.is_some();
                        if let Some(reason) =
                            data_stall_confirmed(&mut self.data_stall_strikes, verdict)
                        {
                            warn!(
                                "{}: {} bytes of uplink data unanswered for {:?} \
                                 (no downlink data for {:?}) — reconnecting",
                                reason,
                                data_up_since,
                                stalled_for.unwrap_or_default(),
                                self.last_data_rx.elapsed(),
                            );
                            // Liveness: a sticky mask that keeps stalling quickly
                            // gets abandoned so AUTO can explore a different one.
                            crate::bootstrap_cache::note_data_stall_and_maybe_explore(
                                session_established,
                            );
                            break Err(Error::Session(format!("{reason} — reconnecting")));
                        }
                        // Window wash: the stall never reached the byte
                        // threshold — background junk, not a dead downlink.
                        // Forget it so trickle can never accumulate into a
                        // false positive (see DATA_STALL_WINDOW). Never wash
                        // while a strike is pending confirmation, or the
                        // reset would erase the very stall the next tick must
                        // re-observe.
                        if !stall_pending
                            && self
                                .data_stall_started
                                .is_some_and(|t| t.elapsed() >= DATA_STALL_WINDOW)
                        {
                            self.data_stall_started = None;
                            self.upload_at_last_data_rx = uploaded_total;
                        }
                    }
                    // First-contact fast fail: no server packet AT ALL since
                    // connect (last_rx unmoved) within the handshake window means
                    // the handshake was rejected — reconnect fast instead of
                    // burning the full RX-silence threshold on a dead attempt.
                    const HANDSHAKE_FIRST_CONTACT: Duration = Duration::from_secs(10);
                    if last_rx == connect_instant
                        && connect_instant.elapsed() > HANDSHAKE_FIRST_CONTACT
                    {
                        warn!(
                            "No server response to handshake within {:?} — reconnecting fast",
                            HANDSHAKE_FIRST_CONTACT
                        );
                        break Err(Error::Session("handshake first-contact timeout".into()));
                    }

                    // A4 proactive CGNAT warmup: if nothing has been sent for
                    // ~20 s (keepalive stalled by doze/backpressure, or the
                    // server pushed a long interval), refresh the NAT mapping
                    // BEFORE it expires instead of reconnecting after. Satellite
                    // keeps its separate warmup policy.
                    if self.adaptive_level != AdaptiveLevel::Satellite
                        && tx_gap_ms >= NAT_WARMUP_AFTER.as_millis() as u64
                        && last_warmup.elapsed() >= KEEPALIVE_NAT_CAP
                    {
                        last_warmup = std::time::Instant::now();
                        debug!(
                            "TX idle for {} ms — proactive CGNAT warmup burst",
                            tx_gap_ms
                        );
                        Self::spawn_warmup_burst(control_tx.clone());
                    }
                }

                // Upload task completed (error or channel closed).
                join_res = &mut upload_task => {
                    // The handle's output is consumed here; awaiting it again
                    // after the loop would panic ("polled after completion").
                    upload_joined = true;
                    break match join_res {
                        Ok(Ok(())) => Err(Error::Channel("Upload loop ended unexpectedly".into())),
                        Ok(Err(e)) => Err(e),
                        Err(e) => Err(Error::Session(format!("Upload task panicked: {e}"))),
                    };
                }

                Some(request) = admin_rx.recv() => {
                    let cmd = match request {
                        crate::session_admin::ClientRequest::Statistics(reply) => {
                    let _ = reply.send(crate::session_admin::SessionStatistics {
                        sent: self.bytes_sent(), received: self.bytes_received(),
                        since: session_since_ms,
                        ip: self.current_vpn_ip.lock().unwrap_or_else(|error| error.into_inner()).clone(),
                        fallback: self.config.is_bootstrap_fallback,
                        quality: self.quality_tracker.score(), adaptive: self.adaptive_level as u8,
                        fec_group: self.fec_group.load(Ordering::Relaxed), role: self.cached_role(),
                        recording: self.recording_status.read_local_status(),
                    });
                            continue;
                        }
                        crate::session_admin::ClientRequest::Recording(command) => command,
                    };
                    if let Some(service) = cmd.strip_prefix("record_start:") {
                        self.recording_status.handle_recording_status(true, Some(service));
                        let payload = ControlPayload::RecordingStart { service: service.to_string() };
                        if let Err(e) = control_tx.send(payload).await {
                            error!("Failed to send RecordingStart to upload task: {}", e);
                        } else {
                            info!("Sent RecordingStart for {}", service);
                        }
                    } else if cmd == "record_stop" {
                        if let Some(session_id) = self.active_recording_session {
                            let current_service = self.recording_status.read_local_status().and_then(|status| status.service);
                            self.recording_status.mark_recording_stop_requested(current_service.as_deref());
                            let payload = ControlPayload::RecordingStop { session_id };
                            if let Err(e) = control_tx.send(payload).await {
                                error!("Failed to send RecordingStop to upload task: {}", e);
                            } else {
                                info!("Sent RecordingStop");
                            }
                        } else {
                            warn!("No active recording session to stop");
                            self.recording_status.handle_recording_failed("No active recording session to stop");
                        }
                    } else if cmd == "record_status" {
                        let payload = ControlPayload::RecordingStatusRequest;
                        if let Err(e) = control_tx.send(payload).await {
                            error!("Failed to send RecordingStatusRequest to upload task: {}", e);
                        }
                    }
                }

                // UDP -> TUN (inbound traffic)
                res = udp_to_tun_rx.recv() => {
                    let packet = match res {
                        Some(p) => p,
                        None => break Err(Error::Channel("UDP->TUN channel closed".into())),
                    };

                    match self.receive_and_write_packet(&packet).await {
                        // Advance last_rx only after the packet authenticated:
                        // stamping it on ANY datagram would let a single
                        // spoofed/garbage packet to the ephemeral port defeat
                        // the first-contact fast-fail above and keep a dead
                        // session alive through the RX-silence watchdog.
                        Ok(()) => last_rx = std::time::Instant::now(),
                        Err(e) => match &e {
                            Error::InvalidPacket(_) => warn!("Receive invalid packet: {}", e),
                            Error::Crypto(_) => warn!("Receive error (crypto): {}", e),
                            _ => {
                                warn!("Receive error: {}", e);
                                break Err(e);
                            }
                        }
                    }
                }
            }
        };

        // Stop background tasks before disconnecting. Abort `upload_task`
        // unconditionally (it is only self-consumed on the `join_res` exit path;
        // abort on an already-finished task is a no-op) so it never lingers as a
        // zombie on a flappy connection. Aborting it also drops the control-plane
        // receiver it owns, which closes the `control_tx` channel — that is what
        // makes the two detached §2/§3 tasks (the MaskPreference retry and the
        // jittered MaskFeedback send) reliably bail out via their "receiver gone"
        // send-error paths instead of outliving `run()`.
        admin_task.0.abort();
        let _ = (&mut admin_task.0).await;
        stats_task.abort();
        tun_task.abort();
        udp_task.abort();
        upload_task.abort();
        let _ = stats_task.await;
        let _ = tun_task.await;
        let _ = udp_task.await;
        // Await upload_task too: it holds an Arc<dyn DatagramTransport> clone, and the
        // disconnect() below removes the K6 kernel session and drops the
        // socket — the fd must not linger in a detached task past that point.
        // Skip only if the `join_res` select branch already consumed the
        // handle's output (re-polling a consumed JoinHandle panics).
        if !upload_joined {
            let _ = upload_task.await;
        }

        if self.state != ClientState::Disconnected {
            self.disconnect().await;
        }

        run_res
    }

    /// Spawn the upload task using the shared pipeline.
    async fn spawn_upload(
        mut rx: mpsc::Receiver<Vec<u8>>,
        mut control_rx: mpsc::Receiver<ControlPayload>,
        transport: Arc<dyn DatagramTransport>,
        engine: MimicryEngine,
        upload_state: Arc<Mutex<UploadCryptoState>>,
        bytes_sent: Arc<AtomicU64>,
        pending_mask: Arc<Mutex<Option<aivpn_common::mask::MaskProfile>>>,
        keepalive_interval: Duration,
        pacing: aivpn_common::pacing::PacingMode,
        keepalive_sent_ms: Arc<AtomicU64>,
        fec_group: Arc<AtomicU8>,
        keepalive_interval_ms: Arc<AtomicU64>,
        last_tx_ms: Arc<AtomicU64>,
        initial_eph_pub: Option<[u8; 32]>,
        mgmt: aivpn_common::mgmt::MgmtClient,
        upload_wake: Option<std::sync::mpsc::SyncSender<()>>,
    ) -> Result<()> {
        /// Wraps MimicryEngine to implement the shared PacketEncryptor trait.
        struct MimicryEncryptor {
            engine: MimicryEngine,
            upload_state: Arc<Mutex<UploadCryptoState>>,
            bytes_sent: Arc<AtomicU64>,
            pending_mask: Arc<Mutex<Option<aivpn_common::mask::MaskProfile>>>,
            keepalive_sent_ms: Arc<AtomicU64>,
            /// A4: shared with the RX watchdog — every encrypted outbound
            /// packet stamps this so silence detection knows the uplink is live.
            last_tx_ms: Arc<AtomicU64>,
            fec: aivpn_common::fec::FecSender,
            fec_group: Arc<AtomicU8>,
            initial_eph_pub: Option<[u8; 32]>,
            mgmt: aivpn_common::mgmt::MgmtClient,
        }

        impl MimicryEncryptor {
            fn queue_fec(&mut self, payload: &[u8]) {
                let limit = self.engine.data_payload_limit(usize::MAX);
                let mut state = self
                    .upload_state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let keys = state.keys.clone();
                self.fec.feed(payload, limit, |kind, payload| {
                    let inner = build_inner_packet(kind, state.seq, payload);
                    state.seq = state.seq.wrapping_add(1);
                    self.engine
                        .build_packet(&inner, &keys, &mut state.counter, None)
                });
            }

            fn check_mask(&mut self) {
                if let Some(mask) = self
                    .pending_mask
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    self.engine.update_mask(mask);
                    self.fec.discard_pending();
                }
            }
        }

        impl PacketEncryptor for MimicryEncryptor {
            fn data_active(&self, payload: &[u8]) -> bool {
                self.mgmt.diagnostic_packet_active(payload)
            }
            fn fec_metadata(&self, len: usize) -> Option<aivpn_common::fec::FecMetadata> {
                self.fec.metadata_for(len)
            }
            fn feed_fragmented_data(&mut self, payload: &[u8]) {
                self.queue_fec(payload);
            }

            fn max_data_payload(&mut self, datagram_limit: usize) -> usize {
                self.fec.set_group(self.fec_group.load(Ordering::Relaxed));
                self.check_mask();
                self.engine.data_payload_limit(datagram_limit)
            }
            fn data_send_delay(&mut self) -> Duration {
                self.check_mask();
                self.engine.prepare_data_delay()
            }
            fn encrypt_mask_bootstrap(&mut self) -> Result<Vec<u8>> {
                let mut state = self
                    .upload_state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let payload = ControlPayload::Keepalive {
                    send_ts: epoch_ms(),
                }
                .encode()?;
                let inner = build_inner_packet(InnerType::Control, state.seq, &payload);
                state.seq = state.seq.wrapping_add(1);
                let keys = state.keys.clone();
                self.engine
                    .build_packet(&inner, &keys, &mut state.counter, None)
            }
            fn active_mask(&self) -> Option<&aivpn_common::mask::MaskProfile> {
                Some(self.engine.mask())
            }
            fn data_ready(&self) -> bool {
                !self
                    .upload_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .keys
                    .packet_cipher
                    .is_initial()
            }

            fn encrypt_data(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
                self.fec.set_group(self.fec_group.load(Ordering::Relaxed));
                self.check_mask();
                self.last_tx_ms.store(epoch_ms(), Ordering::Relaxed);
                let mut state = self.upload_state.lock().unwrap_or_else(|e| e.into_inner());
                let inner = build_inner_packet(InnerType::Data, state.seq, payload);
                state.seq = state.seq.wrapping_add(1);
                let keys = state.keys.clone();
                let pkt = self
                    .engine
                    .build_packet(&inner, &keys, &mut state.counter, None)?;
                self.engine.update_fsm();

                drop(state);
                Ok(pkt)
            }

            fn take_fec_repair(&mut self) -> Option<Vec<u8>> {
                self.fec.take_packet()
            }

            fn encrypt_fragment(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
                self.check_mask();
                self.last_tx_ms.store(epoch_ms(), Ordering::Relaxed);
                let mut state = self.upload_state.lock().unwrap_or_else(|e| e.into_inner());
                let inner = build_inner_packet(InnerType::Fragment, state.seq, payload);
                state.seq = state.seq.wrapping_add(1);
                let keys = state.keys.clone();
                self.engine
                    .build_packet(&inner, &keys, &mut state.counter, None)
            }

            fn encrypt_control(&mut self, payload: &ControlPayload) -> Result<Vec<u8>> {
                self.check_mask();
                self.last_tx_ms.store(epoch_ms(), Ordering::Relaxed);
                let mut state = self.upload_state.lock().unwrap_or_else(|e| e.into_inner());
                let bytes = payload.encode()?;
                let inner = build_inner_packet(InnerType::Control, state.seq, &bytes);
                state.seq = state.seq.wrapping_add(1);
                let keys = state.keys.clone();
                let pkt = self
                    .engine
                    .build_packet(&inner, &keys, &mut state.counter, None)?;
                // Confirm to the inline-rekey handler (if waiting) that this
                // KeyRotate response was just encrypted with the keys held
                // above — i.e. still the OLD (pre-ratchet) keys, since the
                // handler has not yet overwritten `state.keys` and is blocked
                // on this exact rendezvous before it does. See `rekey_ack` doc
                // comment on `UploadCryptoState`.
                if matches!(payload, ControlPayload::KeyRotate { .. }) {
                    if let Some(ack) = state.rekey_ack.pop_front() {
                        let _ = ack.send(());
                    }
                }
                Ok(pkt)
            }

            fn encrypt_keepalive(&mut self) -> Result<Vec<u8>> {
                self.check_mask();
                // Record send time for RTT measurement via KeepaliveAck.
                let now_ms = epoch_ms();
                self.keepalive_sent_ms.store(now_ms, Ordering::Relaxed);
                self.last_tx_ms.store(now_ms, Ordering::Relaxed);
                let mut state = self.upload_state.lock().unwrap_or_else(|e| e.into_inner());
                let keepalive = if state.keys.packet_cipher.is_initial() {
                    ControlPayload::ClientHello {
                        mask_id: self.engine.mask().mask_id.clone(),
                    }
                } else {
                    ControlPayload::Keepalive { send_ts: now_ms }
                }
                .encode()?;
                let inner = build_inner_packet(InnerType::Control, state.seq, &keepalive);
                state.seq = state.seq.wrapping_add(1);
                let keys = state.keys.clone();
                let eph = self
                    .initial_eph_pub
                    .as_ref()
                    .filter(|_| keys.packet_cipher.is_initial());
                self.engine
                    .build_packet(&inner, &keys, &mut state.counter, eph)
            }

            fn on_data_sent(&mut self, payload_len: usize) {
                self.bytes_sent
                    .fetch_add(payload_len as u64, Ordering::Relaxed);
            }
        }

        // R2 Phase D — client-side inline ML-DPI self-gate (opt-in, feature
        // `client-dpi-gate`, OFF by default). Capture the active mask family
        // BEFORE `engine` is moved into the encryptor, so a tunnel verdict can
        // request a fresh variant of exactly the mask this session is shaping to.
        #[cfg(feature = "client-dpi-gate")]
        let base_mask_id = engine.mask().mask_id.clone();

        let mut enc = MimicryEncryptor {
            engine,
            upload_state,
            bytes_sent,
            pending_mask,
            keepalive_sent_ms,
            last_tx_ms,
            fec: {
                let mut fec = aivpn_common::fec::FecSender::default();
                fec.set_group(fec_group.load(Ordering::Relaxed));
                fec
            },
            fec_group,
            initial_eph_pub,
            mgmt,
        };
        let config = UploadConfig {
            pacing,
            keepalive_interval,
            keepalive_ms: Some(keepalive_interval_ms),
            ..Default::default()
        };

        // Build the optional outbound inspector: `Some` only under the feature.
        #[cfg(feature = "client-dpi-gate")]
        let mut self_gate = aivpn_common::dpi_gate::ClientSelfGate::new(0.5, base_mask_id);
        #[cfg(feature = "client-dpi-gate")]
        let inspector: Option<&mut dyn upload_pipeline::OutboundInspector> = Some(&mut self_gate);
        #[cfg(not(feature = "client-dpi-gate"))]
        let inspector: Option<&mut dyn upload_pipeline::OutboundInspector> = None;

        upload_pipeline::run_upload_loop_with_dequeue(
            &mut rx,
            Some(&mut control_rx),
            &transport,
            &mut enc,
            &config,
            inspector,
            move || {
                if let Some(wake_tx) = &upload_wake {
                    let _ = wake_tx.try_send(());
                }
            },
        )
        .await
    }

    /// M3: promote the staged post-rekey upload keys into the upload task's
    /// live TX slot. The KeyRotate handler stages the new keys into
    /// `pending_upload_keys` instead of switching TX immediately, so uplink
    /// keeps riding the OLD keys — and keeps advancing the server's inbound
    /// counter — until the server proves it committed our rekey response.
    /// That way a re-sent rekey response (lost-response self-heal) always
    /// lands inside the server's ±TAG_WINDOW_SIZE expected-tag band, no
    /// matter how much data was uploaded in between. Promoted on the first
    /// downlink packet that authenticates under the NEW keys (proof of
    /// commit), or as a fallback when the transition window closes. The
    /// upload counter is untouched (monotonic across the key change), so no
    /// (key, nonce) pair is ever reused. No-op outside a rekey.
    fn promote_pending_upload_keys(&mut self) {
        if let (Some(upload_state), Some(new_keys)) =
            (&self.upload_state, self.pending_upload_keys.take())
        {
            let next_counter = {
                let mut state = upload_state.lock().unwrap_or_else(|e| e.into_inner());
                state.keys = new_keys;
                state.counter
            };
            info!(
                "Inline rekey confirmed - upload switched to the committed new keys, next_counter={}",
                next_counter
            );
        }
    }

    /// Receive packet from server and write to TUN (using pre-computed mdh_len)
    pub(super) async fn receive_and_write_packet(&mut self, packet: &[u8]) -> Result<()> {
        self.refresh_tx_fec_at(Instant::now());
        if self
            .transition_recv_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.transition_recv_keys = None;
            self.transition_recv_deadline = None;
            self.transition_grace_hard = None;
            self.transition_recv_window.reset();
            // M3 fallback: the transition window closed without the server
            // ever proving the rekey commit — promote the staged upload keys
            // anyway so TX matches the RX keys (a truly unconverged rekey
            // then falls through to the data watchdog as before).
            self.promote_pending_upload_keys();
        }

        let keys = self
            .session_keys
            .as_ref()
            .ok_or(Error::Session("No session keys".into()))?;
        let peer_feedback_allowed = !keys.packet_cipher.is_initial();

        // Try every MDH length this session has used, with the current session
        // keys first. The server frames different downlink packets with
        // different masks (bootstrap vs runtime vs polymorphic; DATA vs
        // control/rekey), so a single fixed length silently drops any packet
        // whose mask differs — the failure that strands the tunnel on the first
        // rekey. See `decode_downlink_any_mdh_len`.
        let decoded = match decode_downlink_with_offsets(
            packet,
            keys,
            &mut self.recv_window,
            &mut self.recv_mdh_candidates,
            &self.recv_tag_offsets,
        ) {
            Ok(decoded) => {
                // M3: while a rekey staging is outstanding, a packet that
                // authenticates under the CURRENT session keys proves the
                // server received and committed our rekey response (it only
                // switches its downlink to the new keys at commit) — promote
                // the staged upload keys. No-op when no rekey is in flight.
                self.promote_pending_upload_keys();
                // Захват до выдачи в TUN. Отказ ядра не пускает пакет дальше.
                #[cfg(target_os = "linux")]
                if !self.kernel_accept_counter(self.kernel_epoch, decoded.counter) {
                    return Ok(());
                }
                decoded
            }
            Err(primary_err) => {
                // Fallback: PFS-ratchet transition keys (in-flight packets
                // encrypted with the pre-rekey keys), same candidate lengths.
                if let Some(fallback_keys) = self.transition_recv_keys.as_ref() {
                    if let Ok(decoded) = decode_downlink_with_offsets(
                        packet,
                        fallback_keys,
                        &mut self.transition_recv_window,
                        &mut self.recv_mdh_candidates,
                        &self.recv_tag_offsets,
                    ) {
                        let peer_feedback_allowed = !fallback_keys.packet_cipher.is_initial();
                        // Старая эпоха есть в ядре только после смены ключа.
                        #[cfg(target_os = "linux")]
                        if self.kernel_replay_bound
                            && !self.kernel_accept_counter(self.kernel_prev_epoch, decoded.counter)
                        {
                            return Ok(());
                        }
                        if self.pending_upload_keys.is_some() {
                            self.recv_window
                                .observe_authenticated_counter(decoded.counter);
                        }
                        return self.process_decoded(decoded, peer_feedback_allowed).await;
                    }
                }
                return Err(primary_err);
            }
        };
        let (received, span) = self.recv_window.observation_counts();
        self.quality_tracker.record_window(received, span);
        self.process_decoded(decoded, peer_feedback_allowed).await
    }

    /// Process a successfully decoded packet (shared by primary and fallback paths)
    async fn process_decoded(
        &mut self,
        decoded: DecodedPacket,
        peer_feedback_allowed: bool,
    ) -> Result<()> {
        let received_counter = decoded.counter;
        // K6: every user-space-validated packet is a fresh observation of the
        // downlink counter (kernel-consumed packets never reach here), so use
        // it to opportunistically re-base the kernel tag window. No-op unless
        // the counter advanced ≥ KERNEL_TAG_REFRESH_STRIDE or the 10 s
        // resonance time window rotated.
        #[cfg(target_os = "linux")]
        self.kernel_push_tags(false);

        let mut inner_header = decoded.header;
        let ip_payload = if inner_header.inner_type == InnerType::Fragment {
            match self
                .fragment_rx
                .accept(&decoded.payload, std::time::Instant::now())?
            {
                Some((kind, payload)) => {
                    inner_header.inner_type = kind;
                    payload
                }
                None => return Ok(()),
            }
        } else {
            decoded.payload
        };

        match inner_header.inner_type {
            InnerType::Data => {
                if ip_payload.is_empty() || (ip_payload[0] >> 4 != 4 && ip_payload[0] >> 4 != 6) {
                    return Err(Error::InvalidPacket("Invalid IP version in payload"));
                }
                if self.mgmt.on_diagnostic_packet(&ip_payload) {
                    // Проба уже учтена измерителем и не является пакетом приложения.
                } else if self.config.control_only {
                    // Headless control-only mode: no TUN, no SOCKS proxy — a
                    // pool-peer dialer has nowhere to deliver DATA packets.
                    // Drop silently rather than erroring on the (never
                    // created) TUN device.
                } else if let Some(h) = &self.proxy_handle {
                    {
                        let mut q = h.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
                        // Bound the queue: drop-oldest past the cap so a stalled
                        // SOCKS consumer cannot grow memory without limit
                        // (inner TCP retransmit recovers the dropped packet).
                        while q.len() >= PROXY_RX_QUEUE_MAX {
                            q.pop_front();
                        }
                        q.push_back(ip_payload.to_vec());
                    }
                    let _ = h.wake_tx.try_send(());
                } else {
                    self.tunnel.write_packet_async(&ip_payload).await?;
                }
                self.bytes_received
                    .fetch_add(ip_payload.len() as u64, Ordering::Relaxed);
                // DATA-plane liveness stamp: only here — control traffic must
                // not mask a dead data downlink (see `data_watchdog_verdict`).
                self.last_data_rx = Instant::now();
                self.upload_at_last_data_rx = self.bytes_sent.load(Ordering::Relaxed);
                self.data_stall_started = None;
                self.data_stall_strikes = 0;
                if !self.data_plane_proven {
                    // FIX (Jul 15): remember the mask that just carried real DATA so
                    // AUTO-mode reconnects reuse it instead of re-deriving (and
                    // hopping) from the churning descriptor set.
                    #[cfg(test)]
                    let _cache_guard = crate::bootstrap_cache::STICKY_MASK_TEST_LOCK
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    *crate::bootstrap_cache::LAST_GOOD_MASK
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(self.config.initial_mask.clone());
                }
                self.data_plane_proven = true;
                debug!(
                    "Received {} bytes from server, wrote to TUN",
                    ip_payload.len()
                );
            }
            InnerType::Control => {
                let control = ControlPayload::decode(&ip_payload)?;
                if peer_feedback_allowed {
                    self.handle_server_control_with_counter(control, received_counter)
                        .await?;
                } else {
                    self.handle_server_control(control).await?;
                }
            }
            _ => {
                debug!(
                    "Received non-data packet type: {:?}",
                    inner_header.inner_type
                );
            }
        }

        Ok(())
    }
}

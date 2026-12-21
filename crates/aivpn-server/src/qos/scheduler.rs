//! Очереди TUN по клиентам. В начале оборота добавляем квант в байтах.
//! Остаток переходит в следующий оборот, но не копится у простаивающих клиентов.
use super::QosEnforcer;
use aivpn_common::ip_packet::IpPacket;
use aivpn_common::network_config::VpnNetworkConfig;
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

const QUANTUM: usize = 1500;
const MAX_PENDING: usize = 1024;
const MAX_PER_CLIENT: usize = 128;
const READ_BURST: usize = 16;

#[derive(Default)]
struct Flow {
    packets: VecDeque<Vec<u8>>,
    credit: usize,
    weight: usize,
}

#[derive(Default)]
pub(crate) struct Scheduler {
    flows: HashMap<Option<Ipv4Addr>, Flow>,
    ready: VecDeque<Option<Ipv4Addr>>,
    remaining: usize,
    in_turn: bool,
    total_weight: usize,
}

impl Scheduler {
    fn push(&mut self, packet: Vec<u8>, network: &VpnNetworkConfig, up: bool, qos: &QosEnforcer) {
        let client = IpPacket::parse(&packet).and_then(|header| {
            let addr = if up {
                header.source
            } else {
                header.destination
            };
            crate::gateway::inner_client_ipv4(network, addr)
        });
        let competing = self.ready.len() > 1;
        let flow = self.flows.entry(client).or_default();
        if flow.packets.is_empty() {
            flow.weight = qos.weight(client);
            self.total_weight += flow.weight;
            self.ready.push_back(client);
        } else if competing
            && self.remaining >= MAX_PENDING * 3 / 4
            && flow.packets.len() * self.total_weight >= MAX_PENDING * flow.weight
        {
            // Один перегруженный клиент не должен занять все места остальных.
            return;
        }
        flow.packets.push_back(packet);
        self.remaining += 1;
    }

    fn pop(&mut self, qos: &QosEnforcer) -> Option<Vec<u8>> {
        loop {
            let key = *self.ready.front()?;
            let flow = self.flows.get_mut(&key)?;
            if !self.in_turn {
                let weight = qos.weight(key);
                self.total_weight = self.total_weight - flow.weight + weight;
                flow.weight = weight;
                flow.credit += QUANTUM * weight;
                self.in_turn = true;
            }
            if flow.packets.front()?.len() > flow.credit {
                self.in_turn = false;
                self.ready.rotate_left(1);
                continue;
            }
            let packet = flow.packets.pop_front()?;
            self.remaining -= 1;
            flow.credit -= packet.len();
            if flow.packets.is_empty() {
                self.in_turn = false;
                self.total_weight -= flow.weight;
                self.flows.remove(&key);
                self.ready.pop_front();
            }
            return Some(packet);
        }
    }

    fn can_read(&self) -> bool {
        self.remaining < MAX_PENDING && (self.ready.len() > 1 || self.remaining < MAX_PER_CLIENT)
    }

    pub(crate) async fn upload(
        &mut self,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        network: &VpnNetworkConfig,
        qos: &QosEnforcer,
    ) -> Option<Vec<u8>> {
        if self.remaining == 0 {
            let packet = rx.recv().await?;
            if !qos.priorities_enabled() || rx.is_empty() {
                return Some(packet);
            }
            self.push(packet, network, true, qos);
        } else if !qos.priorities_enabled() {
            return self.pop(qos);
        }
        for _ in 0..READ_BURST {
            if !self.can_read() {
                break;
            }
            let Ok(packet) = rx.try_recv() else { break };
            self.push(packet, network, true, qos);
        }
        self.pop(qos)
    }

    /// Считываем только готовые пакеты. Новый пакет не задерживает выдачу
    /// уже готового, даже если на TUN больше нет трафика.
    pub(crate) async fn download(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        buf: &mut [u8],
        network: &VpnNetworkConfig,
        qos: &QosEnforcer,
    ) -> std::io::Result<Vec<u8>> {
        if self.remaining == 0 {
            let n = reader.read(buf).await?;
            let packet = buf[..n].to_vec();
            if !qos.priorities_enabled() || n == 0 {
                return Ok(packet);
            }
            self.push(packet, network, false, qos);
        } else if !qos.priorities_enabled() {
            return Ok(self.pop(qos).unwrap_or_default());
        }
        for _ in 0..READ_BURST {
            if !self.can_read() {
                break;
            }
            tokio::select! {
                biased;
                result = reader.read(buf) => match result {
                    Ok(0) => break,
                    Ok(n) => self.push(buf[..n].to_vec(), network, false, qos),
                    Err(error) => {
                        tracing::warn!("Ошибка чтения TUN при разборе очереди: {error}");
                        break;
                    },
                },
                _ = std::future::ready(()) => break,
            }
        }
        Ok(self.pop(qos).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_db::{test_support::test_network_config, ClientDatabase};
    use crate::qos::ClientQos;

    fn setup() -> (VpnNetworkConfig, QosEnforcer, [Ipv4Addr; 3]) {
        let dir = tempfile::tempdir().unwrap();
        let mut network = test_network_config();
        network.ipv6_enabled = true;
        let db = ClientDatabase::load(&dir.path().join("clients.json"), network.clone()).unwrap();
        let addresses = [1, 0, 2].map(|priority| {
            let client = db.add_client(&format!("test-{priority}")).unwrap();
            db.set_client_qos(
                &client.id,
                ClientQos {
                    priority: Some(priority),
                    ..Default::default()
                },
            )
            .unwrap();
            client.vpn_ip
        });
        let qos = QosEnforcer::new();
        qos.sync_from_db(&db);
        assert!(qos.priorities_enabled());
        (network, qos, addresses)
    }

    fn packet(address: Ipv4Addr, up: bool, len: usize, order: u8) -> Vec<u8> {
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[4] = order;
        let offset = if up { 12 } else { 16 };
        p[offset..offset + 4].copy_from_slice(&address.octets());
        p
    }

    #[test]
    fn credits_are_in_bytes_and_order_is_preserved_in_both_directions() {
        let (network, qos, ips) = setup();
        for up in [false, true] {
            let mut queue = Scheduler::default();
            for n in 0..100 {
                for (i, &ip) in ips.iter().enumerate() {
                    queue.push(packet(ip, up, [1000, 750, 500][i], n), &network, up, &qos);
                }
            }
            let mut bytes = [0; 3];
            let mut sequence = [0; 3];
            for index in 0..300 {
                let p = queue.pop(&qos).unwrap();
                let offset = if up { 12 } else { 16 };
                let i = ips
                    .iter()
                    .position(|ip| ip.octets() == p[offset..offset + 4])
                    .unwrap();
                assert_eq!(p[4], sequence[i]);
                sequence[i] += 1;
                bytes[i] += p.len();
                if index == 129 {
                    assert_eq!(bytes, [60000, 30000, 15000]);
                }
            }
            assert_eq!(sequence, [100; 3]);
            assert!(queue.pop(&qos).is_none());
            assert!(queue.flows.is_empty());
        }
    }

    #[tokio::test]
    async fn saturated_upload_and_download_share_capacity_without_starvation() {
        let (network, qos, ips) = setup();
        let (tx, mut rx) = mpsc::channel(4096);
        let mut input = Vec::new();
        for n in 0..1200 {
            for ip in ips {
                tx.try_send(packet(ip, true, QUANTUM, n as u8)).unwrap();
                input.extend_from_slice(&packet(ip, false, QUANTUM, n as u8));
            }
        }
        drop(tx);
        let mut up = Scheduler::default();
        let mut down = Scheduler::default();
        let mut buf = vec![0; QUANTUM];
        let mut stream = input.as_slice();
        let mut counts = [0; 3];
        for _ in 0..700 {
            let a = up.upload(&mut rx, &network, &qos).await.unwrap();
            let b = down
                .download(&mut stream, &mut buf, &network, &qos)
                .await
                .unwrap();
            assert_eq!(a[12..16], b[16..20]);
            counts[ips.iter().position(|ip| ip.octets() == a[12..16]).unwrap()] += 1;
            assert!(up.remaining <= MAX_PENDING && down.remaining <= MAX_PENDING);
        }
        assert_eq!(counts, [400, 200, 100]);
    }

    #[tokio::test]
    async fn idle_link_does_not_wait_for_another_packet_and_default_is_fifo() {
        let (network, qos, ips) = setup();
        let mut scheduler = Scheduler::default();
        let (tx, mut rx) = mpsc::channel(8);
        let p = packet(ips[2], true, 1500, 1);
        tx.try_send(p.clone()).unwrap();
        assert_eq!(scheduler.upload(&mut rx, &network, &qos).await, Some(p));
        let qos = QosEnforcer::new();
        assert!(!qos.priorities_enabled());
        for (n, &ip) in ips.iter().rev().enumerate() {
            tx.try_send(packet(ip, true, 200, n as u8)).unwrap();
        }
        for n in 0..3 {
            assert_eq!(
                scheduler.upload(&mut rx, &network, &qos).await.unwrap()[4],
                n
            );
        }
    }

    #[tokio::test]
    async fn reload_while_busy_preserves_queued_packets_and_returns_to_fifo() {
        let (network, qos, ips) = setup();
        let (tx, mut rx) = mpsc::channel(100);
        for n in 0..60 {
            tx.try_send(packet(ips[n % 3], true, 600, n as u8)).unwrap();
        }
        drop(tx);
        let mut scheduler = Scheduler::default();
        let mut order = vec![scheduler.upload(&mut rx, &network, &qos).await.unwrap()[4]];
        qos.weights.write().clear();
        qos.enabled
            .store(false, std::sync::atomic::Ordering::Release);
        while let Some(p) = scheduler.upload(&mut rx, &network, &qos).await {
            order.push(p[4]);
        }
        assert_eq!(scheduler.total_weight, 0);
        assert!(order.ends_with(&(20..60).collect::<Vec<_>>()));
        order.sort_unstable();
        assert_eq!(order, (0..60).collect::<Vec<_>>());
    }

    #[test]
    fn ipv6_and_ipv4_spend_the_same_clients_credit() {
        let (network, qos, ips) = setup();
        let mut queue = Scheduler::default();
        let mut p = vec![0; 200];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&160u16.to_be_bytes());
        p[24..40].copy_from_slice(&network.client_ipv6(ips[0]).unwrap().unwrap().0.octets());
        queue.push(p, &network, false, &qos);
        queue.push(packet(ips[0], false, 200, 0), &network, false, &qos);
        assert_eq!(queue.flows.len(), 1);
        assert_eq!(queue.ready[0], Some(ips[0]));
    }
}

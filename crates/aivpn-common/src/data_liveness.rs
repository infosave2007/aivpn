//! Проверка двусторонней передачи DATA при длительном одностороннем потоке.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const FEATURE: u32 = 1 << 27;
const WINDOW: Duration = Duration::from_secs(30);
const STALL: Duration = Duration::from_secs(20);
const MIN_BYTES: u64 = 4096;
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const MAX_PROBES: u8 = 3;
// Кругов проверки подряд без ответа и без входящих данных, после которых
// прежний сервер без подтвержденного echo считается потерявшим канал данных.
const LEGACY_ROUNDS: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Wait,
    Probe,
    Reconnect,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Application,
    Ignored,
    Verified,
}

pub struct DataLiveness {
    uploaded: u64,
    started: Option<Instant>,
    last_probe: Option<Instant>,
    probes: u8,
    unanswered_rounds: u8,
    sequence: u64,
    cookie: [u8; 8],
    addresses: Option<(Ipv4Addr, Ipv4Addr)>,
    echo_received: bool,
    pub peer_supports_echo: bool,
}

impl DataLiveness {
    pub fn new(uploaded: u64, cookie: [u8; 8]) -> Self {
        Self {
            uploaded,
            started: None,
            last_probe: None,
            probes: 0,
            unanswered_rounds: 0,
            sequence: 0,
            cookie,
            addresses: None,
            echo_received: false,
            peer_supports_echo: false,
        }
    }

    pub fn received_data(&mut self, uploaded: u64) {
        self.restart(uploaded);
        self.unanswered_rounds = 0;
    }

    fn restart(&mut self, uploaded: u64) {
        self.uploaded = uploaded;
        self.started = None;
        self.last_probe = None;
        self.probes = 0;
    }

    pub fn probe_sent(&mut self, now: Instant) {
        self.sequence = self.sequence.wrapping_add(1);
        self.last_probe = Some(now);
        self.probes = self.probes.saturating_add(1);
    }

    pub fn poll(&mut self, now: Instant, uploaded: u64, rx_silence: Duration) -> Action {
        let bytes = uploaded.saturating_sub(self.uploaded);
        if bytes == 0 {
            return Action::Wait;
        }
        let started = *self.started.get_or_insert(now);
        if bytes < MIN_BYTES {
            if now.duration_since(started) >= WINDOW {
                self.received_data(uploaded);
            }
            return Action::Wait;
        }
        if now.duration_since(started) <= STALL
            || self
                .last_probe
                .is_some_and(|last| now.duration_since(last) < PROBE_INTERVAL)
        {
            return Action::Wait;
        }
        if self.probes < MAX_PROBES {
            return Action::Probe;
        }
        if self.peer_supports_echo
            || self.echo_received
            || rx_silence >= now.duration_since(started)
        {
            return Action::Reconnect;
        }
        // Прежние серверы могут фильтровать ICMP. Работающий control в таком случае
        // дает основание дождаться новых данных и позднее повторить проверку, но
        // несколько кругов подряд без входящих данных означают потерю канала данных.
        self.unanswered_rounds = self.unanswered_rounds.saturating_add(1);
        if self.unanswered_rounds >= LEGACY_ROUNDS {
            return Action::Reconnect;
        }
        self.restart(uploaded);
        Action::Wait
    }

    pub fn request(&mut self, client: Ipv4Addr, gateway: Ipv4Addr) -> Vec<u8> {
        if self.addresses != Some((client, gateway)) {
            self.echo_received = false;
            self.probes = 0;
            self.last_probe = None;
            self.addresses = Some((client, gateway));
        }
        let mut packet = vec![0; ECHO_LEN];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(ECHO_LEN as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&client.octets());
        packet[16..20].copy_from_slice(&gateway.octets());
        packet[20] = 8;
        packet[24..26].copy_from_slice(&self.cookie[..2]);
        let sequence = self.sequence.wrapping_add(1);
        packet[26..28].copy_from_slice(&(sequence as u16).to_be_bytes());
        packet[28..36].copy_from_slice(MAGIC);
        packet[36..44].copy_from_slice(&self.cookie);
        packet[44..52].copy_from_slice(&sequence.to_be_bytes());
        let ip = crate::diagnostics::data::checksum(&packet[..20]);
        let icmp = crate::diagnostics::data::checksum(&packet[20..]);
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
        packet[22..24].copy_from_slice(&icmp.to_be_bytes());
        packet
    }

    /// Только ответ на переданную пробу текущего окна подтверждает живость.
    /// Поздние служебные пакеты также забираем из потока, иначе TUN учтет их как данные приложения.
    pub fn receive_reply(&mut self, packet: &[u8], uploaded: u64) -> Reply {
        if packet.len() < 36
            || packet[0] >> 4 != 4
            || packet[9] != 1
            || packet[20] != 0
            || &packet[28..36] != MAGIC
        {
            return Reply::Application;
        }
        if !matches_echo(packet, 0)
            || packet[36..44] != self.cookie
            || packet[24..26] != self.cookie[..2]
            || !self.addresses.is_some_and(|(client, gateway)| {
                packet[12..16] == gateway.octets() && packet[16..20] == client.octets()
            })
        {
            return Reply::Ignored;
        }
        let sequence = u64::from_be_bytes(packet[44..52].try_into().unwrap());
        if packet[26..28] != (sequence as u16).to_be_bytes()
            || self.sequence.wrapping_sub(sequence) >= u64::from(self.probes)
        {
            return Reply::Ignored;
        }
        self.echo_received = true;
        self.received_data(uploaded);
        Reply::Verified
    }
}

const MAGIC: &[u8; 8] = b"AIVPNE01";
const ECHO_LEN: usize = 52;

fn matches_echo(packet: &[u8], kind: u8) -> bool {
    packet.len() >= ECHO_LEN
        && packet[0] == 0x45
        && packet[9] == 1
        && packet[2..4] == (ECHO_LEN as u16).to_be_bytes()
        && packet[6] & 0x3f == 0
        && packet[7] == 0
        && packet[20] == kind
        && packet[21] == 0
        && &packet[28..36] == MAGIC
        && packet[ECHO_LEN..].iter().all(|byte| *byte == 0)
        && crate::diagnostics::data::checksum(&packet[..20]) == 0
        && crate::diagnostics::data::checksum(&packet[20..ECHO_LEN]) == 0
}

pub fn is_gateway_probe(packet: &[u8], client: Ipv4Addr, gateway: Ipv4Addr) -> bool {
    matches_echo(packet, 8)
        && packet[12..16] == client.octets()
        && packet[16..20] == gateway.octets()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn echo_reply(mut packet: Vec<u8>) -> Vec<u8> {
        for i in 0..4 {
            packet.swap(12 + i, 16 + i);
        }
        packet[20] = 0;
        packet[22..24].fill(0);
        let checksum = crate::diagnostics::data::checksum(&packet[20..]);
        packet[22..24].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    #[test]
    fn late_reply_from_previous_window_cannot_verify_a_fresh_probe() {
        let now = Instant::now();
        let client = "10.0.0.2".parse().unwrap();
        let gateway = "10.0.0.1".parse().unwrap();
        let mut state = DataLiveness::new(0, [15; 8]);
        let first = echo_reply(state.request(client, gateway));
        state.probe_sent(now);
        state.received_data(17_000);
        let next = echo_reply(state.request(client, gateway));
        state.probe_sent(now + Duration::from_secs(30));
        let future = echo_reply(state.request(client, gateway));
        assert_eq!(state.receive_reply(&future, 99), Reply::Ignored);
        assert_eq!(state.receive_reply(&first, 99), Reply::Ignored);
        assert_eq!(state.receive_reply(&next[..42], 99), Reply::Ignored);
        let mut corrupted = next.clone();
        corrupted[24] ^= 1;
        assert_eq!(state.receive_reply(&corrupted, 99), Reply::Ignored);
        assert_eq!(state.uploaded, 17_000);
        assert_eq!(state.probes, 1);
        assert_eq!(state.receive_reply(&next, 18_000), Reply::Verified);
        assert_eq!(state.receive_reply(&next, 99), Reply::Ignored);
        assert_eq!(state.uploaded, 18_000);
        assert_eq!(state.probes, 0);
    }

    #[test]
    fn sustained_upload_is_verified_over_data_before_reconnect() {
        let start = Instant::now();
        let mut state = DataLiveness::new(0, [7; 8]);
        state.peer_supports_echo = true;
        let mut probes = 0;
        for n in 1..=160 {
            let now = start + Duration::from_secs(n);
            let uploaded = n * 700;
            match state.poll(now, uploaded, Duration::ZERO) {
                Action::Wait => (),
                Action::Probe => {
                    probes += 1;
                    state.probe_sent(now);
                    state.received_data(uploaded);
                }
                Action::Reconnect => panic!("переподключение исправной односторонней передачи"),
            }
        }
        assert!((4..9).contains(&probes));
    }

    #[test]
    fn loss_of_all_data_or_of_the_entire_link_reconnects_after_retries() {
        let start = Instant::now();
        for (supported, control_alive) in [(true, true), (true, false), (false, false)] {
            let mut state = DataLiveness::new(0, [7; 8]);
            state.peer_supports_echo = supported;
            let mut attempts = 0;
            let mut reconnected = false;
            for n in 1..=55 {
                let now = start + Duration::from_secs(n);
                let silence = if control_alive {
                    Duration::ZERO
                } else {
                    Duration::from_secs(n)
                };
                match state.poll(now, n * 700, silence) {
                    Action::Wait => (),
                    Action::Probe => {
                        state.probe_sent(now);
                        attempts += 1;
                    }
                    Action::Reconnect => {
                        reconnected = true;
                        break;
                    }
                }
            }
            assert_eq!(attempts, 3);
            assert!(reconnected);
        }
    }

    #[test]
    fn legacy_peer_without_echo_reconnects_only_after_two_silent_rounds() {
        // Прежний сервер может фильтровать ICMP: один круг без ответа еще не
        // обрыв. Если данные не приходят и во втором круге, канал данных потерян,
        // даже когда keepalive продолжают поступать.
        let start = Instant::now();
        let mut legacy = DataLiveness::new(0, [7; 8]);
        let mut idle = DataLiveness::new(0, [7; 8]);
        let mut probes = 0;
        let mut reconnected_at = None;
        for n in 1..=360 {
            let now = start + Duration::from_secs(n);
            assert_eq!(idle.poll(now, n * 3, Duration::ZERO), Action::Wait);
            if reconnected_at.is_some() {
                continue;
            }
            match legacy.poll(now, n * 700, Duration::ZERO) {
                Action::Wait => (),
                Action::Probe => {
                    legacy.probe_sent(now);
                    probes += 1;
                }
                Action::Reconnect => reconnected_at = Some(n),
            }
        }
        assert_eq!(probes, 6);
        assert!(reconnected_at.is_some_and(|n| (60..=90).contains(&n)));

        // Входящие данные между кругами сбрасывают счет.
        let mut answered = DataLiveness::new(0, [7; 8]);
        for n in 1..=360 {
            let now = start + Duration::from_secs(n);
            match answered.poll(now, n * 700, Duration::ZERO) {
                Action::Wait => (),
                Action::Probe => {
                    answered.probe_sent(now);
                    if answered.probes == MAX_PROBES {
                        answered.received_data(n * 700);
                    }
                }
                Action::Reconnect => panic!("данные между кругами подтверждают канал"),
            }
        }
    }
}

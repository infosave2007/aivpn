//! Приватный протокол работника. Назначение содержит только настройки интерфейса.
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceAssignment {
    pub client_ip: Ipv4Addr,
    pub server_vpn_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
    pub mdh_len: u16,
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerEvent {
    Transport {
        generation: u64,
        peer: SocketAddr,
    },
    Assignment {
        generation: u64,
        network: InterfaceAssignment,
    },
    Reconnecting {
        generation: u64,
    },
    Disconnected {
        generation: u64,
    },
}
#[cfg(feature = "linux-kernel")]
impl WorkerEvent {
    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Transport { generation, .. }
            | Self::Assignment { generation, .. }
            | Self::Reconnecting { generation }
            | Self::Disconnected { generation } => *generation,
        }
    }
}

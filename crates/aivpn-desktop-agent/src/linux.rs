//! Ресурсы Linux-службы. Имена и дескрипторы интерфейсов создает сама служба.

mod tunnel;
pub use tunnel::{InterfaceIdentity, OwnedTunnel};

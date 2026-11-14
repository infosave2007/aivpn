//! Ресурсы Linux-службы. Имена и дескрипторы интерфейсов создает сама служба.

mod tunnel;
pub use tunnel::{InterfaceIdentity, OwnedTunnel};
mod executable;
pub use executable::ExecutableFile;
mod filesystem;
pub use filesystem::{LocatedExecutable, MountSnapshot};

mod worker;
pub use worker::restrict_packet_worker;

#[cfg(feature = "linux-kernel")]
pub mod kernel;

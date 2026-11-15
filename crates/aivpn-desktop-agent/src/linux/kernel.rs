//! Программы ядра для привилегированной службы маршрутизации.
//!
//! Возможность сборки не подтверждает поддержку работающим ядром. Служба должна
//! проверить загрузку, установку защиты и принадлежащие ей сетевые ресурсы.

mod image;
pub use image::{KernelImage, LoadedKernel};
mod hooks;
pub use hooks::UnpublishedKernel;
mod pins;
pub use pins::PinnedKernel;
mod objects;
mod recovery;
pub use recovery::RecoveredKernel;
mod writer;
pub use writer::{
    BindingRecovery, BindingTxnId, FileGroupId, LinuxBindingRequest, SealedBindingManifest,
    SelectorId, VerifiedAlias, VerifiedBindingSet, VerifiedGroup, VerifiedMembership,
};
pub use writer::{KernelWriter, PinnedRetention, PreparedExecutable};
mod capabilities;

/// Встроенный объект CO-RE. Обычным клиентам и мобильным сборкам clang не нужен.
pub fn embedded_programs() -> &'static [u8] {
    include_bytes!(concat!(env!("OUT_DIR"), "/routing.bpf.o"))
}

fn invalid_object() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "Объекты ядра не соответствуют службе маршрутизации",
    )
}

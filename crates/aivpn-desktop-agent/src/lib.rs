//! Локальный канал между desktop-клиентами и привилегированной службой маршрутизации.

pub const MAX_FRAME_BYTES: usize = 128 * 1024;
pub const MAX_FRAME_DESCRIPTORS: usize = 2;

pub mod protocol;

#[cfg(target_os = "linux")]
pub mod unix;

#[cfg(target_os = "linux")]
pub mod state;

#[cfg(target_os = "linux")]
pub mod control;

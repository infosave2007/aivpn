//! Локальный канал между desktop-клиентами и привилегированной службой маршрутизации.

// Документ политики до 128 КиБ должен помещаться вместе с оберткой запроса или ответа.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_FRAME_DESCRIPTORS: usize = 2;

pub mod protocol;

#[cfg(target_os = "linux")]
pub mod unix;

pub mod state;

pub mod bindings;
pub mod control;
pub mod slots;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "windows")]
pub mod windows;

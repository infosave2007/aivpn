//! Изолированная сборка настоящего Control, backend и координатора.
#[path = "linux_vertical_product/support.rs"]
mod support;
fn main() -> std::io::Result<()> {
    support::run(|_, _| Ok(()))
}

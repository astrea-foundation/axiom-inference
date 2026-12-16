#![forbid(unsafe_code)]
pub mod accounting;
pub mod admission;
pub mod bootstrap;
mod capacity;
#[cfg(feature = "test-fixture")]
pub use capacity::MAX_WAITING;
pub mod direct;
pub mod engine;
pub mod runtime;
mod tool_stream;
mod video;
#[cfg(feature = "media-only")]
pub const CAPABILITIES: &[&str] = &["image", "video"];
#[cfg(not(feature = "media-only"))]
pub const CAPABILITIES: &[&str] = &["chat", "image", "tools", "vision"];
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |v| v.as_secs())
}

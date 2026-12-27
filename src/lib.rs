//! Shared by the desktop player and standalone Cargo examples.
pub mod i18n;
pub mod loading;
pub mod paths;
pub mod profile;
pub mod transport;
pub mod writer;
pub mod network;
#[cfg(windows)]
pub mod secrets;
#[cfg(target_os = "linux")]
#[path = "secrets_linux.rs"]
pub mod secrets;
#[cfg(target_os = "macos")]
#[path = "secrets_macos.rs"]
pub mod secrets;

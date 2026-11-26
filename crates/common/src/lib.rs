//! Shared primitives used throughout DarkAegis.

pub mod config;
#[cfg(target_os = "linux")]
pub mod maintenance_package;
#[cfg(unix)]
pub mod runtime_approval;
#[cfg(unix)]
pub mod runtime_image;
#[cfg(unix)]
pub mod runtime_package;

/// Version of the running DarkAegis component.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

//! Rust port of league/uri: RFC 3986/3987 URI parsing, normalisation, resolution, data/file URIs, and RFC 6570 URI templates.
//!
//! Register [`UriServiceProvider`] for configured URI operations in a Laravel
//! application, then use [`UriRule`] to validate incoming URI references.
//!
//! Upstream: <https://github.com/thephpleague/uri>
//!
//! ```
//! assert_eq!(laravel_rust_uri::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod provider;
mod rule;
mod service;

pub use config::{ConfigError, DEFAULT_VALIDATION_MESSAGE, UriConfig};
pub use laravel_rust_uri_core::*;
pub use provider::UriServiceProvider;
pub use rule::UriRule;
pub use service::UriService;

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_uri::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}

//! Rust port of league/uri: RFC 3986/3987 URI parsing, normalisation, resolution, data/file URIs, and RFC 6570 URI templates.
//!
//! Upstream: <https://github.com/thephpleague/uri>
//!
//! ```
//! assert_eq!(laravel_rust_uri::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]
pub use laravel_rust_uri_core::*;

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

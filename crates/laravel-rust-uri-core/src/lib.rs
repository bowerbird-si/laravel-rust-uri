//! Framework-free URI handling. PHP: `League\Uri`.
//!
//! ```
//! use laravel_rust_uri_core::Uri;
//!
//! # fn main() -> Result<(), laravel_rust_uri_core::UriError> {
//! let base = Uri::new("https://example.org/a/b")?;
//! assert_eq!(base.resolve("../c")?.to_string(), "https://example.org/c");
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// URI component encoding. PHP: `League\Uri\Encoder`.
pub mod encoder;
/// Host parsing, IDNA and IP conversions. PHP: `League\Uri\HostRecord`, `Idna\Converter`, `IPv4\Converter` and `IPv6\Converter`.
pub mod host;
/// Ordered query pairs and structured queries. PHP: `League\Uri\QueryString`.
pub mod query_string;
/// Redirect and network target policies.
pub mod security;
/// Low-level URI parsing and reference resolution. PHP: `League\Uri\UriString`.
pub mod uri_string;

mod error;
mod file_data;
mod http;
mod scheme;
mod template;
mod uri;
mod url_pattern;
mod urn;

pub use error::UriError;
pub use host::HostRecord;
pub use http::{BaseUri, Builder, Http, HttpFactory};
pub use scheme::{SchemeType, UriScheme};
pub use template::{
    ExtractionErrorReason, ExtractionResult, TemplateError, UriTemplate, Variable, Variables,
};
pub use uri::{Uri, UriComparisonMode};
pub use uri_string::{AuthorityComponents, UriComponents};
pub use url_pattern::{
    ComponentResult, MatchMode, PatternError, PatternType, UrlPattern, UrlPatternBuilder, UrlPatternResult,
};
pub use urn::{Urn, UrnComparisonMode, UrnComponents};

// Compatibility target: league/uri and league/uri-interfaces 7.10.1 (MIT).

/// URI syntax or processing failure. PHP: `League\Uri\Exceptions\UriException`.
///
/// Messages use fixed text so invalid inputs cannot leak credentials.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum UriError {
    /// Invalid syntax. PHP: `League\Uri\Exceptions\SyntaxError`.
    #[error("invalid URI syntax")]
    Syntax,
    /// Invalid path shape. PHP: `League\Uri\Exceptions\SyntaxError`.
    #[error("invalid URI path")]
    Path,
    /// Invalid host. PHP: `League\Uri\Exceptions\SyntaxError`.
    #[error("invalid URI host")]
    Host,
    /// Invalid port. PHP: `League\Uri\Exceptions\SyntaxError`.
    #[error("invalid URI port")]
    Port,
    /// Invalid scheme or a URI that violates its scheme's rules. PHP: `League\Uri\Exceptions\SyntaxError`.
    #[error("invalid URI for the scheme")]
    Scheme,
    /// An absolute base URI is required. PHP: `League\Uri\Exceptions\SyntaxError`.
    #[error("an absolute base URI is required")]
    Base,
    /// A supplied value falls outside the converter's domain. PHP: `ValueError`.
    #[error("invalid converter input")]
    Value,
    /// A parser or converter reached a work limit.
    #[error("URI processing limit exceeded")]
    Limit,
    /// A data URI could not be read from or written to a local stream. PHP: `RuntimeException`.
    #[error("data URI I/O failed")]
    Io(#[from] std::io::Error),
    /// Template processing failed. PHP: `League\Uri\UriTemplate`.
    #[error(transparent)]
    Template(#[from] crate::TemplateError),
}

impl std::fmt::Debug for UriError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax => formatter.write_str("Syntax"),
            Self::Path => formatter.write_str("Path"),
            Self::Host => formatter.write_str("Host"),
            Self::Port => formatter.write_str("Port"),
            Self::Scheme => formatter.write_str("Scheme"),
            Self::Base => formatter.write_str("Base"),
            Self::Value => formatter.write_str("Value"),
            Self::Limit => formatter.write_str("Limit"),
            Self::Io(error) => formatter.debug_tuple("Io").field(&error.kind()).finish(),
            Self::Template(error) => formatter.debug_tuple("Template").field(error).finish(),
        }
    }
}

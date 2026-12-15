use std::fmt;

use laravel::config::Section;

use crate::{Uri, security::RedirectPolicy};

/// Default message for Laravel URI validation.
///
/// ```
/// use laravel_rust_uri::{DEFAULT_VALIDATION_MESSAGE, UriConfig};
/// assert_eq!(UriConfig::default().validation_message, DEFAULT_VALIDATION_MESSAGE);
/// ```
pub const DEFAULT_VALIDATION_MESSAGE: &str = "The :attribute must be a valid URI.";

/// Invalid Laravel URI settings.
///
/// ```
/// use laravel_rust_uri::{ConfigError, UriConfig};
/// let mut config = UriConfig::default();
/// config.base_uri = Some("/relative".into());
/// assert!(matches!(config.validate(), Err(ConfigError::InvalidBaseUri)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The base URI is malformed or lacks a scheme.
    ///
    /// ```
    /// use laravel_rust_uri::{ConfigError, UriConfig};
    /// let mut config = UriConfig::default();
    /// config.base_uri = Some("../guide".into());
    /// assert_eq!(config.validate(), Err(ConfigError::InvalidBaseUri));
    /// ```
    #[error("URI_BASE_URI must be an absolute URI")]
    InvalidBaseUri,
    /// The base URI contains user information.
    ///
    /// ```
    /// use laravel_rust_uri::{ConfigError, UriConfig};
    /// let mut config = UriConfig::default();
    /// config.base_uri = Some("https://user@example.test/".into());
    /// assert_eq!(config.validate(), Err(ConfigError::BaseUriUserInfo));
    /// ```
    #[error("URI_BASE_URI must not contain user information")]
    BaseUriUserInfo,
    /// A redirect allowlist entry is rejected by the core policy.
    ///
    /// ```
    /// use laravel_rust_uri::{ConfigError, UriConfig};
    /// let mut config = UriConfig::default();
    /// config.allowed_redirect_hosts = "*.example.test".into();
    /// assert_eq!(config.validate(), Err(ConfigError::InvalidRedirectHost));
    /// ```
    #[error("URI_ALLOWED_REDIRECT_HOSTS must contain only exact host names or canonical IP literals")]
    InvalidRedirectHost,
}

/// Laravel settings for League URI operations, including the base used by PHP's `Uri::resolve`.
///
/// ```
/// use laravel_rust_uri::UriConfig;
/// let mut config = UriConfig::default();
/// config.base_uri = Some("https://example.test/".into());
/// config.allowed_redirect_hosts = "example.test, assets.example.test".into();
/// assert!(config.validate().is_ok());
/// ```
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct UriConfig {
    /// Optional absolute base URI without user information (`URI_BASE_URI`).
    ///
    /// For example, set `https://example.test/docs/` to resolve `guide` under `/docs/`.
    #[env("URI_BASE_URI")]
    pub base_uri: Option<String>,
    /// Comma-separated exact host allowlist (`URI_ALLOWED_REDIRECT_HOSTS`).
    ///
    /// For example, `example.test, assets.example.test` allows those two hosts.
    #[env("URI_ALLOWED_REDIRECT_HOSTS", default = "")]
    pub allowed_redirect_hosts: String,
    /// Permit HTTP redirects to allowlisted hosts (`URI_ALLOW_HTTP_REDIRECTS`).
    ///
    /// For example, set `true` to permit `http://example.test/next` when the host is allowed.
    #[env("URI_ALLOW_HTTP_REDIRECTS", default = false)]
    pub allow_http_redirects: bool,
    /// Permit local relative redirects (`URI_ALLOW_RELATIVE_REDIRECTS`).
    ///
    /// For example, set `false` to require allowlisted absolute URLs even for `/next`.
    #[env("URI_ALLOW_RELATIVE_REDIRECTS", default = true)]
    pub allow_relative_redirects: bool,
    /// Message template with a `:attribute` placeholder (`URI_VALIDATION_MESSAGE`).
    ///
    /// For example, `Check :attribute.` becomes `Check destination.` for a field named `destination`.
    #[env("URI_VALIDATION_MESSAGE", default = DEFAULT_VALIDATION_MESSAGE.to_owned())]
    pub validation_message: String,
}

impl fmt::Debug for UriConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UriConfig")
            .field("base_uri", &self.base_uri.as_ref().map(|_| "[redacted]"))
            .field(
                "allowed_redirect_hosts",
                &(!self.allowed_redirect_hosts.is_empty()).then_some("[redacted]"),
            )
            .field("allow_http_redirects", &self.allow_http_redirects)
            .field("allow_relative_redirects", &self.allow_relative_redirects)
            .field("validation_message", &self.validation_message)
            .finish()
    }
}

impl UriConfig {
    /// Checks the configured base URI and redirect allowlist.
    ///
    /// ```
    /// assert!(laravel_rust_uri::UriConfig::default().validate().is_ok());
    /// ```
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.parsed_base_uri()?;
        self.to_redirect_policy()?;
        Ok(())
    }

    /// Builds the exact-host redirect policy, trimming whitespace around each entry.
    ///
    /// ```
    /// use laravel_rust_uri::UriConfig;
    /// let mut config = UriConfig::default();
    /// config.allowed_redirect_hosts = "example.test".into();
    /// assert!(config.to_redirect_policy().is_ok_and(|policy| {
    ///     policy.is_safe_redirect("https://example.test/next")
    /// }));
    /// ```
    pub fn to_redirect_policy(&self) -> Result<RedirectPolicy, ConfigError> {
        let policy = RedirectPolicy::new()
            .allow_http(self.allow_http_redirects)
            .allow_relative(self.allow_relative_redirects);
        if self.allowed_redirect_hosts.trim().is_empty() {
            return Ok(policy);
        }
        self.allowed_redirect_hosts
            .split(',')
            .map(str::trim)
            .try_fold(policy, |policy, host| {
                policy
                    .allow_host(host)
                    .map_err(|_| ConfigError::InvalidRedirectHost)
            })
    }

    /// Parses the optional base using the equivalent of PHP's `Uri::new`.
    ///
    /// ```
    /// assert!(matches!(laravel_rust_uri::UriConfig::default().parsed_base_uri(), Ok(None)));
    /// ```
    pub fn parsed_base_uri(&self) -> Result<Option<Uri>, ConfigError> {
        let Some(base) = &self.base_uri else {
            return Ok(None);
        };
        let uri = Uri::new(base).map_err(|_| ConfigError::InvalidBaseUri)?;
        if !uri.is_absolute() {
            return Err(ConfigError::InvalidBaseUri);
        }
        if uri.user_info().is_some() {
            return Err(ConfigError::BaseUriUserInfo);
        }
        Ok(Some(uri))
    }
}

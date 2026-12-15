use std::net::IpAddr;

use crate::{
    ConfigError, TemplateError, Uri, UriConfig, UriError, UriTemplate, Variables,
    security::{RedirectPolicy, SsrfPolicy, TargetError},
    uri_string,
};

/// Shared URI operations corresponding to PHP's `League\Uri\Uri` and `UriTemplate`.
///
/// ```
/// use laravel_rust_uri::{UriConfig, UriService};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut config = UriConfig::default();
/// config.base_uri = Some("https://example.test/".into());
/// let service = UriService::from_config(&config)?;
/// assert_eq!(service.parse("guide")?.as_str(), "https://example.test/guide");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct UriService {
    base_uri: Option<Uri>,
    redirect_policy: RedirectPolicy,
}

impl UriService {
    /// Creates a service with no base and the default redirect policy.
    ///
    /// ```
    /// assert!(laravel_rust_uri::UriService::new().base_uri().is_none());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates the settings and stores the parsed base URI and redirect policy.
    ///
    /// ```
    /// use laravel_rust_uri::{UriConfig, UriService};
    /// assert!(UriService::from_config(&UriConfig::default()).is_ok());
    /// ```
    pub fn from_config(config: &UriConfig) -> Result<Self, ConfigError> {
        Ok(Self {
            base_uri: config.parsed_base_uri()?,
            redirect_policy: config.to_redirect_policy()?,
        })
    }

    /// Returns the configured base used by PHP's `Uri::resolve` equivalent.
    ///
    /// ```
    /// assert!(laravel_rust_uri::UriService::new().base_uri().is_none());
    /// ```
    pub fn base_uri(&self) -> Option<&Uri> {
        self.base_uri.as_ref()
    }

    /// Returns the policy used to check the original redirect string.
    ///
    /// ```
    /// use laravel_rust_uri::UriService;
    /// assert!(UriService::new().redirect_policy().is_safe_redirect("/next"));
    /// ```
    pub fn redirect_policy(&self) -> &RedirectPolicy {
        &self.redirect_policy
    }

    /// Parses a URI reference and resolves it when a base is configured, like PHP's `Uri::parse`.
    ///
    /// ```
    /// use laravel_rust_uri::UriService;
    /// assert!(UriService::new().parse("../guide").is_ok_and(|uri| uri.as_str() == "../guide"));
    /// ```
    pub fn parse(&self, input: &str) -> Result<Uri, UriError> {
        match &self.base_uri {
            Some(base) => base.resolve(input),
            None => Uri::new(input),
        }
    }

    /// Resolves an absolute URI or a reference against the configured base, like PHP's `Uri::resolve`.
    ///
    /// Relative targets require a configured base.
    ///
    /// ```
    /// use laravel_rust_uri::UriService;
    /// assert!(UriService::new().resolve("https://example.test/a/../b")
    ///     .is_ok_and(|uri| uri.as_str() == "https://example.test/b"));
    /// ```
    pub fn resolve(&self, target: &str) -> Result<Uri, UriError> {
        let resolved = uri_string::resolve(target, self.base_uri().map(Uri::as_str))?;
        Uri::new(&resolved)
    }

    /// Expresses a target relative to the configured base, like PHP's `Uri::relativize`.
    ///
    /// Returns [`UriError::Base`] when no base is configured.
    ///
    /// ```
    /// use laravel_rust_uri::{UriError, UriService};
    /// assert!(matches!(UriService::new().relativize("/guide"), Err(UriError::Base)));
    /// ```
    pub fn relativize(&self, target: &str) -> Result<Uri, UriError> {
        self.base_uri().ok_or(UriError::Base)?.relativize(target)
    }

    /// Expands an RFC 6570 template using the optional base, like PHP's `UriTemplate::expand`.
    ///
    /// ```
    /// use laravel_rust_uri::{UriService, Variables};
    /// let vars = Variables::from([("id".into(), "42".into())]);
    /// assert!(UriService::new().expand_template("/items/{id}", &vars)
    ///     .is_ok_and(|uri| uri.as_str() == "/items/42"));
    /// ```
    pub fn expand_template(&self, template: &str, variables: &Variables) -> Result<Uri, TemplateError> {
        UriTemplate::new(template)?.expand(variables, self.base_uri().map(Uri::as_str))
    }

    /// Checks the original redirect target against the configured policy.
    ///
    /// ```
    /// use laravel_rust_uri::UriService;
    /// assert!(UriService::new().is_safe_redirect("/next"));
    /// ```
    pub fn is_safe_redirect(&self, target: &str) -> bool {
        self.redirect_policy.is_safe_redirect(target)
    }

    /// Validates an HTTP(S) destination and every address returned by the resolver.
    ///
    /// Connect to a returned address while preserving the original host for HTTP authority
    /// and TLS verification. Repeat the check for every redirect.
    ///
    /// ```
    /// use laravel_rust_uri::UriService;
    /// assert!(UriService::new().check_ssrf_target("https://example.test/", |_| Vec::new()).is_err());
    /// ```
    pub fn check_ssrf_target(
        &self,
        target: &str,
        resolve: impl FnOnce(&str) -> Vec<IpAddr>,
    ) -> Result<Vec<IpAddr>, TargetError> {
        SsrfPolicy.check_ssrf_target(target, resolve)
    }
}

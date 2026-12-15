use laravel::{
    context::Context,
    validation::{Field, Rule, RuleError, ValidationRule},
};

use crate::{DEFAULT_VALIDATION_MESSAGE, Uri, UriConfig, UriService, security::RedirectPolicy};

/// Validates RFC 3986/3987 URI syntax using the equivalent of PHP's `Uri::new`.
///
/// Empty strings, null and missing fields pass. Pair this rule with [`Rule::required`]
/// for mandatory fields.
///
/// ```
/// use laravel::validation::{Rule, Rules};
/// use laravel_rust_uri::UriRule;
///
/// let _rules = Rules::new().field("site", [Rule::required(), UriRule::new().into()]);
/// ```
#[derive(Clone, Debug, Default)]
pub struct UriRule {
    schemes: Option<Vec<String>>,
    absolute_only: bool,
    reject_userinfo: bool,
    safe_redirect: bool,
    redirect_policy: Option<RedirectPolicy>,
    message: Option<String>,
}

impl UriRule {
    /// Creates a rule that accepts absolute URIs and relative references.
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new();
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Requires a scheme in the supplied case-insensitive allowlist.
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new().schemes(["https", "http"]);
    /// ```
    #[must_use]
    pub fn schemes(mut self, schemes: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.schemes = Some(
            schemes
                .into_iter()
                .map(|scheme| scheme.as_ref().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    /// Requires an absolute URI, as detected by PHP's `Uri::isAbsolute` equivalent.
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new().absolute_only();
    /// ```
    #[must_use]
    pub const fn absolute_only(mut self) -> Self {
        self.absolute_only = true;
        self
    }

    /// Rejects user information in the authority, including an empty username.
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new().reject_userinfo();
    /// ```
    #[must_use]
    pub const fn reject_userinfo(mut self) -> Self {
        self.reject_userinfo = true;
        self
    }

    /// Checks the original input against the service redirect policy.
    ///
    /// Without a registered service, uses [`RedirectPolicy::default`].
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new().safe_redirect();
    /// ```
    #[must_use]
    pub const fn safe_redirect(mut self) -> Self {
        self.safe_redirect = true;
        self
    }

    /// Enables redirect checking with an explicit policy for this rule.
    ///
    /// ```
    /// use laravel_rust_uri::{UriRule, security::RedirectPolicy};
    /// let _rule = UriRule::new().with_redirect_policy(RedirectPolicy::new().allow_relative(false));
    /// ```
    #[must_use]
    pub fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirect_policy = Some(policy);
        self.safe_redirect()
    }

    /// Sets the message template and keeps the URI rule builder.
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new().with_message("Check :attribute.");
    /// ```
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Sets a message and converts into a Laravel [`Rule`].
    ///
    /// ```
    /// let _rule = laravel_rust_uri::UriRule::new().message("Check :attribute.");
    /// ```
    #[must_use]
    pub fn message(self, message: impl Into<String>) -> Rule {
        Rule::from(self).message(message)
    }

    fn allows_uri(&self, uri: &Uri) -> bool {
        (!self.absolute_only || uri.is_absolute())
            && (!self.reject_userinfo || uri.user_info().is_none())
            && self.schemes.as_ref().is_none_or(|schemes| {
                uri.scheme()
                    .is_some_and(|scheme| schemes.iter().any(|allowed| allowed == scheme))
            })
    }

    async fn allows_redirect(&self, input: &str) -> bool {
        if let Some(policy) = &self.redirect_policy {
            return policy.is_safe_redirect(input);
        }
        if Context::current().is_some() {
            // Laravel 0.3 attaches this call site only when this binding is missing.
            let (line, service) = (line!(), laravel::resolve::<UriService>());
            match service.await {
                Ok(service) => return service.is_safe_redirect(input),
                Err(error)
                    if !error
                        .location()
                        .is_some_and(|location| location.file() == file!() && location.line() == line) =>
                {
                    return false;
                }
                Err(_) => {}
            }
        }
        RedirectPolicy::default().is_safe_redirect(input)
    }
}

impl ValidationRule for UriRule {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = field.value.filter(|value| !value.is_null()) else {
            return Ok(());
        };

        if let Some(input) = value.as_str()
            && (input.is_empty()
                || ((!self.safe_redirect || self.allows_redirect(input).await)
                    && Uri::new(input).is_ok_and(|uri| self.allows_uri(&uri))))
        {
            return Ok(());
        }

        let config = Context::current().map(|_| laravel::config());
        let message = self
            .message
            .as_deref()
            .or_else(|| {
                config
                    .as_ref()?
                    .get::<UriConfig>()
                    .map(|c| c.validation_message.as_str())
            })
            .unwrap_or(DEFAULT_VALIDATION_MESSAGE);
        Err(field.reject(message))
    }
}

impl From<UriRule> for Rule {
    fn from(rule: UriRule) -> Self {
        Self::custom(rule)
    }
}

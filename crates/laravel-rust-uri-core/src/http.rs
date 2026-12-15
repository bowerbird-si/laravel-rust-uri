// Compatibility target: league/uri 7.10.1 (MIT).

use std::{collections::BTreeMap, fmt};

use crate::{Uri, UriComponents, UriError, Variables, host, uri_string};

/// PSR-7-style URI value. PHP: `League\Uri\Http`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http(Uri);

impl fmt::Display for Http {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

macro_rules! http_modifiers {
    ($(($method:ident, $php:literal)),+ $(,)?) => {$(
        #[doc = concat!("Returns the URI with this component replaced. An empty value removes it. PHP: `Http::", $php, "`.")]
        pub fn $method(&self, value: &str) -> Result<Self, UriError> {
            Self::from_uri(self.0.$method(nonempty(value))?)
        }
    )+};
}

fn nonempty(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

impl Http {
    fn from_uri(uri: Uri) -> Result<Self, UriError> {
        if uri.port().is_some_and(|port| u16::try_from(port).is_err()) {
            return Err(UriError::Port);
        }
        if uri.scheme().is_none() && uri.host() == Some("") {
            return Err(UriError::Host);
        }
        let mut c = uri.to_components();
        if c.query.as_deref() == Some("") {
            c.query = None;
        }
        if c.fragment.as_deref() == Some("") {
            c.fragment = None;
        }
        if uri.user_info().as_deref() == Some("") {
            c.authority.user = None;
        }
        Ok(Self(Uri::from_components(c)?))
    }

    /// Parses a URI with PSR-7 semantics. PHP: `Http::new`.
    pub fn new(uri: &str) -> Result<Self, UriError> {
        Self::from_uri(Uri::new(uri)?)
    }

    /// Parses a URI, returning absence on error. PHP: `Http::tryNew`.
    pub fn try_new(uri: &str) -> Option<Self> {
        Self::new(uri).ok()
    }

    /// Parses a URI with an optional base. PHP: `Http::parse`.
    pub fn parse(uri: &str, base: Option<&str>) -> Option<Self> {
        Self::from_uri(Uri::parse(uri, base)?).ok()
    }

    /// Builds a PSR-7 URI from a component map. PHP: `Http::fromComponents`.
    pub fn from_components(mut c: UriComponents) -> Result<Self, UriError> {
        for component in [
            &mut c.authority.user,
            &mut c.authority.pass,
            &mut c.query,
            &mut c.fragment,
        ] {
            if component.as_deref() == Some("") {
                *component = None;
            }
        }
        Self::from_uri(Uri::from_components(c)?)
    }

    /// Builds a PSR-7 URI from server variables. PHP: `Http::fromServer`.
    pub fn from_server(server: &BTreeMap<String, String>) -> Result<Self, UriError> {
        Self::from_uri(Uri::from_server(server)?)
    }

    /// Expands a template into a PSR-7 URI. PHP: `Http::fromTemplate`.
    pub fn from_template(template: &str, variables: &Variables) -> Result<Self, UriError> {
        Self::from_uri(Uri::from_template(template, variables)?)
    }

    /// Returns the underlying URI. PHP: `Http::getUri`.
    pub fn as_uri(&self) -> &Uri {
        &self.0
    }

    /// Returns the scheme, defaulting to empty. PHP: `Http::getScheme`.
    pub fn scheme(&self) -> &str {
        self.0.scheme().unwrap_or_default()
    }

    /// Returns the authority, defaulting to empty. PHP: `Http::getAuthority`.
    pub fn authority(&self) -> &str {
        self.0.authority().unwrap_or_default()
    }

    /// Returns user info, defaulting to empty. PHP: `Http::getUserInfo`.
    pub fn user_info(&self) -> String {
        self.0.user_info().unwrap_or_default()
    }

    /// Returns the host, defaulting to empty. PHP: `Http::getHost`.
    pub fn host(&self) -> &str {
        self.0.host().unwrap_or_default()
    }

    /// Returns the explicit, non-default port. PHP: `Http::getPort`.
    pub fn port(&self) -> Option<u16> {
        self.0.port().and_then(|p| u16::try_from(p).ok())
    }

    /// Returns the path with leading slash runs collapsed. PHP: `Http::getPath`.
    pub fn path(&self) -> &str {
        let path = self.0.path();
        if path.starts_with("//") {
            &path[path.len() - path.trim_start_matches('/').len() - 1..]
        } else {
            path
        }
    }

    /// Returns the query, defaulting to empty. PHP: `Http::getQuery`.
    pub fn query(&self) -> &str {
        self.0.query().unwrap_or_default()
    }

    /// Returns the fragment, defaulting to empty. PHP: `Http::getFragment`.
    pub fn fragment(&self) -> &str {
        self.0.fragment().unwrap_or_default()
    }

    http_modifiers![
        (with_scheme, "withScheme"),
        (with_host, "withHost"),
        (with_query, "withQuery"),
        (with_fragment, "withFragment")
    ];

    /// Replaces user info. PHP: `Http::withUserInfo`.
    pub fn with_user_info(&self, user: &str, pass: Option<&str>) -> Result<Self, UriError> {
        Self::from_uri(self.0.with_user_info(nonempty(user), pass)?)
    }

    /// Replaces the port. PHP: `Http::withPort`.
    pub fn with_port(&self, port: Option<i64>) -> Result<Self, UriError> {
        Self::from_uri(self.0.with_port(port)?)
    }

    /// Replaces the path. PHP: `Http::withPath`.
    pub fn with_path(&self, path: &str) -> Result<Self, UriError> {
        Self::from_uri(self.0.with_path(path)?)
    }
}

/// PSR-7 URI factory. PHP: `League\Uri\HttpFactory`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpFactory;

impl HttpFactory {
    /// Builds a PSR-7 URI. PHP: `HttpFactory::createUri`.
    pub fn create_uri(self, uri: &str) -> Result<Http, UriError> {
        Http::new(uri)
    }
}

/// Fluent URI builder. PHP: `League\Uri\Builder`.
#[derive(Debug, Clone, Default)]
pub struct Builder(UriComponents);

macro_rules! setters {
    ($(($method:ident, $php:literal, $($field:ident).+)),+ $(,)?) => {$(
        #[doc = concat!("Sets the component. PHP: `Builder::", $php, "`.")]
        pub fn $method(mut self, value: Option<&str>) -> Self {
            self.0.$($field).+ = value.map(str::to_owned);
            self
        }
    )+};
}

impl Builder {
    /// Starts with empty components. PHP: `Builder::__construct`.
    pub fn new() -> Self {
        Self::default()
    }

    setters![
        (scheme, "scheme", scheme),
        (host, "host", authority.host),
        (query, "query", query),
        (fragment, "fragment", fragment)
    ];

    /// Sets the whole authority. PHP: `Builder::authority`.
    pub fn authority(mut self, value: Option<&str>) -> Result<Self, UriError> {
        self.0.authority = uri_string::parse_authority(value)?;
        Ok(self)
    }

    /// Sets the username and password. PHP: `Builder::userInfo`.
    pub fn user_info(mut self, user: Option<&str>, pass: Option<&str>) -> Self {
        self.0.authority.user = user.map(str::to_owned);
        self.0.authority.pass = pass.map(str::to_owned);
        self
    }

    /// Sets the port. PHP: `Builder::port`.
    pub fn port(mut self, value: Option<i64>) -> Self {
        self.0.authority.port = value;
        self
    }

    /// Sets the path. PHP: `Builder::path`.
    pub fn path(mut self, value: &str) -> Self {
        self.0.path = value.into();
        self
    }

    /// Clears all components. PHP: `Builder::reset`.
    pub fn reset(&mut self) {
        self.0 = UriComponents::default();
    }

    /// Builds a URI and optionally resolves it against a base. PHP: `Builder::build`.
    pub fn build(&self, base: Option<&str>) -> Result<Uri, UriError> {
        if self
            .0
            .authority
            .port
            .is_some_and(|port| !(0..65535).contains(&port))
        {
            return Err(UriError::Port);
        }
        let uri = Uri::from_components(self.0.clone())?;
        if let Some(base) = base {
            Uri::new(&uri_string::resolve(uri.as_str(), Some(base))?)
        } else {
            Ok(uri)
        }
    }

    /// Checks whether the builder can produce a URI. PHP: `Builder::validate`.
    pub fn validate(&self, base: Option<&str>) -> bool {
        self.guard(base).is_ok()
    }

    /// Validates the builder and returns a typed error on failure. PHP: `Builder::guard`.
    pub fn guard(&self, base: Option<&str>) -> Result<(), UriError> {
        self.build(base).map(|_| ())
    }
}

/// Base URI compatibility wrapper. PHP: `League\Uri\BaseUri`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUri(Uri);

impl fmt::Display for BaseUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl BaseUri {
    /// Parses a URI and applies the legacy host conversions. PHP: `BaseUri::from`.
    pub fn from(value: &str) -> Result<Self, UriError> {
        let uri = Uri::new(value)?;
        let Some(hostname) = uri.host() else {
            return Ok(Self(uri));
        };
        let canonical = if hostname.starts_with('[') {
            host::compress_ipv6(hostname)
        } else {
            host::ipv4_decimal(hostname).map_or_else(|| hostname.to_owned(), |ip| ip.to_string())
        };
        Ok(Self(uri.with_host(Some(&canonical))?))
    }

    /// Returns the wrapped URI. PHP: `BaseUri::getUri`.
    pub fn as_uri(&self) -> &Uri {
        &self.0
    }

    /// Returns the ASCII serialization. PHP: `BaseUri::getUriString`.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns the origin. PHP: `BaseUri::origin`.
    pub fn origin(&self) -> Option<Self> {
        Self::from(&self.0.origin()?).ok()
    }

    /// Resolves a target. PHP: `BaseUri::resolve`, `UriResolver::resolve`.
    pub fn resolve(&self, target: &str) -> Result<Self, UriError> {
        Ok(Self(self.0.resolve(target)?))
    }

    /// Makes a target relative to the base where possible. PHP: `BaseUri::relativize`, `UriResolver::relativize`.
    pub fn relativize(&self, target: &str) -> Result<Self, UriError> {
        let target = Self::from(target)?;
        Ok(Self(self.0.relativize(target.as_str())?))
    }

    /// Checks for distinct or opaque origins, including raw candidates with backslashes.
    /// PHP: `BaseUri::isCrossOrigin`.
    pub fn is_cross_origin(&self, other: &str) -> bool {
        self.0.is_cross_origin(other)
    }

    /// Compares documents after sorting query pairs. PHP: `BaseUri::isSameDocument`.
    pub fn is_same_document(&self, other: &str) -> bool {
        fn document(uri: &Uri) -> Result<Uri, UriError> {
            let mut uri = uri.normalize()?.with_fragment(None)?;
            if uri.authority().is_some() && uri.path().is_empty() {
                uri = uri.with_path("/")?;
            }
            if let Some(query) = uri.query() {
                let mut pairs: Vec<_> = query.split('&').collect();
                pairs.sort_unstable();
                uri = uri.with_query(Some(&pairs.join("&")))?;
            }
            Ok(uri)
        }
        match (
            document(&self.0),
            Uri::new(other).and_then(|other| document(&other)),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    /// Checks for an internationalized domain. PHP: `BaseUri::hasIdn`.
    pub fn has_idn(&self) -> bool {
        self.0.host().is_some_and(host::is_idn)
    }

    /// Checks for an IPv4 representation. PHP: `BaseUri::hasIPv4`.
    pub fn has_ipv4(&self) -> bool {
        self.0.host().is_some_and(host::is_ipv4)
    }

    /// Reports an absolute URI. PHP: `BaseUri::isAbsolute`.
    pub fn is_absolute(&self) -> bool {
        self.0.is_absolute()
    }

    /// Reports an opaque URI. PHP: `BaseUri::isOpaque`.
    pub fn is_opaque(&self) -> bool {
        self.0.is_opaque()
    }

    /// Reports a network-path reference. PHP: `BaseUri::isNetworkPath`.
    pub fn is_network_path(&self) -> bool {
        self.0.is_network_path()
    }

    /// Reports an absolute-path reference. PHP: `BaseUri::isAbsolutePath`.
    pub fn is_absolute_path(&self) -> bool {
        self.0.is_absolute_path()
    }

    /// Reports a relative-path reference. PHP: `BaseUri::isRelativePath`.
    pub fn is_relative_path(&self) -> bool {
        self.0.is_relative_path()
    }

    /// Reports a local file URI. PHP: `BaseUri::isLocalFile`.
    pub fn is_local_file(&self) -> bool {
        self.0.is_local_file()
    }

    /// Returns the Unix path. PHP: `BaseUri::unixPath`.
    pub fn unix_path(&self) -> Option<String> {
        self.0.to_unix_path()
    }

    /// Returns the Windows path. PHP: `BaseUri::windowsPath`.
    pub fn windows_path(&self) -> Option<String> {
        self.0.to_windows_path()
    }

    /// Serializes a file URI in RFC 8089 form. PHP: `BaseUri::toRfc8089`.
    pub fn to_rfc8089(&self) -> Option<String> {
        self.0.to_rfc8089()
    }
}

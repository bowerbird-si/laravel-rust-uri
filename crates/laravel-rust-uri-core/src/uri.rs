// Compatibility target: league/uri 7.10.1 and league/uri-interfaces 7.10.1 (MIT).

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr},
    sync::LazyLock,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use regex::Regex;

use crate::{
    AuthorityComponents, HostRecord, SchemeType, UriComponents, UriError, UriScheme, UriTemplate, Variables,
    encoder::{self, Component},
    host, uri_string,
};

/// How to compare normalized URIs. PHP: `League\Uri\UriComparisonMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UriComparisonMode {
    /// Ignore fragments. PHP: `UriComparisonMode::ExcludeFragment`.
    #[default]
    ExcludeFragment,
    /// Compare fragments. PHP: `UriComparisonMode::IncludeFragment`.
    IncludeFragment,
}

/// A validated URI reference. PHP: `League\Uri\Uri`.
///
/// The `Display` and serialization methods include credentials when present.
#[derive(Clone, PartialEq, Eq)]
pub struct Uri {
    components: UriComponents,
    authority: Option<String>,
    ascii: String,
}

impl fmt::Debug for Uri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Uri").field(&self.components).finish()
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for Uri {
    type Err = UriError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

macro_rules! getters {
    ($(($method:ident, $php:literal, $($field:ident).+)),+ $(,)?) => {$(
        #[doc = concat!("Returns the component when present. PHP: `Uri::", $php, "`.")]
        pub fn $method(&self) -> Option<&str> { self.components.$($field).+.as_deref() }
    )+};
}

macro_rules! modifiers {
    ($(($method:ident, $php:literal, $($field:ident).+)),+ $(,)?) => {$(
        #[doc = concat!("Returns a URI with this component replaced. PHP: `Uri::", $php, "`.")]
        pub fn $method(&self, value: Option<&str>) -> Result<Self, UriError> {
            if let Some(value) = value { encoder::reject_controls(value)?; }
            let mut c = self.to_components();
            c.$($field).+ = value.map(str::to_owned);
            Self::from_components(c)
        }
    )+};
}

impl Uri {
    /// Parses and validates a URI reference. PHP: `Uri::new`.
    pub fn new(input: &str) -> Result<Self, UriError> {
        if input.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0') != input {
            return Err(UriError::Syntax);
        }
        if let Some((scheme, path)) = input.split_once(':')
            && scheme.eq_ignore_ascii_case("data")
            && (path.len() > crate::file_data::MAX_DATA_ENCODED_BYTES
                || Component::path_encoded_len(path) > crate::file_data::MAX_DATA_ENCODED_BYTES)
        {
            return Err(UriError::Limit);
        }
        Self::from_components(uri_string::parse(&input.replace(' ', "%20"))?)
    }

    /// Parses a URI reference with an optional absolute base. PHP: `Uri::parse`.
    pub fn parse(input: &str, base: Option<&str>) -> Option<Self> {
        match base {
            Some(base) => uri_string::resolve(input, Some(base))
                .and_then(|resolved| Self::new(&resolved))
                .ok(),
            None => Self::try_new(input),
        }
    }

    /// Parses the reference, returning absence on error. PHP: `Uri::tryNew`.
    pub fn try_new(input: &str) -> Option<Self> {
        Self::new(input).ok()
    }

    /// Validates and encodes a component map. PHP: `Uri::fromComponents`.
    pub fn from_components(mut c: UriComponents) -> Result<Self, UriError> {
        if !uri_string::is_valid_scheme(c.scheme.as_deref()) {
            return Err(UriError::Scheme);
        }
        if let Some(scheme) = &mut c.scheme {
            scheme.make_ascii_lowercase();
        }
        let scheme = c.scheme.as_deref().and_then(UriScheme::from_name);
        let host = HostRecord::from(c.authority.host.as_deref())?;
        c.authority.host = if host.value().is_some_and(|host| host.contains('%')) {
            host.percent_encoded()
        } else {
            host.to_ascii()
        };
        if c.authority.port.is_some_and(|p| p < 0) {
            return Err(UriError::Port);
        }
        if c.authority.port == scheme.and_then(UriScheme::port).map(i64::from) {
            c.authority.port = None;
        }
        c.authority.user = c
            .authority
            .user
            .as_deref()
            .map(|value| Component::User.encode(value));
        c.authority.pass = c
            .authority
            .pass
            .as_deref()
            .map(|value| Component::Password.encode(value));
        let authority = uri_string::build_authority(&c.authority)?;
        if c.scheme.as_deref() == Some("data") {
            c.path = crate::file_data::format_data_path(&c.path)?;
        }
        c.path = Component::Path.encode(&c.path);
        if c.scheme.as_deref() == Some("file") {
            c.path = crate::file_data::file_path(&c.path);
        }
        if authority.is_some() && !c.path.is_empty() && !c.path.starts_with('/') {
            c.path.insert(0, '/');
        } else if authority.is_none() && c.path.starts_with("//") {
            c.path.insert_str(0, "/.");
        }
        c.query = c.query.as_deref().map(|value| Component::Query.encode(value));
        c.fragment = c
            .fragment
            .as_deref()
            .map(|value| Component::Fragment.encode(value));
        let ascii = uri_string::build_uri(
            c.scheme.as_deref(),
            authority.as_deref(),
            &c.path,
            c.query.as_deref(),
            c.fragment.as_deref(),
        )?;
        let uri = Self {
            components: c,
            authority,
            ascii,
        };
        if scheme.is_some_and(|scheme| !uri.is_valid_for(scheme)) {
            return Err(UriError::Scheme);
        }
        Ok(uri)
    }

    /// Constructs a URI from server variables. PHP: `Uri::fromServer`.
    pub fn from_server(server: &BTreeMap<String, String>) -> Result<Self, UriError> {
        let get = |key| server.get(key).map(String::as_str);
        let secure = get("HTTPS").is_some_and(|value| {
            !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "" | "0" | "false" | "off" | "no"
            )
        });
        let (user, pass) = if let Some(auth) = get("HTTP_AUTHORIZATION")
            && auth
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic"))
        {
            let basic = STANDARD
                .decode(auth.get(6..).unwrap_or_default())
                .map_err(|_| UriError::Syntax)?;
            let info = basic
                .iter()
                .position(|&byte| byte == b':')
                .map(|at| (&basic[..at], &basic[at + 1..]));
            match info {
                Some((user, pass)) => (Some(raw_encode(user)), Some(raw_encode(pass))),
                None => (Some(raw_encode(&basic)), None),
            }
        } else {
            (
                get("PHP_AUTH_USER").map(|v| raw_encode(v.as_bytes())),
                get("PHP_AUTH_PW").map(|v| raw_encode(v.as_bytes())),
            )
        };
        let port = get("SERVER_PORT").map(|value| value.parse::<i64>().unwrap_or_default());
        let (host, port) = if let Some(host) = get("HTTP_HOST") {
            let (host, http_port) = uri_string::split_host_port(host)?;
            (
                host.to_owned(),
                http_port
                    .map(|value| value.parse::<i64>().unwrap_or_default())
                    .or(port),
            )
        } else {
            let address = get("SERVER_ADDR").ok_or(UriError::Host)?;
            (
                if address.parse::<Ipv4Addr>().is_ok() {
                    address.to_owned()
                } else {
                    format!("[{address}]")
                },
                port,
            )
        };
        let query = get("QUERY_STRING");
        let (path, query) = if get("IIS_WasUrlRewritten") == Some("1")
            && let Some(url) = get("UNENCODED_URL").filter(|v| !v.is_empty())
        {
            url.split_once('?')
                .map_or((url, None), |(path, query)| (path, Some(query)))
        } else if let Some(url) = get("REQUEST_URI") {
            (
                url.split('?').next().unwrap_or_default(),
                query.filter(|v| !v.is_empty()),
            )
        } else {
            (get("PHP_SELF").unwrap_or_default(), query)
        };
        Self::from_components(UriComponents {
            scheme: Some(if secure { "https" } else { "http" }.into()),
            authority: AuthorityComponents {
                user,
                pass,
                host: Some(host),
                port,
            },
            path: path.into(),
            query: query.map(str::to_owned),
            fragment: None,
        })
    }

    /// Expands a URI template. PHP: `Uri::fromTemplate`.
    pub fn from_template(template: &str, variables: &Variables) -> Result<Self, UriError> {
        Ok(UriTemplate::new(template)?.expand(variables, None)?)
    }

    /// Returns the encoded component map. PHP: `Uri::toComponents`.
    pub fn to_components(&self) -> UriComponents {
        self.components.clone()
    }

    getters![
        (scheme, "getScheme", scheme),
        (username, "getUsername", authority.user),
        (password, "getPassword", authority.pass),
        (host, "getHost", authority.host),
        (query, "getQuery", query),
        (fragment, "getFragment", fragment),
    ];

    /// Returns the encoded path. PHP: `Uri::getPath`.
    pub fn path(&self) -> &str {
        &self.components.path
    }

    /// Returns the encoded authority. PHP: `Uri::getAuthority`.
    pub fn authority(&self) -> Option<&str> {
        self.authority.as_deref()
    }

    /// Returns the encoded credentials. PHP: `Uri::getUserInfo`.
    pub fn user_info(&self) -> Option<String> {
        uri_string::userinfo(&self.components.authority)
    }

    /// Returns the host, converting IDNA labels to Unicode. PHP: `Uri::getUnicodeHost`.
    pub fn unicode_host(&self) -> Option<String> {
        self.host().map(host::unicode_host)
    }

    /// Returns the explicit, non-default port. PHP: `Uri::getPort`.
    pub fn port(&self) -> Option<i64> {
        self.components.authority.port
    }

    /// Returns the ASCII serialization. PHP: `Uri::toString`, `Uri::toAsciiString`.
    pub fn as_str(&self) -> &str {
        &self.ascii
    }

    /// Returns the ASCII serialization. PHP: `Uri::toAsciiString`.
    pub fn to_ascii_string(&self) -> &str {
        self.as_str()
    }

    /// Serializes the URI with a Unicode host. PHP: `Uri::toUnicodeString`.
    pub fn to_unicode_string(&self) -> String {
        let mut c = self.to_components();
        c.authority.host = self.unicode_host();
        uri_string::build(&c).unwrap_or_else(|_| self.ascii.clone())
    }

    /// Serializes the URI for display. PHP: `Uri::toDisplayString`.
    pub fn to_display_string(&self) -> String {
        uri_string::to_iri_string(self.as_str()).unwrap_or_else(|_| self.ascii.clone())
    }

    modifiers![
        (with_scheme, "withScheme", scheme),
        (with_username, "withUsername", authority.user),
        (with_password, "withPassword", authority.pass),
        (with_host, "withHost", authority.host),
        (with_query, "withQuery", query),
        (with_fragment, "withFragment", fragment),
    ];

    /// Replaces username and password together. PHP: `Uri::withUserInfo`.
    pub fn with_user_info(&self, user: Option<&str>, pass: Option<&str>) -> Result<Self, UriError> {
        if let Some(user) = user {
            encoder::reject_controls(user)?;
        }
        if let Some(pass) = pass {
            encoder::reject_controls(pass)?;
        }
        let mut c = self.to_components();
        c.authority.user = user.map(str::to_owned);
        c.authority.pass = pass.map(str::to_owned);
        Self::from_components(c)
    }

    /// Returns a URI with the given port. PHP: `Uri::withPort`.
    pub fn with_port(&self, port: Option<i64>) -> Result<Self, UriError> {
        let mut c = self.to_components();
        c.authority.port = port;
        Self::from_components(c)
    }

    /// Returns a URI with the given path. PHP: `Uri::withPath`.
    pub fn with_path(&self, path: &str) -> Result<Self, UriError> {
        encoder::reject_controls(path)?;
        Self::from_components(UriComponents {
            path: path.into(),
            ..self.to_components()
        })
    }

    /// Checks for a scheme. PHP: `Uri::isAbsolute`.
    pub fn is_absolute(&self) -> bool {
        self.scheme().is_some()
    }

    /// Checks for an absolute URI without an authority. PHP: `Uri::isOpaque`.
    pub fn is_opaque(&self) -> bool {
        self.is_absolute() && self.authority().is_none()
    }

    /// Checks for an authority without a scheme. PHP: `Uri::isNetworkPath`.
    pub fn is_network_path(&self) -> bool {
        !self.is_absolute() && self.authority().is_some()
    }

    /// Checks for a schemeless, authority-less path starting with a slash. PHP: `Uri::isAbsolutePath`.
    pub fn is_absolute_path(&self) -> bool {
        !self.is_absolute() && !self.is_network_path() && self.path().starts_with('/')
    }

    /// Checks for a relative path reference. PHP: `Uri::isRelativePath`.
    pub fn is_relative_path(&self) -> bool {
        !self.is_absolute() && !self.is_network_path() && !self.is_absolute_path()
    }

    /// Reports an IPv4 host. PHP: `Uri::isIpv4Host`.
    pub fn is_ipv4_host(&self) -> bool {
        self.host_record().is_some_and(|h| h.is_ipv4())
    }

    /// Reports an IPv6 host. PHP: `Uri::isIpv6Host`.
    pub fn is_ipv6_host(&self) -> bool {
        self.host_record().is_some_and(|h| h.is_ipv6())
    }

    /// Reports an IPvFuture host. PHP: `Uri::isIpvFutureHost`.
    pub fn is_ipvfuture_host(&self) -> bool {
        self.host_record().is_some_and(|h| h.is_ipvfuture())
    }

    /// Reports an IP literal host. PHP: `Uri::isIpHost`.
    pub fn is_ip_host(&self) -> bool {
        self.host_record().is_some_and(|h| h.is_ip())
    }

    /// Reports a registered name. PHP: `Uri::isRegisteredNameHost`.
    pub fn is_registered_name_host(&self) -> bool {
        self.host_record().is_some_and(|h| h.is_registered_name())
    }

    /// Reports a domain-name host. PHP: `Uri::isDomainHost`.
    pub fn is_domain_host(&self) -> bool {
        self.host_record().is_some_and(|h| h.is_domain())
    }

    /// Canonicalizes a numeric host for security checks, including legacy IPv4, mapped IPv6, and 6to4.
    pub fn canonical_ip(&self) -> Option<IpAddr> {
        crate::security::canonical_ip(self.host()?)
    }

    fn host_record(&self) -> Option<HostRecord> {
        HostRecord::parse(self.host())
    }

    /// Normalizes this URI. PHP: `Uri::normalize`.
    pub fn normalize(&self) -> Result<Self, UriError> {
        let uri = Self::new(&uri_string::normalize(self.as_str())?)?;
        if uri.authority().is_some()
            && uri.path().is_empty()
            && uri
                .scheme()
                .and_then(UriScheme::from_name)
                .is_some_and(UriScheme::is_whatwg_special)
        {
            uri.with_path("/")
        } else {
            Ok(uri)
        }
    }

    /// Resolves a reference against this base. PHP: `Uri::resolve`.
    pub fn resolve(&self, target: &str) -> Result<Self, UriError> {
        crate::file_data::guard_data_uri_preflight(target)?;
        Self::new(&uri_string::resolve(target, Some(self.as_str()))?)
    }

    /// Makes a target URI relative to this URI where possible. PHP: `Uri::relativize`.
    pub fn relativize(&self, target: &str) -> Result<Self, UriError> {
        let target = Self::new(target)?;
        if self.scheme() != target.scheme()
            || self.authority() != target.authority()
            || target.is_relative_path()
        {
            return Ok(target);
        }
        let mut query = target.query().map(str::to_owned);
        let mut path = if self.path() != target.path() {
            relative_path(target.path(), self.path())
        } else if self.query() == target.query() {
            query = None;
            String::new()
        } else if target.query().is_none() {
            let name = target.path().rsplit('/').next().unwrap_or_default();
            if name.is_empty() {
                "./".to_owned()
            } else {
                name.to_owned()
            }
        } else {
            String::new()
        };
        if uri_string::first_segment_has_colon(&path) || path.starts_with("//") {
            path.insert_str(0, "./");
        }
        Self::from_components(UriComponents {
            path,
            query,
            fragment: target.components.fragment,
            ..UriComponents::default()
        })
    }

    /// Compares the normalized URI with another. PHP: `Uri::equals`.
    pub fn equals(&self, other: &str, mode: UriComparisonMode) -> bool {
        let normalize = |uri: Self| {
            let uri = if mode == UriComparisonMode::ExcludeFragment {
                uri.with_fragment(None)?
            } else {
                uri
            };
            uri.normalize()
        };
        match (normalize(self.clone()), Self::new(other).and_then(normalize)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    /// Compares the normalized URI excluding the fragment. PHP: `Uri::isSameDocument`.
    pub fn is_same_document(&self, other: &str) -> bool {
        self.equals(other, UriComparisonMode::ExcludeFragment)
    }

    /// Returns the origin of a special URI, including a supported blob URI. PHP: `Uri::getOrigin`.
    pub fn origin(&self) -> Option<String> {
        let scheme = self.scheme()?;
        if scheme == "blob" {
            let (origin, _) = self.path().rsplit_once('/')?;
            return Self::new(origin).ok()?.origin();
        }
        if !UriScheme::from_name(scheme)?.is_whatwg_special() {
            return None;
        }
        let host = self.host()?;
        let host = if host.starts_with('[') {
            host::compress_ipv6(host)
        } else {
            host::ipv4_decimal(host).map_or_else(|| host.to_owned(), |ip| ip.to_string())
        };
        uri_string::build(&UriComponents {
            scheme: Some(scheme.into()),
            authority: AuthorityComponents {
                host: Some(host),
                port: self.port(),
                ..AuthorityComponents::default()
            },
            ..UriComponents::default()
        })
        .ok()
    }

    /// Checks for an equal, non-opaque origin. PHP: `Uri::isSameOrigin`.
    pub fn is_same_origin(&self, other: &str) -> bool {
        !self.is_cross_origin(other)
    }

    /// Checks for distinct or opaque origins. PHP: `Uri::isCrossOrigin`.
    pub fn is_cross_origin(&self, other: &str) -> bool {
        other.contains('\\')
            || self.origin().is_none_or(|origin| {
                Self::try_new(other).and_then(|uri| uri.origin()).as_ref() != Some(&origin)
            })
    }

    fn is_valid_for(&self, scheme: UriScheme) -> bool {
        let has_host = self.host().is_some_and(|host| !host.is_empty());
        let no_query = self.query().is_none();
        let no_fragment = self.fragment().is_none();
        let path_only = self.authority().is_none() && no_query && no_fragment;
        match scheme.as_str() {
            "blob" => path_only && valid_blob(self.path()),
            "mailto" => self.valid_mailto(),
            "data" | "about" | "javascript" => path_only,
            "file" => {
                self.host().is_some()
                    && self.user_info().is_none()
                    && self.port().is_none()
                    && no_query
                    && no_fragment
            }
            "ftp" | "gopher" | "afp" | "dict" | "msrps" | "msrp" | "mtqp" | "rsync" | "ssh" | "svn"
            | "snmp" => has_host && no_query && no_fragment,
            "http" | "https" => has_host,
            "ws" | "wss" | "ipp" | "ipps" => has_host && no_fragment,
            "ldap" | "ldaps" | "acap" | "imaps" | "imap" | "redis" => no_fragment,
            "prospero" => no_fragment && no_query && self.user_info().is_none(),
            "urn" => crate::Urn::parse(self.as_str()).is_some(),
            "telnet" | "tn3270" => no_query && no_fragment && matches!(self.path(), "" | "/"),
            "vnc" => self.authority().is_some() && no_fragment && self.path().is_empty(),
            _ => match scheme.kind() {
                SchemeType::Unknown => true,
                SchemeType::Opaque => self.authority().is_none(),
                SchemeType::Hierarchical => self.authority().is_some(),
            },
        }
    }

    fn valid_mailto(&self) -> bool {
        if self.authority().is_some()
            || self.fragment().is_some()
            || self.query().is_some_and(|q| q.contains('?'))
        {
            return false;
        }
        let mut has_to = false;
        if let Some(query) = self.query().filter(|v| !v.is_empty()) {
            for pair in query.split('&') {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let name = encoder::decode_bytes(name);
                let name = String::from_utf8_lossy(&name).to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    "to" | "cc"
                        | "bcc"
                        | "reply-to"
                        | "from"
                        | "sender"
                        | "resent-to"
                        | "resent-cc"
                        | "resent-bcc"
                        | "resent-from"
                        | "resent-sender"
                        | "return-path"
                        | "delivery-to"
                        | "site-owner"
                ) {
                    let decoded = encoder::decode_where(value, |_| true, false, false);
                    if !valid_addresses(&decoded) {
                        return false;
                    }
                    has_to |= name == "to";
                } else if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"'\x60#$%&*+.^_|~!-".contains(&b))
                {
                    return false;
                }
            }
        }
        if self.path().is_empty() {
            has_to
        } else {
            valid_addresses(self.path())
        }
    }
}

pub(crate) fn raw_encode(value: &[u8]) -> String {
    encoder::encode_bytes(value, encoder::unreserved, false)
}

pub(crate) fn relative_path(target: &str, base: &str) -> String {
    let segments = |path: &str| {
        path.strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let mut base_segments = segments(base);
    let mut target_segments = segments(target);
    base_segments.pop();
    let basename = target_segments.pop().unwrap_or_default();
    let shared = base_segments
        .iter()
        .zip(&target_segments)
        .take_while(|(a, b)| a == b)
        .count();
    let mut path = "../".repeat(base_segments.len() - shared);
    target_segments.push(basename);
    path.push_str(&target_segments[shared..].join("/"));
    if path.is_empty() {
        path.push_str(if matches!(base, "" | "/") { base } else { "./" });
    }
    path
}

fn valid_blob(path: &str) -> bool {
    static UUID: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").ok()
    });
    path.rsplit_once('/').is_some_and(|(origin, id)| {
        UUID.as_ref().is_some_and(|re| re.is_match(id))
            && (origin == "null"
                || uri_string::parse(origin).is_ok_and(|c| {
                    c.path.is_empty()
                        && c.query.is_none()
                        && c.fragment.is_none()
                        && c.scheme
                            .and_then(|s| UriScheme::from_name(&s.to_ascii_lowercase()))
                            .is_some_and(UriScheme::is_whatwg_special)
                }))
    })
}

fn valid_addresses(list: &str) -> bool {
    list.split(',').all(|email| {
        let bytes = encoder::decode_bytes(email);
        let Ok(email) = std::str::from_utf8(&bytes) else {
            return false;
        };
        let Some((local, domain)) = email.rsplit_once('@') else {
            return false;
        };
        !local.is_empty()
            && local.len() <= 64
            && email.len() <= 254
            && local.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b))
            })
            && domain.contains('.')
            && HostRecord::from(Some(domain)).is_ok_and(|h| h.is_domain())
    })
}

// Compatibility target: league/uri-interfaces 7.10.1 (MIT).

use std::fmt;

use crate::{
    UriError,
    encoder::{self, Component},
    host::{self, HostRecord},
};

/// Raw authority components. PHP: `League\Uri\UriString::parseAuthority`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthorityComponents {
    /// The username. PHP: `parseAuthority()['user']`.
    pub user: Option<String>,
    /// The password. PHP: `parseAuthority()['pass']`.
    pub pass: Option<String>,
    /// The host, including empty host when present. PHP: `parseAuthority()['host']`.
    pub host: Option<String>,
    /// The numeric port. PHP: `parseAuthority()['port']`.
    pub port: Option<i64>,
}

impl fmt::Debug for AuthorityComponents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorityComponents")
            .field("user", &self.user)
            .field("pass", &self.pass.as_ref().map(|_| "[REDACTED]"))
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

/// URI component map. PHP: `League\Uri\UriString::parse`, `Uri::toComponents`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UriComponents {
    /// Scheme when present. PHP: `parse()['scheme']`.
    pub scheme: Option<String>,
    /// Authority fields. PHP: `parseAuthority`.
    pub authority: AuthorityComponents,
    /// Path, possibly empty. PHP: `parse()['path']`.
    pub path: String,
    /// Query, preserving an explicit empty query. PHP: `parse()['query']`.
    pub query: Option<String>,
    /// Fragment, preserving an explicit empty fragment. PHP: `parse()['fragment']`.
    pub fragment: Option<String>,
}

impl fmt::Debug for UriComponents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UriComponents")
            .field("scheme", &self.scheme)
            .field("authority", &self.authority)
            .field("path_len", &self.path.len())
            .field("query_len", &self.query.as_ref().map(String::len))
            .field("fragment_len", &self.fragment.as_ref().map(String::len))
            .finish()
    }
}

fn split_optional(value: &str, delimiter: char) -> (&str, Option<&str>) {
    value
        .split_once(delimiter)
        .map_or((value, None), |(a, b)| (a, Some(b)))
}

/// Checks the RFC 3986 ASCII character repertoire. PHP: `UriString::containsRfc3986Chars`.
pub fn contains_rfc3986_chars(uri: &str) -> bool {
    uri.bytes()
        .all(|b| encoder::unreserved(b) || encoder::RESERVED.contains(&b) || b == b'%')
}

/// Checks the character restrictions of the URI string parser. PHP: `UriString::containsRfc3987Chars`.
pub fn contains_rfc3987_chars(uri: &str) -> bool {
    !uri.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

/// Checks scheme syntax. PHP: `UriString::isValidScheme`.
pub fn is_valid_scheme(scheme: Option<&str>) -> bool {
    scheme.is_none_or(|s| {
        let mut bytes = s.bytes();
        bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
            && bytes.all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    })
}

/// Parses raw URI components without normalizing them. PHP: `UriString::parse`.
///
/// ```
/// use laravel_rust_uri_core::uri_string::parse;
/// assert_eq!(parse("/a?")?.query.as_deref(), Some(""));
/// # Ok::<_, laravel_rust_uri_core::UriError>(())
/// ```
pub fn parse(input: &str) -> Result<UriComponents, UriError> {
    if !contains_rfc3987_chars(input) {
        return Err(UriError::Syntax);
    }
    let (input, fragment) = split_optional(input, '#');
    let (mut path, query) = split_optional(input, '?');
    let mut scheme = None;
    if let Some((candidate, rest)) = path.split_once(':')
        && !candidate.contains('/')
    {
        if candidate.is_empty() {
            return Err(UriError::Path);
        }
        if !is_valid_scheme(Some(candidate)) {
            return Err(UriError::Scheme);
        }
        scheme = Some(candidate.to_owned());
        path = rest;
    }
    let authority = if let Some(rest) = path.strip_prefix("//") {
        let end = rest.find('/').unwrap_or(rest.len());
        path = &rest[end..];
        parse_authority(Some(&rest[..end]))?
    } else {
        AuthorityComponents::default()
    };
    Ok(UriComponents {
        scheme,
        authority,
        path: path.to_owned(),
        query: query.map(str::to_owned),
        fragment: fragment.map(str::to_owned),
    })
}

/// Parses an optional authority. PHP: `UriString::parseAuthority`.
pub fn parse_authority(input: Option<&str>) -> Result<AuthorityComponents, UriError> {
    let Some(input) = input else {
        return Ok(AuthorityComponents::default());
    };
    let (user, pass, host_port) = match input.split_once('@') {
        Some((userinfo, host)) => {
            let (user, pass) = split_optional(userinfo, ':');
            (Some(user.to_owned()), pass.map(str::to_owned), host)
        }
        None => (None, None, input),
    };
    let (host, port) = split_host_port(host_port)?;
    HostRecord::from(Some(host))?;
    let port = port
        .filter(|p| !p.is_empty())
        .map(|p| {
            if !p.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(UriError::Port);
            }
            p.parse::<i64>().map_err(|_| UriError::Port)
        })
        .transpose()?;
    Ok(AuthorityComponents {
        user,
        pass,
        host: Some(host.to_owned()),
        port,
    })
}

pub(crate) fn split_host_port(value: &str) -> Result<(&str, Option<&str>), UriError> {
    if value.starts_with('[') {
        let end = value.rfind(']').ok_or(UriError::Host)? + 1;
        let (host, suffix) = value.split_at(end);
        if suffix.is_empty() {
            return Ok((host, None));
        }
        return Ok((host, Some(suffix.strip_prefix(':').ok_or(UriError::Host)?)));
    }
    Ok(split_optional(value, ':'))
}

/// Builds an authority from raw components. PHP: `UriString::buildAuthority`.
pub fn build_authority(components: &AuthorityComponents) -> Result<Option<String>, UriError> {
    let Some(host) = &components.host else {
        if components.user.is_some() || components.pass.is_some() {
            return Err(UriError::Host);
        }
        if components.port.is_some() {
            return Err(UriError::Port);
        }
        return Ok(None);
    };
    let mut authority = String::new();
    if let Some(userinfo) = userinfo(components) {
        authority.push_str(&userinfo);
        authority.push('@');
    }
    authority.push_str(host);
    if let Some(port) = components.port {
        authority.push(':');
        authority.push_str(&port.to_string());
    }
    Ok(Some(authority))
}

pub(crate) fn userinfo(components: &AuthorityComponents) -> Option<String> {
    match &components.pass {
        Some(pass) => Some(format!(
            "{}:{pass}",
            components.user.as_deref().unwrap_or_default()
        )),
        None => components.user.clone(),
    }
}

/// Builds a URI using a preassembled authority. PHP: `UriString::buildUri`.
pub fn build_uri(
    scheme: Option<&str>,
    authority: Option<&str>,
    path: &str,
    query: Option<&str>,
    fragment: Option<&str>,
) -> Result<String, UriError> {
    if authority.is_some() {
        if !path.is_empty() && !path.starts_with('/') {
            return Err(UriError::Path);
        }
    } else if path.starts_with("//") || (scheme.is_none() && first_segment_has_colon(path)) {
        return Err(UriError::Path);
    }
    let mut out = String::new();
    if let Some(scheme) = scheme {
        out.push_str(scheme);
        out.push(':');
    }
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(authority);
    }
    out.push_str(path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    Ok(out)
}

pub(crate) fn first_segment_has_colon(path: &str) -> bool {
    path.split('/').next().is_some_and(|part| part.contains(':'))
}

/// Builds a URI from raw components. PHP: `UriString::build`.
pub fn build(components: &UriComponents) -> Result<String, UriError> {
    build_uri(
        components.scheme.as_deref(),
        build_authority(&components.authority)?.as_deref(),
        &components.path,
        components.query.as_deref(),
        components.fragment.as_deref(),
    )
}

fn normalize_authority_components(authority: &mut AuthorityComponents) -> Result<(), UriError> {
    authority.host = authority.host.as_deref().map(|host| {
        let normalized = encoder::normalize_host(host);
        host::idna_to_ascii(&normalized, host::IdnaOption::Idna2008)
            .into_domain()
            .unwrap_or(normalized)
    });
    authority.user = authority
        .user
        .as_deref()
        .map(|v| Component::User.normalize(v))
        .transpose()?;
    authority.pass = authority
        .pass
        .as_deref()
        .map(|v| Component::Password.normalize(v))
        .transpose()?;
    Ok(())
}

/// Parses and normalizes a URI. PHP: `UriString::parseNormalized`.
pub fn parse_normalized(input: &str) -> Result<UriComponents, UriError> {
    let mut c = parse(input)?;
    if let Some(scheme) = &mut c.scheme {
        scheme.make_ascii_lowercase();
    }
    normalize_authority_components(&mut c.authority)?;
    let has_authority = c.authority.host.is_some();
    let absolute = c.path.starts_with('/');
    let path = if !has_authority && c.path.starts_with("/.//") {
        &c.path[2..]
    } else {
        &c.path
    };
    let mut path = if absolute || c.scheme.is_some() || has_authority {
        remove_dot_segments(&path.replace("%2E", ".").replace("%2e", "."))
    } else {
        path.to_owned()
    };
    if !has_authority && path.starts_with("//") {
        path.insert_str(0, if absolute { "/." } else { "./" });
    }
    if has_authority && !path.is_empty() && !path.starts_with('/') {
        path.insert(0, '/');
    }
    if !has_authority && c.scheme.is_none() && first_segment_has_colon(&path) {
        path.insert_str(0, "./");
    }
    c.path = Component::Path.normalize(&path)?;
    c.query = c
        .query
        .as_deref()
        .map(|v| Component::Query.normalize(v))
        .transpose()?;
    c.fragment = c
        .fragment
        .as_deref()
        .map(|v| Component::Fragment.normalize(v))
        .transpose()?;
    Ok(c)
}

/// Normalizes a URI string. PHP: `UriString::normalize`.
pub fn normalize(input: &str) -> Result<String, UriError> {
    build(&parse_normalized(input)?)
}

/// Normalizes an optional authority. PHP: `UriString::normalizeAuthority`.
pub fn normalize_authority(input: Option<&str>) -> Result<Option<String>, UriError> {
    let mut authority = parse_authority(input)?;
    normalize_authority_components(&mut authority)?;
    build_authority(&authority)
}

/// Removes dot segments. PHP: `UriString::removeDotSegments`.
pub fn remove_dot_segments(path: &str) -> String {
    if matches!(path, "." | "..") {
        return String::new();
    }
    if !path.contains('.') {
        return path.to_owned();
    }
    let mut stack = Vec::new();
    let mut last = "";
    for segment in path.split('/') {
        match segment {
            ".." => {
                stack.pop();
            }
            "." => {}
            _ => stack.push(segment),
        }
        last = segment;
    }
    let mut result = stack.join("/");
    if matches!(last, "." | "..") {
        result.push('/');
    }
    if path.starts_with('/') && !result.starts_with('/') {
        result.insert(0, '/');
    }
    result
}

/// Resolves a reference against an absolute base URI. PHP: `UriString::resolve`.
pub fn resolve(reference: &str, base: Option<&str>) -> Result<String, UriError> {
    let reference = if reference.is_empty() {
        split_optional(base.ok_or(UriError::Base)?, '#').0
    } else {
        reference
    };
    crate::file_data::guard_data_uri_preflight(reference)?;
    if let Some(base) = base {
        crate::file_data::guard_data_uri_preflight(base)?;
    }
    let mut target = parse(reference)?;
    let base = base.map(parse).transpose()?;
    if base.as_ref().unwrap_or(&target).scheme.is_none() {
        return Err(UriError::Base);
    }
    if target.scheme.is_none() {
        let base = base.ok_or(UriError::Base)?;
        target.scheme = base.scheme;
        if target.authority.host.is_none() {
            target.authority = base.authority;
            if target.path.is_empty() {
                target.path = base.path;
                target.query = target.query.or(base.query);
            } else if !target.path.starts_with('/') {
                if let Some((directory, _)) = base.path.rsplit_once('/') {
                    target.path = format!("{directory}/{}", target.path);
                } else if target.authority.host.is_some() && base.path.is_empty() {
                    target.path.insert(0, '/');
                }
            }
        }
    }
    target.path = remove_dot_segments(&target.path);
    if target.authority.host.is_some() && !target.path.is_empty() && !target.path.starts_with('/') {
        target.path.insert(0, '/');
    }
    build(&target)
}

/// Serializes the URI for display as an IRI. PHP: `UriString::toIriString`.
pub fn to_iri_string(input: &str) -> Result<String, UriError> {
    let mut c = parse(input)?;
    c.authority.host = c.authority.host.as_deref().map(host::unicode_host);
    c.path = Component::Path.decode(&c.path)?.replace("%20", " ");
    for value in [&mut c.authority.user, &mut c.authority.pass] {
        *value = value
            .as_deref()
            .map(encoder::decode_necessary)
            .transpose()?
            .map(|s| s.replace("%20", " "));
    }
    for (component, value) in [
        (Component::Query, &mut c.query),
        (Component::Fragment, &mut c.fragment),
    ] {
        *value = value
            .as_deref()
            .map(|v| component.decode(v))
            .transpose()?
            .map(|s| s.replace("%20", " "));
    }
    build(&c)
}

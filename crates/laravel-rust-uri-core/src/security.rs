// Security policies are additional to league/uri 7.10.1 (MIT) compatibility.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{HostRecord, Uri, encoder, host, uri_string};

/// Interprets an IP host for security checks.
///
/// Recognizes legacy IPv4 spelling, IPv6 zones, IPv4 mapping, and 6to4.
/// IPv4-mapped and 6to4 addresses return their embedded IPv4 address.
///
/// ```
/// use laravel_rust_uri_core::security::canonical_ip;
/// assert_eq!(canonical_ip("0177.0.0.1"), canonical_ip("[::ffff:127.0.0.1]"));
/// ```
pub fn canonical_ip(hostname: &str) -> Option<IpAddr> {
    let literal = hostname
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(hostname);
    let address = literal.split_once('%').map_or(literal, |(ip, _)| ip);
    if let Ok(ip) = address.parse::<Ipv6Addr>() {
        return Some(host::embedded_ipv4(ip).map_or(IpAddr::V6(ip), IpAddr::V4));
    }
    let decoded = encoder::decode_bytes(hostname);
    let decoded = std::str::from_utf8(&decoded).ok()?;
    let ascii = idna::domain_to_ascii(decoded).ok()?;
    host::ipv4_decimal(&ascii).map(IpAddr::V4)
}

/// Why a redirect or HTTP target was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TargetError {
    /// Ambiguous, malformed, or unsupported target.
    #[error("invalid HTTP target")]
    InvalidTarget,
    /// The scheme, authority, or address is forbidden.
    #[error("HTTP target is forbidden by policy")]
    Forbidden,
    /// A DNS name had no addresses or exceeded the answer limit.
    #[error("DNS returned no usable address set")]
    AddressSet,
}

/// An exact-host allowlist for redirects.
#[derive(Debug, Clone)]
pub struct RedirectPolicy {
    hosts: BTreeSet<String>,
    schemes: BTreeSet<String>,
    allow_relative: bool,
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self {
            hosts: BTreeSet::new(),
            schemes: ["https".into()].into(),
            allow_relative: true,
        }
    }
}

impl RedirectPolicy {
    /// Allows local relative references and HTTPS URLs on explicitly allowed hosts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an exact host. IP hosts must use their canonical spelling.
    pub fn allow_host(mut self, hostname: &str) -> Result<Self, TargetError> {
        self.hosts.insert(checked_hostname(hostname, true)?);
        Ok(self)
    }

    /// Enables HTTP in addition to HTTPS.
    pub fn allow_http(mut self, allow: bool) -> Self {
        if allow {
            self.schemes.insert("http".into());
        } else {
            self.schemes.remove("http");
        }
        self
    }

    /// Enables or disables local relative references.
    pub fn allow_relative(mut self, allow: bool) -> Self {
        self.allow_relative = allow;
        self
    }

    /// Checks the original redirect string, before any URL rewriting.
    pub fn is_safe_redirect(&self, target: &str) -> bool {
        let Ok((uri, hostname)) = checked_target(target) else {
            return false;
        };
        match uri.scheme() {
            None => self.allow_relative && !uri.is_network_path(),
            Some(scheme) => {
                self.schemes.contains(scheme)
                    && hostname
                        .as_deref()
                        .and_then(|host| checked_hostname(host, true).ok())
                        .is_some_and(|host| self.hosts.contains(&host))
            }
        }
    }
}

/// Validates HTTP(S) network targets and all addresses supplied by the caller's resolver.
#[derive(Debug, Clone, Copy, Default)]
pub struct SsrfPolicy;

impl SsrfPolicy {
    /// Checks a target and returns the allowed addresses for the HTTP client to connect to.
    ///
    /// The resolver receives an ASCII domain. The client must connect to one of the returned
    /// addresses without resolving the hostname again and repeat the check for every redirect.
    /// Preserve the URI host for HTTP authority and TLS verification.
    pub fn check_ssrf_target(
        self,
        target: &str,
        resolve: impl FnOnce(&str) -> Vec<IpAddr>,
    ) -> Result<Vec<IpAddr>, TargetError> {
        let (uri, hostname) = checked_target(target)?;
        if !matches!(uri.scheme(), Some("http" | "https")) {
            return Err(TargetError::Forbidden);
        }
        let hostname = hostname.as_deref().ok_or(TargetError::InvalidTarget)?;
        if let Some(ip) = canonical_ip(hostname) {
            if hostname.starts_with('[') && hostname.contains('%') {
                return Err(TargetError::Forbidden);
            }
            // Preserve the actual IPv6 endpoint after validating the embedded address too.
            let endpoint = hostname
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse().ok())
                .unwrap_or(ip);
            if !public_ip(ip) || !public_ip(endpoint) {
                return Err(TargetError::Forbidden);
            }
            return Ok(vec![endpoint]);
        }
        let hostname = checked_hostname(hostname, false)?;
        let addresses = resolve(&hostname);
        if addresses.is_empty() || addresses.len() > 64 {
            return Err(TargetError::AddressSet);
        }
        if addresses.iter().copied().any(|ip| !public_ip(ip)) {
            return Err(TargetError::Forbidden);
        }
        Ok(addresses)
    }
}

fn checked_target(target: &str) -> Result<(Uri, Option<String>), TargetError> {
    if target.len() > 16_384
        || target.starts_with("//")
        || target.contains('\\')
        || target.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(TargetError::InvalidTarget);
    }
    let c = uri_string::parse(target).map_err(|_| TargetError::InvalidTarget)?;
    if c.scheme
        .as_deref()
        .is_some_and(|scheme| !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https"))
        || c.authority.user.is_some()
        || c.authority.pass.is_some()
        || c.authority.port.is_some_and(|port| !(1..=65535).contains(&port))
    {
        return Err(TargetError::Forbidden);
    }
    // A single percent decode must not introduce a network path, a backslash, or controls.
    let bytes = encoder::decode_bytes(&c.path);
    if bytes.contains(&b'\\')
        || bytes.iter().any(u8::is_ascii_control)
        || (c.scheme.is_none() && bytes.starts_with(b"//"))
    {
        return Err(TargetError::Forbidden);
    }
    if c.authority.host.as_deref().is_some_and(|host| {
        host::has_encoded_delimiter(host) || (!host.starts_with('[') && host.contains('%'))
    }) {
        return Err(TargetError::Forbidden);
    }
    let hostname = c.authority.host.clone();
    let uri = Uri::from_components(c).map_err(|_| TargetError::InvalidTarget)?;
    Ok((uri, hostname))
}

fn checked_hostname(hostname: &str, canonical_only: bool) -> Result<String, TargetError> {
    if hostname.is_empty() || hostname.contains('%') {
        return Err(TargetError::Forbidden);
    }
    if let Some(ip) = canonical_ip(hostname) {
        let canonical = match ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        if canonical_only && hostname != canonical {
            return Err(TargetError::Forbidden);
        }
        return Ok(canonical);
    }
    let record = HostRecord::from(Some(hostname)).map_err(|_| TargetError::InvalidTarget)?;
    if !record.is_domain() {
        return Err(TargetError::Forbidden);
    }
    let ascii = record.to_ascii().ok_or(TargetError::InvalidTarget)?;
    let host = ascii.strip_suffix('.').unwrap_or(&ascii);
    // Browser URL parsers classify a trailing numeric label as IPv4, including malformed forms.
    if host.rsplit('.').next().is_some_and(|last| {
        last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return Err(TargetError::Forbidden);
    }
    Ok(ascii)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_ipv4(ip),
        IpAddr::V6(ip) => public_ipv6(ip),
    }
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && matches!(b, 18 | 19))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99))
}

fn public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(inner) = host::embedded_ipv4(ip) {
        return public_ipv4(inner);
    }
    let [a, b, ..] = ip.segments();
    // Global unicast only. Excludes link-local, ULA, multicast and IPv4-translation prefixes.
    (a & 0xe000) == 0x2000 && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8)) && !(a == 0x3fff && b < 0x1000)
}

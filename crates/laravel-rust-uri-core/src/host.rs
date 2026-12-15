// Compatibility target: league/uri-interfaces 7.10.1 (MIT).

use std::net::{Ipv4Addr, Ipv6Addr};

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::{
    UriError,
    encoder::{self, RESERVED, hex_at, unreserved},
};

/// RFC 3986 host classification. PHP: `League\Uri\HostType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostType {
    /// Registered name, including an absent host. PHP: `HostType::RegisteredName`.
    RegisteredName,
    /// Dotted-decimal IPv4 address. PHP: `HostType::Ipv4`.
    Ipv4,
    /// Bracketed IPv6 address. PHP: `HostType::Ipv6`.
    Ipv6,
    /// Bracketed future IP literal. PHP: `HostType::IpvFuture`.
    IpvFuture,
}

/// Original host representation. PHP: `League\Uri\HostFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostFormat {
    /// ASCII input. PHP: `HostFormat::Ascii`.
    Ascii,
    /// Unicode input. PHP: `HostFormat::Unicode`.
    Unicode,
}

/// Validated RFC 3986 host record. PHP: `League\Uri\HostRecord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRecord {
    value: Option<String>,
    kind: HostType,
    format: HostFormat,
}

impl HostRecord {
    /// Validates and classifies a host. PHP: `HostRecord::from`.
    ///
    /// ```
    /// use laravel_rust_uri_core::HostRecord;
    /// assert!(HostRecord::from(Some("[::1]"))?.is_ipv6());
    /// # Ok::<_, laravel_rust_uri_core::UriError>(())
    /// ```
    pub fn from(value: Option<&str>) -> Result<Self, UriError> {
        let host = value.unwrap_or_default();
        let kind = if host.parse::<Ipv4Addr>().is_ok() {
            HostType::Ipv4
        } else if host.starts_with('[') {
            if let Some((version, _)) = future_parts(host) {
                if matches!(version, "4" | "6") {
                    return Err(UriError::Host);
                }
                HostType::IpvFuture
            } else if scoped_ipv6(host).is_some() {
                HostType::Ipv6
            } else {
                return Err(UriError::Host);
            }
        } else {
            if !registered_name(host) && (host.is_ascii() || !unicode_name(host)) {
                return Err(UriError::Host);
            }
            HostType::RegisteredName
        };
        Ok(Self {
            value: value.map(str::to_owned),
            kind,
            format: if host.is_ascii() {
                HostFormat::Ascii
            } else {
                HostFormat::Unicode
            },
        })
    }

    /// Parses a host, returning absence on error. PHP: `HostRecord::parse`.
    pub fn parse(host: Option<&str>) -> Option<Self> {
        Self::from(host).ok()
    }

    /// Checks host syntax. PHP: `HostRecord::isValid`.
    pub fn is_valid(host: Option<&str>) -> bool {
        Self::from(host).is_ok()
    }

    /// Original host value. PHP: `HostRecord::$value`.
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// Host classification. PHP: `HostRecord::$type`.
    pub fn kind(&self) -> HostType {
        self.kind
    }

    /// Input representation. PHP: `HostRecord::$format`.
    pub fn format(&self) -> HostFormat {
        self.format
    }

    /// Checks for strict dotted-decimal IPv4. PHP: `HostRecord::isIpv4`.
    pub fn is_ipv4(&self) -> bool {
        self.kind == HostType::Ipv4
    }

    /// Checks for an IPv6 literal. PHP: `HostRecord::isIpv6`.
    pub fn is_ipv6(&self) -> bool {
        self.kind == HostType::Ipv6
    }

    /// Checks for a future IP literal. PHP: `HostRecord::isIpvFuture`.
    pub fn is_ipvfuture(&self) -> bool {
        self.kind == HostType::IpvFuture
    }

    /// Checks for any IP literal. PHP: `HostRecord::isIp`.
    pub fn is_ip(&self) -> bool {
        !self.is_registered_name()
    }

    /// Checks for a registered name. PHP: `HostRecord::isRegisteredName`.
    pub fn is_registered_name(&self) -> bool {
        self.kind == HostType::RegisteredName
    }

    /// Checks RFC 1123 domain name syntax. PHP: `HostRecord::isDomainType`.
    pub fn is_domain(&self) -> bool {
        self.is_registered_name()
            && self.value().is_none_or(|value| {
                let ascii = idna_to_ascii(value, IdnaOption::Idna2008).into_domain();
                ascii.is_ok_and(|ascii| {
                    let name = ascii.strip_suffix('.').unwrap_or(&ascii);
                    !name.is_empty()
                        && name.len() <= 253
                        && name.split('.').all(|label| {
                            let bytes = label.as_bytes();
                            label.len() <= 63
                                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                                && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                        })
                })
            })
    }

    /// Checks whether the IPv6 literal has a zone. PHP: `HostRecord::hasZoneIdentifier`.
    pub fn has_zone_identifier(&self) -> bool {
        self.is_ipv6() && self.value().is_some_and(|host| host.contains('%'))
    }

    /// Returns the IP version string. PHP: `HostRecord::ipVersion`.
    pub fn ip_version(&self) -> Option<&str> {
        match self.kind {
            HostType::RegisteredName => None,
            HostType::Ipv4 => Some("4"),
            HostType::Ipv6 => Some("6"),
            HostType::IpvFuture => future_parts(self.value()?).map(|(version, _)| version),
        }
    }

    /// Returns the unbracketed IP literal with a decoded zone. PHP: `HostRecord::ipValue`.
    pub fn ip_value(&self) -> Option<String> {
        let host = self.value()?;
        match self.kind {
            HostType::RegisteredName => None,
            HostType::Ipv4 => Some(host.to_owned()),
            HostType::IpvFuture => future_parts(host).map(|(_, address)| address.to_owned()),
            HostType::Ipv6 => {
                let literal = host.strip_prefix('[')?.strip_suffix(']')?;
                Some(literal.split_once('%').map_or_else(
                    || literal.to_owned(),
                    |(address, scope)| {
                        format!(
                            "{address}%{}",
                            String::from_utf8_lossy(&encoder::decode_bytes(
                                scope.get(2..).unwrap_or_default()
                            ))
                        )
                    },
                ))
            }
        }
    }

    /// Serializes the host using ASCII IDNA labels. PHP: `HostRecord::toAscii`.
    pub fn to_ascii(&self) -> Option<String> {
        let host = self.value()?;
        if !self.is_registered_name() || host.is_empty() {
            return Some(host.to_owned());
        }
        let normalized = encoder::normalize_host(host);
        Some(ascii_registered_name(&normalized))
    }

    /// Serializes the host with Unicode IDNA labels. PHP: `HostRecord::toUnicode`.
    pub fn to_unicode(&self) -> Option<String> {
        let host = self.value()?;
        if !self.is_registered_name() || host.is_empty() {
            return Some(host.to_owned());
        }
        let normalized = encoder::normalize_host(host);
        let decoded = encoder::decode_bytes(&normalized);
        if let Ok(decoded) = std::str::from_utf8(&decoded)
            && registered_name(decoded)
            && let Ok(unicode) = idna_to_unicode(decoded).into_domain()
        {
            return Some(unicode);
        }
        Some(normalized)
    }

    /// Returns the percent-encoded host. PHP: `HostRecord::percentEncoded`.
    pub fn percent_encoded(&self) -> Option<String> {
        let host = self.to_unicode()?;
        Some(if self.is_registered_name() {
            encoder::encode_bytes(host.as_bytes(), unreserved, true)
        } else {
            host
        })
    }
}

fn registered_name(host: &str) -> bool {
    let bytes = host.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if hex_at(bytes, i).is_some() {
            i += 3;
        } else if unreserved(bytes[i]) || b"!$&'()*+,;=".contains(&bytes[i]) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

fn unicode_name(host: &str) -> bool {
    !host
        .bytes()
        .any(|b| b.is_ascii_control() || b":/?#[]@ \\".contains(&b))
        && !idna_to_ascii(host, IdnaOption::Idna2008).has_errors()
}

pub(crate) fn unicode_host(host: &str) -> String {
    idna_to_unicode(host).domain
}

pub(crate) fn ascii_registered_name(normalized: &str) -> String {
    std::str::from_utf8(&encoder::decode_bytes(normalized))
        .ok()
        .and_then(|decoded| idna_to_ascii(decoded, IdnaOption::Idna2008).into_domain().ok())
        .unwrap_or_else(|| normalized.into())
}

fn future_parts(host: &str) -> Option<(&str, &str)> {
    let literal = host.strip_prefix('[')?.strip_suffix(']')?;
    let (version, address) = literal.strip_prefix(['v', 'V'])?.split_once('.')?;
    (!version.is_empty()
        && version.bytes().all(|b| b.is_ascii_hexdigit())
        && !address.is_empty()
        && address
            .bytes()
            .all(|b| unreserved(b) || b"!$&'()*+,;=:".contains(&b)))
    .then_some((version, address))
}

fn scoped_ipv6(host: &str) -> Option<(Ipv6Addr, Option<&str>)> {
    let literal = host.strip_prefix('[')?.strip_suffix(']')?;
    let (address, zone) = literal
        .split_once('%')
        .map_or((literal, None), |(a, z)| (a, Some(z)));
    let ip = address.parse::<Ipv6Addr>().ok()?;
    if let Some(zone) = zone {
        let scope = zone.strip_prefix("25")?;
        if ip.segments()[0] != 0xfe80
            || scope.is_empty()
            || encoder::decode_bytes(scope)
                .iter()
                .any(|b| !(0x21..=0x7e).contains(b) || b":/?#[]@".contains(b))
        {
            return None;
        }
    }
    Some((ip, zone))
}

/// IDNA conversion mode. PHP: `League\Uri\Idna\Option`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdnaOption {
    /// Non-transitional UTS #46 processing. PHP: `Option::forIDNA2008Ascii`.
    #[default]
    Idna2008,
    /// Transitional mapping. PHP: `Option::transitionalToAscii`.
    Transitional,
    /// Applies STD3 ASCII restrictions. PHP: `Option::useSTD3Rules`.
    Std3,
}

/// IDNA conversion error. PHP: `League\Uri\Idna\Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdnaError {
    /// Empty non-final label. PHP: `Error::EMPTY_LABEL`.
    EmptyLabel,
    /// Label exceeds 63 octets. PHP: `Error::LABEL_TOO_LONG`.
    LabelTooLong,
    /// Domain exceeds its DNS length limit. PHP: `Error::DOMAIN_NAME_TOO_LONG`.
    DomainNameTooLong,
    /// UTS #46 rejected the input. PHP: `Error::DISALLOWED`.
    Disallowed,
}

/// IDNA result with diagnostics. PHP: `League\Uri\Idna\Result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdnaResult {
    /// Converted domain. PHP: `Result::domain`.
    pub domain: String,
    /// Conversion diagnostics. PHP: `Result::errors`.
    pub errors: Vec<IdnaError>,
    /// Whether transitional processing changes the mapping. PHP: `Result::isTransitionalDifferent`.
    pub transitional_different: bool,
}

impl IdnaResult {
    /// Reports conversion errors. PHP: `Result::hasErrors`.
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Returns the converted domain on success. PHP: `Converter::toAsciiOrFail` and `toUnicodeOrFail`.
    pub fn into_domain(self) -> Result<String, UriError> {
        if self.has_errors() {
            Err(UriError::Host)
        } else {
            Ok(self.domain)
        }
    }
}

fn transitional(domain: &str) -> String {
    domain
        .chars()
        .flat_map(|ch| match ch {
            'ß' => ['s', 's'].map(Some),
            'ς' => [Some('σ'), None],
            '\u{200c}' | '\u{200d}' => [None, None],
            _ => [Some(ch), None],
        })
        .flatten()
        .collect()
}

fn fold_domain(domain: &str) -> String {
    let normalized = encoder::decode_where(domain, unreserved, true, false);
    encoder::decode_where(&normalized.to_ascii_lowercase(), |_| false, true, false)
}

fn dns_length_errors(domain: &str, reject_empty: bool) -> Vec<IdnaError> {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    let mut errors = Vec::new();
    if reject_empty && name.split('.').any(str::is_empty) {
        errors.push(IdnaError::EmptyLabel);
    }
    if name.split('.').any(|label| label.len() > 63) {
        errors.push(IdnaError::LabelTooLong);
    }
    if name.len() > 253 {
        errors.push(IdnaError::DomainNameTooLong);
    }
    errors
}

/// Converts a domain to ASCII using UTS #46. PHP: `Idna\Converter::toAscii`.
pub fn idna_to_ascii(domain: &str, option: IdnaOption) -> IdnaResult {
    let domain = fold_domain(domain);
    if domain.is_ascii() {
        let mut errors = dns_length_errors(&domain, false);
        if !registered_name(&domain) {
            errors.push(IdnaError::Disallowed);
        }
        return IdnaResult {
            domain: domain.to_ascii_lowercase(),
            errors,
            transitional_different: false,
        };
    }

    let mapped = transitional(&domain);
    let input = if option == IdnaOption::Transitional {
        &mapped
    } else {
        &domain
    };
    let converted = Uts46::new().to_ascii(
        input.as_bytes(),
        AsciiDenyList::STD3,
        Hyphens::CheckFirstLast,
        DnsLength::Ignore,
    );
    let (result, mut errors) = match converted {
        Ok(converted) => (converted.into_owned(), Vec::new()),
        Err(_) => {
            let (diagnostic, _) =
                Uts46::new().to_unicode(input.as_bytes(), AsciiDenyList::STD3, Hyphens::Allow);
            (diagnostic.into_owned(), vec![IdnaError::Disallowed])
        }
    };
    errors.splice(..0, dns_length_errors(&result, true));
    IdnaResult {
        domain: result,
        errors,
        transitional_different: mapped != domain,
    }
}

/// Converts ASCII IDNA labels to Unicode. PHP: `Idna\Converter::toUnicode`.
pub fn idna_to_unicode(domain: &str) -> IdnaResult {
    let domain = fold_domain(domain);
    if !domain.contains("xn--") {
        return IdnaResult {
            domain,
            errors: Vec::new(),
            transitional_different: false,
        };
    }
    let (converted, status) = Uts46::new().to_unicode(domain.as_bytes(), AsciiDenyList::STD3, Hyphens::Allow);
    let mut errors = Vec::new();
    if status.is_err() {
        errors.push(IdnaError::Disallowed);
    }
    if converted
        .strip_suffix('.')
        .unwrap_or(&converted)
        .split('.')
        .any(str::is_empty)
    {
        errors.push(IdnaError::EmptyLabel);
    }
    IdnaResult {
        domain: converted.into_owned(),
        errors,
        transitional_different: transitional(&domain) != domain,
    }
}

/// Reports an internationalized domain name. PHP: `Idna\Converter::isIdn`.
pub fn is_idn(domain: &str) -> bool {
    let decoded = encoder::decode_bytes(domain);
    let Ok(decoded) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let domain = decoded.to_ascii_lowercase();
    let result = if domain.is_ascii() {
        idna_to_unicode(&domain)
    } else {
        idna_to_ascii(&domain, IdnaOption::Idna2008)
    };
    !result.has_errors() && result.domain != domain
}

pub(crate) fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let [prefix, hi, lo, ..] = ip.segments();
    ip.to_ipv4_mapped()
        .or_else(|| (prefix == 0x2002).then(|| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo))))
}

/// Converts legacy IPv4 forms and embedded IPv4 addresses to dotted decimal. PHP: `IPv4\Converter::toDecimal`.
pub fn ipv4_decimal(host: &str) -> Option<Ipv4Addr> {
    if let Some((ip, zone)) = scoped_ipv6(host) {
        return zone.is_none().then(|| embedded_ipv4(ip)).flatten();
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let mut labels = host.split('.').peekable();
    let mut total = 0u32;
    let mut count = 0;
    while let Some(label) = labels.next() {
        count += 1;
        if count > 4 || label.is_empty() {
            return None;
        }
        let (radix, digits) = if let Some(hex) = label.strip_prefix("0x") {
            (16, hex)
        } else if let Some(octal) = label
            .strip_prefix('0')
            .filter(|digits| digits.bytes().all(|b| matches!(b, b'0'..=b'7')))
        {
            (8, octal)
        } else {
            if !label.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (10, label)
        };
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let digits = digits.trim_start_matches('0');
        let value = if digits.is_empty() {
            0
        } else {
            u32::from_str_radix(digits, radix).ok()?
        };
        if labels.peek().is_none() {
            let max = match count {
                1 => u32::MAX,
                2 => (1u32 << 24) - 1,
                3 => (1u32 << 16) - 1,
                4 => u32::from(u8::MAX),
                _ => return None,
            };
            if value > max {
                return None;
            }
            return Some(Ipv4Addr::from(total | value));
        }
        if value > 255 || count == 4 {
            return None;
        }
        total |= value << ((4 - count) * 8);
    }
    None
}

/// Tests whether the converter recognizes an IPv4 representation. PHP: `IPv4\Converter::isIpv4`.
pub fn is_ipv4(host: &str) -> bool {
    ipv4_decimal(host).is_some() || host.parse::<Ipv6Addr>().ok().and_then(embedded_ipv4).is_some()
}

/// Converts IPv4 to per-octet octal. PHP: `IPv4\Converter::toOctal`.
pub fn ipv4_octal(host: &str) -> Option<String> {
    let [a, b, c, d] = ipv4_decimal(host)?.octets();
    Some(format!("0{a:03o}.0{b:03o}.0{c:03o}.0{d:03o}"))
}

/// Converts IPv4 to a zero-padded 8-digit hexadecimal integer (`0x%08x`). PHP: `IPv4\Converter::toHexadecimal`.
pub fn ipv4_hexadecimal(host: &str) -> Option<String> {
    let [a, b, c, d] = ipv4_decimal(host)?.octets();
    Some(format!("0x{a:02x}{b:02x}{c:02x}{d:02x}"))
}

/// Builds a 6to4 IPv6 literal. PHP: `IPv4\Converter::toIPv6Using6to4`.
pub fn ipv4_to_6to4(host: &str) -> Option<String> {
    let [a, b, c, d] = ipv4_decimal(host)?.octets();
    Some(format!("[2002:{a:02x}{b:02x}:{c:02x}{d:02x}::]"))
}

/// Builds an IPv4-mapped IPv6 literal. PHP: `IPv4\Converter::toIPv6UsingMapping`.
pub fn ipv4_to_mapped(host: &str) -> Option<String> {
    Some(format!("[::ffff:{}]", ipv4_decimal(host)?))
}

/// Tests a bracketed IPv6 host. PHP: `IPv6\Converter::isIpv6`.
pub fn is_ipv6(host: &str) -> bool {
    scoped_ipv6(host).is_some()
}

fn expanded(ip: Ipv6Addr) -> String {
    ip.segments()
        .iter()
        .map(|n| format!("{n:04x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn convert_ipv6(host: &str, convert: impl FnOnce(Ipv6Addr) -> String) -> String {
    let Some((ip, zone)) = scoped_ipv6(host) else {
        return host.to_owned();
    };
    let address = convert(ip);
    zone.map_or_else(|| format!("[{address}]"), |zone| format!("[{address}%{zone}]"))
}

/// Builds a bracketed IPv6 host from a typed address and an optional decoded zone.
/// PHP: `IPv6\Converter::build`.
///
/// ```
/// use laravel_rust_uri_core::host::build_ipv6;
/// use std::net::Ipv6Addr;
/// assert_eq!(build_ipv6(Some(Ipv6Addr::LOCALHOST), None)?, "[::1]");
/// # Ok::<_, laravel_rust_uri_core::UriError>(())
/// ```
pub fn build_ipv6(ip: Option<Ipv6Addr>, zone: Option<&str>) -> Result<String, UriError> {
    let Some(ip) = ip else {
        return Ok(String::new());
    };
    let host = match zone {
        Some(zone) => format!(
            "[{ip}%25{}]",
            encoder::encode_bytes(zone.as_bytes(), unreserved, false)
        ),
        None => format!("[{ip}]"),
    };
    scoped_ipv6(&host).ok_or(UriError::Host)?;
    Ok(host)
}

/// Compresses a bracketed IPv6 host. PHP: `IPv6\Converter::compress`.
pub fn compress_ipv6(host: &str) -> String {
    convert_ipv6(host, |ip| ip.to_string())
}

/// Expands a bracketed IPv6 host. PHP: `IPv6\Converter::expand`.
pub fn expand_ipv6(host: &str) -> String {
    convert_ipv6(host, expanded)
}

/// Normalizes a bracketed IPv6 host to its expanded form. PHP: `IPv6\Converter::normalize`.
pub fn normalize_ipv6(host: &str) -> String {
    scoped_ipv6(host).map_or_else(|| host.to_ascii_lowercase(), |_| expand_ipv6(host))
}

/// Compresses an unbracketed IPv6 address. PHP: `IPv6\Converter::compressIp`.
pub fn compress_ipv6_ip(ip: &str) -> Result<String, UriError> {
    Ok(ip.parse::<Ipv6Addr>().map_err(|_| UriError::Value)?.to_string())
}

/// Expands an unbracketed IPv6 address. PHP: `IPv6\Converter::expandIp`.
pub fn expand_ipv6_ip(ip: &str) -> Result<String, UriError> {
    Ok(expanded(ip.parse().map_err(|_| UriError::Value)?))
}

pub(crate) fn has_encoded_delimiter(host: &str) -> bool {
    (0..host.len()).any(|i| {
        hex_at(host.as_bytes(), i)
            .is_some_and(|b| RESERVED.contains(&b) || b.is_ascii_control() || b == b'\\')
    })
}

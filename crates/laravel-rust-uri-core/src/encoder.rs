// Compatibility target: league/uri-interfaces 7.10.1 (MIT).

use crate::UriError;

pub(crate) const RESERVED: &[u8] = b":/?#[]@!$&'()*+,;=";
const SUBDELIMS: &[u8] = b"!$&'()*+,;=";

/// The component grammar used by PHP's `League\Uri\Encoder` methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Component {
    /// Username. PHP: `Encoder::encodeUser`.
    User,
    /// Password. PHP: `Encoder::encodePassword`.
    Password,
    /// Combined credentials. PHP: `Encoder::encodeUserInfo`.
    UserInfo,
    /// Path. PHP: `Encoder::encodePath`.
    Path,
    /// Query. PHP: `Encoder::encodeQueryOrFragment`.
    Query,
    /// Fragment. PHP: `Encoder::encodeQueryOrFragment`.
    Fragment,
    /// An individual query key or value. PHP: `Encoder::encodeQueryKeyValue`.
    QueryKeyValue,
}

impl Component {
    fn allows(self, byte: u8) -> bool {
        unreserved(byte)
            || (self != Self::QueryKeyValue && SUBDELIMS.contains(&byte))
            || match self {
                Self::User | Self::QueryKeyValue => false,
                Self::Password | Self::UserInfo => byte == b':',
                Self::Path => b":@/".contains(&byte),
                Self::Query | Self::Fragment => b":@/?".contains(&byte),
            }
    }

    /// Percent-encodes the component, preserving existing valid escapes where applicable. PHP: `Encoder::encode*`.
    pub fn encode(self, value: &str) -> String {
        if self == Self::UserInfo {
            let (user, pass) = value.split_once(':').map_or((value, None), |(u, p)| (u, Some(p)));
            let mut out = Self::User.encode(user);
            if let Some(pass) = pass {
                out.push(':');
                out.push_str(&Self::Password.encode(pass));
            }
            return out;
        }
        encode_bytes(
            value.as_bytes(),
            |byte| self.allows(byte),
            self != Self::QueryKeyValue,
        )
    }

    pub(crate) fn path_encoded_len(value: &str) -> usize {
        let bytes = value.as_bytes();
        let mut len = 0;
        let mut offset = 0;
        while let Some(&byte) = bytes.get(offset) {
            if hex_at(bytes, offset).is_some() {
                offset += 3;
                len += 3;
            } else {
                offset += 1;
                len += if Self::Path.allows(byte) { 1 } else { 3 };
            }
        }
        len
    }

    /// Checks whether the component is already encoded. PHP: `Encoder::is*Encoded`.
    pub fn is_encoded(self, value: &str) -> bool {
        self.encode(value) == value
    }

    /// Decodes escapes while retaining reserved delimiters. PHP: `Encoder::decodePath`, `decodeQuery` and `decodeFragment`.
    pub fn decode(self, value: &str) -> Result<String, UriError> {
        reject_controls(value)?;
        Ok(decode_where(
            value,
            |byte| !RESERVED.contains(&byte),
            true,
            self == Self::Path,
        ))
    }

    /// Encodes the component, canonicalizes hex escapes, and decodes unreserved characters. PHP: `Encoder::normalize*`.
    pub fn normalize(self, value: &str) -> Result<String, UriError> {
        let value = match self {
            Self::Path | Self::Query | Self::Fragment => self.decode(value)?,
            _ => value.to_owned(),
        };
        Ok(decode_where(&self.encode(&value), unreserved, true, false))
    }
}

pub(crate) fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

pub(crate) fn hex_at(bytes: &[u8], at: usize) -> Option<u8> {
    if *bytes.get(at)? != b'%' {
        return None;
    }
    let hi = char::from(*bytes.get(at + 1)?).to_digit(16)?;
    let lo = char::from(*bytes.get(at + 2)?).to_digit(16)?;
    Some((hi * 16 + lo) as u8)
}

fn escape(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.extend([b'%', HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]]);
}

pub(crate) fn encode_bytes(bytes: &[u8], allowed: impl Fn(u8) -> bool, preserve: bool) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if preserve && hex_at(bytes, i).is_some() {
            out.extend_from_slice(&bytes[i..i + 3]);
            i += 3;
            continue;
        }
        if allowed(byte) {
            out.push(byte);
        } else {
            escape(&mut out, byte);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn decode_bytes(value: &str) -> Vec<u8> {
    decode_escapes(value, |_| true, false, false)
}

fn decode_escapes(value: &str, should_decode: impl Fn(u8) -> bool, uppercase: bool, path: bool) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(byte) = hex_at(bytes, i) {
            let nested_path_escape = path
                && byte == b'%'
                && bytes
                    .get(i + 3..i + 5)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit));
            if should_decode(byte) && !nested_path_escape {
                out.push(byte);
            } else if uppercase {
                escape(&mut out, byte);
            } else {
                out.extend_from_slice(&bytes[i..i + 3]);
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

pub(crate) fn decode_where(
    value: &str,
    should_decode: impl Fn(u8) -> bool,
    uppercase: bool,
    path: bool,
) -> String {
    let decoded = decode_escapes(value, should_decode, uppercase, path);
    let mut rest = decoded.as_slice();
    let mut out = String::new();
    while let Err(error) = std::str::from_utf8(rest) {
        let (valid, invalid) = rest.split_at(error.valid_up_to());
        out.push_str(&String::from_utf8_lossy(valid));
        let (invalid, remaining) = invalid.split_at(error.error_len().unwrap_or(invalid.len()));
        out.push_str(&encode_bytes(invalid, |_| false, false));
        rest = remaining;
    }
    out.push_str(&String::from_utf8_lossy(rest));
    out
}

pub(crate) fn reject_controls(value: &str) -> Result<(), UriError> {
    if value.bytes().any(|b| b.is_ascii_control()) {
        Err(UriError::Syntax)
    } else {
        Ok(())
    }
}

/// Decodes all percent escapes into bytes. PHP: `Encoder::decodeAll`.
///
/// ```
/// use laravel_rust_uri_core::encoder::decode_all;
/// assert_eq!(decode_all("%FF"), [255]);
/// ```
pub fn decode_all(value: &str) -> Vec<u8> {
    decode_bytes(value)
}

/// Decodes escapes for display while preserving encoded URI syntax. PHP: `Encoder::decodeNecessary`.
pub fn decode_necessary(value: &str) -> Result<String, UriError> {
    reject_controls(value)?;
    Ok(decode_where(
        value,
        |b| {
            !matches!(b, b'!'..=b'"' | b'$'..=b'9' | b';' | b'=' | b'A'..=b'Z'
            | b'_' | b'a'..=b'y' | b'~')
        },
        true,
        false,
    ))
}

/// Decodes unreserved characters without changing other escapes. PHP: `Encoder::decodeUnreservedCharacters`.
pub fn decode_unreserved_characters(value: &str) -> String {
    decode_where(value, unreserved, false, false)
}

/// Normalizes a registered name or expands a bracketed IPv6 host. PHP: `Encoder::normalizeHost`.
pub fn normalize_host(host: &str) -> String {
    if host.starts_with('[') {
        return crate::host::normalize_ipv6(host);
    }
    let normalized = decode_where(&host.to_ascii_lowercase(), unreserved, true, false);
    decode_where(&normalized.to_ascii_lowercase(), |_| false, true, false)
}
